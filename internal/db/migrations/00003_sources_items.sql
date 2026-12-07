-- +goose Up
-- Ingestion sources and collected items.
--
-- items is partitioned by month on fetched_at (always present), not
-- published_at (NULL for some feeds), because the primary key of a partitioned
-- table must include the partition key. The primary key is therefore
-- (id, fetched_at).
--
-- Link tables that reference items (item_marks here; item_cves, item_actors,
-- item_techniques, item_iocs in later migrations) carry item_fetched_at so they
-- can keep a real ON DELETE CASCADE foreign key against the partitioned
-- (id, fetched_at) primary key. The alternative — referencing item_id without a
-- foreign key — would lose cascade deletes, which retention relies on, so the
-- extra column is the better trade.

-- Per-source runtime state for the scheduler (ETag/If-Modified-Since, next run,
-- backoff). source_id matches the config file's sources[].id and deliberately
-- has no foreign key: configuration is not in the database (design §13).
CREATE TABLE tt.source_state (
    source_id            text PRIMARY KEY,
    etag                 text,
    last_modified        text,
    next_run_at          timestamptz,
    consecutive_failures integer NOT NULL DEFAULT 0,
    -- 'unknown' until the first poll completes.
    health               text NOT NULL DEFAULT 'unknown'
                          CHECK (health IN ('healthy', 'unhealthy', 'unknown')),
    last_success_at      timestamptz
);

CREATE TABLE tt.source_runs (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    source_id   text NOT NULL,
    started_at  timestamptz NOT NULL DEFAULT now(),
    finished_at timestamptz,
    status      text NOT NULL,
    http_status integer,
    items_new   integer NOT NULL DEFAULT 0,
    error       text
);

CREATE INDEX source_runs_source_id_idx ON tt.source_runs (source_id, started_at);

CREATE TABLE tt.items (
    id             bigint GENERATED ALWAYS AS IDENTITY,
    source_id      text NOT NULL,
    canonical_url  text,
    url_hash       bytea NOT NULL,
    content_hash   bytea NOT NULL,
    title          text NOT NULL,
    title_norm     text NOT NULL,
    author         text,
    published_at   timestamptz,
    fetched_at     timestamptz NOT NULL DEFAULT now(),
    text_sanitized text,
    summary_llm    text,
    cluster_key    text,
    PRIMARY KEY (id, fetched_at)
) PARTITION BY RANGE (fetched_at);

-- Dedupe lookup index. A UNIQUE (source_id, url_hash) constraint is impossible
-- on a partitioned table: Postgres requires every unique constraint/index to
-- include the partition key (fetched_at), which would let the same URL be
-- re-inserted in a later month. Dedupe is enforced by the pipeline (design
-- §5.3: "Dedupe: by canonical URL hash") via a lookup on (source_id, url_hash);
-- this index makes that lookup fast.
CREATE INDEX items_source_url_hash_idx ON tt.items (source_id, url_hash);
CREATE INDEX items_fetched_at_idx ON tt.items (fetched_at);

-- pg_trgm GIN index over the normalized title, used by the title-similarity
-- grouping mode (design §7: similarity 0.6 within a 72h window).
CREATE INDEX items_title_norm_trgm_idx ON tt.items USING gin (title_norm tt.gin_trgm_ops);

-- Read/hidden marks, one row per user per item.
CREATE TABLE tt.item_marks (
    user_id         bigint NOT NULL REFERENCES tt.users (id) ON DELETE CASCADE,
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    read            boolean NOT NULL DEFAULT false,
    hidden          boolean NOT NULL DEFAULT false,
    PRIMARY KEY (user_id, item_id),
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);

-- ensure_item_partitions creates monthly partitions from the current month out
-- to months_ahead months ahead, plus a DEFAULT partition for any fetched_at
-- outside the covered range. Owned by tt_migrate and SECURITY DEFINER so
-- tt_worker can create partitions without owning the table.
--
-- If the DEFAULT partition already holds a row for a month whose partition is
-- being created, CREATE TABLE ... PARTITION OF would be rejected (that row
-- would violate the new partition's bound), so those rows are moved into the
-- new partition first. The move cannot just DELETE from the DEFAULT (the link
-- tables' ON DELETE CASCADE foreign keys to tt.items (id, fetched_at) would
-- cascade to the link rows) and cannot just DETACH the DEFAULT (Postgres
-- refuses to detach a partition whose rows are still referenced by those
-- foreign keys). Instead the link-table foreign keys are dropped, the DEFAULT
-- is detached, the new partition is created, the in-range rows are copied
-- across preserving id, the copies are deleted from the now-standalone DEFAULT
-- table, the DEFAULT is re-attached, and the foreign keys are re-added from
-- their recorded definitions. The whole sequence runs in one transaction, so a
-- failure rolls back everything including the foreign keys.
--
-- Locking: a no-op call (every month already exists) takes no ACCESS EXCLUSIVE
-- lock and never waits for or blocks readers. ACCESS EXCLUSIVE is taken only
-- behind the function-level lock_timeout setting, so stuck DDL or a move fails
-- after ~5s instead of hanging the nightly job. The function-level setting is
-- restored on exit and does not leak into the caller's transaction.
--
-- Privileges are granted only on the parent tt.items: Postgres checks the
-- parent's ACL when the table is accessed through the parent (all app access
-- does this), so the partitions created here need no grants of their own, and
-- none are added.
-- +goose StatementBegin
CREATE FUNCTION tt.ensure_item_partitions(months_ahead integer)
RETURNS void
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = tt, pg_temp
SET timezone = 'UTC'
SET lock_timeout = '5s'
AS $$
DECLARE
    d         date;
    start_ts  timestamptz;
    end_ts    timestamptz;
    part_name text;
    move_rows boolean;
    fk_tbls   text[];
    fk_names  text[];
    fk_defs   text[];
BEGIN
    -- Bound the lookahead so a bad value cannot allocate millions of
    -- partitions or exhaust shared memory. 24 months covers the widest
    -- retention window (items: 7d to 7y) plus scheduling slack.
    IF months_ahead < 0 OR months_ahead > 24 THEN
        RAISE EXCEPTION 'ensure_item_partitions: months_ahead must be between 0 and 24, got %', months_ahead;
    END IF;

    -- CREATE TABLE ... PARTITION OF takes its own ACCESS EXCLUSIVE lock on
    -- tt.items. The function-level setting bounds those implicit waits too;
    -- an existing-month no-op does no DDL and remains unblocked by readers.

    -- No ACCESS EXCLUSIVE lock here (a regression from S1: a no-op call must
    -- not wait for or block readers). The checks below are plain catalog/row
    -- reads; the lock is taken only inside the move branch, where a move is
    -- actually required.

    -- DEFAULT partition catches fetched_at outside the covered monthly range.
    IF NOT EXISTS (
        SELECT 1 FROM pg_catalog.pg_class c
        JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
        WHERE n.nspname = 'tt' AND c.relname = 'items_default'
    ) THEN
        EXECUTE 'CREATE TABLE tt.items_default PARTITION OF tt.items DEFAULT';
    END IF;

    FOR i IN 0 .. months_ahead LOOP
        -- Month boundaries computed in UTC so partition ranges are stable
        -- regardless of the session timezone.
        d         := ((date_trunc('month', now() AT TIME ZONE 'UTC'))::date
                      + make_interval(months => i))::date;
        start_ts  := d::timestamp AT TIME ZONE 'UTC';
        end_ts    := (d + interval '1 month')::timestamp AT TIME ZONE 'UTC';
        part_name := 'items_' || to_char(d, 'YYYY_MM');

        IF NOT EXISTS (
            SELECT 1 FROM pg_catalog.pg_class c
            JOIN pg_catalog.pg_namespace n ON n.oid = c.relnamespace
            WHERE n.nspname = 'tt' AND c.relname = part_name
        ) THEN
            EXECUTE format(
                'SELECT EXISTS (SELECT 1 FROM tt.items_default '
                'WHERE fetched_at >= %L AND fetched_at < %L)',
                start_ts, end_ts
            ) INTO move_rows;

            IF move_rows THEN
                -- A move is actually required, so serialise against readers and
                -- writers now. Bound the wait so a stuck reader cannot hang the
                -- nightly job: after 5s the LOCK raises a lock timeout, the call
                -- fails, and the whole transaction rolls back, leaving the data
                -- untouched (the FK drop below has not run yet).
                LOCK TABLE tt.items IN ACCESS EXCLUSIVE MODE;

                -- Record the link tables' foreign keys that reference tt.items
                -- (item_marks plus the four enrichment link tables) so they can
                -- be dropped for the move and re-added unchanged afterwards.
                SELECT array_agg(format('%I.%I', n.nspname, c.relname)),
                       array_agg(con.conname),
                       array_agg(pg_get_constraintdef(con.oid))
                  INTO fk_tbls, fk_names, fk_defs
                  FROM pg_constraint con
                  JOIN pg_class c ON c.oid = con.conrelid
                  JOIN pg_namespace n ON n.oid = c.relnamespace
                 WHERE con.contype = 'f'
                   AND con.confrelid = 'tt.items'::regclass;

                IF fk_tbls IS NOT NULL THEN
                    FOR j IN 1 .. array_length(fk_tbls, 1) LOOP
                        EXECUTE format('ALTER TABLE %s DROP CONSTRAINT %I', fk_tbls[j], fk_names[j]);
                    END LOOP;
                END IF;

                EXECUTE 'ALTER TABLE tt.items DETACH PARTITION tt.items_default';
                EXECUTE format(
                    'CREATE TABLE tt.%I PARTITION OF tt.items FOR VALUES FROM (%L) TO (%L)',
                    part_name, start_ts, end_ts
                );
                EXECUTE format(
                    'INSERT INTO tt.items OVERRIDING SYSTEM VALUE '
                    'SELECT * FROM tt.items_default '
                    'WHERE fetched_at >= %L AND fetched_at < %L',
                    start_ts, end_ts
                );
                EXECUTE format(
                    'DELETE FROM tt.items_default WHERE fetched_at >= %L AND fetched_at < %L',
                    start_ts, end_ts
                );
                EXECUTE 'ALTER TABLE tt.items ATTACH PARTITION tt.items_default DEFAULT';

                IF fk_tbls IS NOT NULL THEN
                    FOR j IN 1 .. array_length(fk_tbls, 1) LOOP
                        EXECUTE format('ALTER TABLE %s ADD CONSTRAINT %I %s', fk_tbls[j], fk_names[j], fk_defs[j]);
                    END LOOP;
                END IF;
            ELSE
                EXECUTE format(
                    'CREATE TABLE tt.%I PARTITION OF tt.items FOR VALUES FROM (%L) TO (%L)',
                    part_name, start_ts, end_ts
                );
            END IF;
        END IF;
    END LOOP;
END
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION tt.ensure_item_partitions(integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.ensure_item_partitions(integer) TO tt_worker;

-- Create partitions for the current month plus the next three.
SELECT tt.ensure_item_partitions(3);

-- +goose Down
DROP FUNCTION tt.ensure_item_partitions(integer);
DROP TABLE tt.item_marks;
DROP TABLE tt.items;
DROP TABLE tt.source_runs;
DROP TABLE tt.source_state;
