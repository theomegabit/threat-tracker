-- +goose Up
-- Grouping, watchlist hits and the nightly retention job (design §7, §13, §4.2).
--
-- Storage decisions:
--   * The title cluster of an item is items.cluster_key ("t<id of the cluster's
--     first item>"), written by the worker. CVE and actor keys are the existing
--     link tables. Grouping itself is computed when the list is queried, so
--     switching modes needs no write.
--   * items.grouping_epoch says which grouping settings (similarity, window)
--     computed the item's cluster: the worker bumps tt.grouping_state's epoch
--     when those settings change and re-clusters the recent items below it.
--   * A watchlist hit is a row in tt.item_watch (one per matching term). An item
--     linked to an ioc_hits row is a hit as well, without a row here.
--     items.watch_epoch says which watchlist evaluated the item (0: not at all,
--     or the item's extraction changed since).
--   * An item's watchlist result is "current" when its watch_epoch equals
--     tt.grouping_state.watch_epoch AND it has been extracted at the current
--     extractor version (items.extracted_version >= grouping_state.extract_version).
--     Retention reads this inside its own function and never deletes an old item
--     whose result is not current (see tt.retention_delete_items).

ALTER TABLE tt.items ADD COLUMN grouping_epoch integer NOT NULL DEFAULT 0;
ALTER TABLE tt.items ADD COLUMN watch_epoch integer NOT NULL DEFAULT 0;
-- The worker picks pending items with these (0 = never evaluated).
CREATE INDEX items_grouping_epoch_idx ON tt.items (grouping_epoch, fetched_at, id);
CREATE INDEX items_watch_epoch_idx ON tt.items (watch_epoch, id);

-- One row: the current epochs and the settings they stand for. Only the one
-- grouping engine of the database (the worker that holds its advisory lock)
-- writes it.
CREATE TABLE tt.grouping_state (
    only_row       boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    grouping_epoch integer NOT NULL DEFAULT 1,
    params         text NOT NULL DEFAULT '',
    watch_epoch    integer NOT NULL DEFAULT 1,
    -- The fingerprint of the watchlist watch_epoch stands for: an evaluation
    -- may stamp an item with an epoch only while this row still carries that
    -- epoch AND the hash of the watchlist it evaluated.
    watch_hash     text NOT NULL DEFAULT '',
    -- The extractor version the worker runs (only ever raised): an item
    -- extracted at a lower version is not current.
    extract_version integer NOT NULL DEFAULT 0,
    -- retention.keep_watchlist_hits as the worker's engine last published it.
    -- tt.retention_delete_items reads it from here, under its lock on this row,
    -- so a deletion always applies the protection in force now, whoever calls it
    -- and whatever that caller believes.
    keep_watchlist_hits boolean NOT NULL DEFAULT true
);

CREATE TABLE tt.item_watch (
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    -- "keyword:<term>", "vendor:<name>", "product:<name>", "cve:<id>" or
    -- "actor:<canonical name>".
    reason          text NOT NULL,
    PRIMARY KEY (item_id, reason),
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);

-- A retention run: counts and an error category, never row data.
CREATE TABLE tt.retention_runs (
    id                 bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    started_at         timestamptz NOT NULL,
    finished_at        timestamptz NOT NULL,
    status             text NOT NULL CHECK (status IN ('ok', 'error', 'deferred')),
    items_deleted      bigint NOT NULL DEFAULT 0,
    partitions_dropped integer NOT NULL DEFAULT 0,
    audit_deleted      bigint NOT NULL DEFAULT 0,
    error_category     text,
    -- Old items kept only because their watchlist result is not current, and
    -- how many runs in a row had some (the worker warns when it persists).
    items_deferred     bigint NOT NULL DEFAULT 0,
    deferred_streak    integer NOT NULL DEFAULT 0
);

-- Grants. web only reads (item_sources was not readable by web before).
GRANT SELECT ON tt.item_watch, tt.item_sources TO tt_web;
-- worker: exactly what the code uses (item_watch rows are replaced, never
-- updated; grouping_state is one row that is created and updated, never
-- deleted; retention_runs rows are appended and the oldest pruned).
GRANT SELECT, INSERT, DELETE ON tt.item_watch TO tt_worker;
GRANT SELECT, INSERT, UPDATE ON tt.grouping_state TO tt_worker;
GRANT SELECT, INSERT, DELETE ON tt.retention_runs TO tt_worker;
GRANT USAGE ON SEQUENCE tt.retention_runs_id_seq TO tt_worker;

-- A CVE whose vendors or products changed (enrichment) can turn the items that
-- mention it into watchlist hits: mark them for evaluation again. Runs as the
-- role that updated the CVE (the worker, which may update items).
-- +goose StatementBegin
CREATE FUNCTION tt.cves_mark_items_unwatched() RETURNS trigger
    LANGUAGE plpgsql SET search_path = tt, pg_temp AS $$
BEGIN
    UPDATE tt.items i SET watch_epoch = 0
      FROM tt.item_cves ic
     WHERE ic.cve_id = NEW.id AND i.id = ic.item_id AND i.fetched_at = ic.item_fetched_at;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER cves_vendors_products_changed
AFTER UPDATE OF vendors, products ON tt.cves
FOR EACH ROW WHEN (OLD.vendors IS DISTINCT FROM NEW.vendors OR OLD.products IS DISTINCT FROM NEW.products)
EXECUTE FUNCTION tt.cves_mark_items_unwatched();

-- Retention of items. Replaces the one-argument function of 00009.
--
-- Rule: an item older than the cutoff is deleted (with its link rows, by their
-- cascading foreign keys) unless it is protected. Protected is: linked to an
-- ioc_hits row (always), or keep_watchlist_hits is true and (it has an
-- item_watch row OR its watchlist result is not current). This function is the
-- single place that decides it, from data in the database, under locks that
-- keep it true until the DELETE is done. keep_watchlist_hits is the value stored
-- in tt.grouping_state (read under the lock below); the keep_watchlist_hits
-- ARGUMENT is ignored and only kept so that existing calls still work: a caller
-- can neither lower nor raise the protection. With no state row the protection
-- is on.
--   * grouping_state is locked FOR SHARE (a watchlist change waits for the
--     function and an evaluation stamping an epoch cannot move the state),
--   * ioc_hits is locked in SHARE mode (an IOC hit cannot be inserted between
--     the check and the delete; ioc_hits has no foreign key to items),
--   * items is locked in SHARE ROW EXCLUSIVE mode (no item is inserted, updated
--     or deleted meanwhile: extraction, a CVE trigger resetting an epoch, an
--     evaluation stamping one all wait).
-- Locks are taken in this order everywhere (state, ioc_hits, items). The call
-- is refused outside READ COMMITTED: a snapshot taken earlier could not see an
-- ioc_hits row committed after it.
-- At most max_rows items go in one call (the caller repeats until fewer are
-- returned), so one call holds its locks only briefly. Empty monthly
-- partitions entirely older than the cutoff are dropped.
DROP FUNCTION tt.retention_delete_items(interval);
-- +goose StatementBegin
CREATE FUNCTION tt.retention_delete_items(
    older_than          interval,
    keep_watchlist_hits boolean DEFAULT true, -- ignored: the stored setting decides (see above)
    max_rows            integer DEFAULT 20000)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = tt, pg_temp
SET timezone = 'UTC'
SET lock_timeout = '10s'
AS $$
DECLARE
    cutoff    timestamptz := now() - older_than;
    deleted   bigint := 0;
    part      record;
    cnt       bigint;
    cur_epoch integer;
    cur_extr  integer;
    keep      boolean := true;
BEGIN
    -- Under REPEATABLE READ or SERIALIZABLE the DELETE would use a snapshot taken
    -- before the locks below, and could miss an ioc_hits row committed since.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION '%: must run in a READ COMMITTED transaction, not %', 'retention_delete_items', current_setting('transaction_isolation');
    END IF;
    IF older_than IS NULL OR max_rows IS NULL THEN
        RAISE EXCEPTION 'retention_delete_items: arguments must not be NULL';
    END IF;
    -- The config floor for retention.items is 7 days (design §13: "7d to 7y").
    IF older_than < interval '7 days' THEN
        RAISE EXCEPTION 'retention_delete_items: older_than must be at least 7 days (retention.items minimum), got %', older_than;
    END IF;
    IF max_rows < 1 OR max_rows > 100000 THEN
        RAISE EXCEPTION 'retention_delete_items: max_rows must be between 1 and 100000, got %', max_rows;
    END IF;

    -- Locks, in the one order used everywhere (see above).
    SELECT s.watch_epoch, s.extract_version, s.keep_watchlist_hits INTO cur_epoch, cur_extr, keep
      FROM tt.grouping_state s FOR SHARE;
    IF NOT FOUND THEN
        -- No state yet (the worker has not started): nothing is provably
        -- current, and the protection is on, so nothing without a hit goes.
        cur_epoch := -1;
        cur_extr := 2147483647;
        keep := true;
    END IF;
    LOCK TABLE tt.ioc_hits IN SHARE MODE;
    LOCK TABLE tt.items IN SHARE ROW EXCLUSIVE MODE;

    DELETE FROM items i
     USING (SELECT t.id, t.fetched_at FROM items t
             WHERE t.fetched_at < cutoff
               AND NOT EXISTS (SELECT 1 FROM ioc_hits h WHERE h.item_id = t.id)
               AND (NOT keep
                    OR (NOT EXISTS (SELECT 1 FROM item_watch w WHERE w.item_id = t.id)
                        AND t.watch_epoch = cur_epoch
                        AND t.extracted_version >= cur_extr))
             ORDER BY t.fetched_at, t.id
             LIMIT max_rows) d
     WHERE i.id = d.id AND i.fetched_at = d.fetched_at;
    GET DIAGNOSTICS deleted = ROW_COUNT;

    -- Drop empty monthly partitions whose entire range is older than the
    -- cutoff (the DEFAULT partition is never dropped). A partition is dropped
    -- only when empty, so one that still holds a kept item stays. It is
    -- DETACHed first because the link tables' foreign keys attach to it.
    FOR part IN
        SELECT c.relname AS name,
               (regexp_match(
                   pg_get_expr(c.relpartbound, c.oid),
                   'TO \(''([^'']+)''\)'
               ))[1]::timestamptz AS upper_bound
        FROM pg_catalog.pg_inherits inh
        JOIN pg_catalog.pg_class c ON c.oid = inh.inhrelid
        JOIN pg_catalog.pg_class p ON p.oid = inh.inhparent
        JOIN pg_catalog.pg_namespace n ON n.oid = p.relnamespace
        WHERE n.nspname = 'tt'
          AND p.relname = 'items'
          AND c.relispartition
          AND pg_get_expr(c.relpartbound, c.oid) <> 'DEFAULT'
    LOOP
        IF part.upper_bound <= cutoff THEN
            EXECUTE format('SELECT count(*) FROM tt.%I', part.name) INTO cnt;
            IF cnt = 0 THEN
                EXECUTE format('ALTER TABLE tt.items DETACH PARTITION tt.%I', part.name);
                EXECUTE format('DROP TABLE tt.%I', part.name);
            END IF;
        END IF;
    END LOOP;

    RETURN deleted;
END
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION tt.retention_delete_items(interval, boolean, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.retention_delete_items(interval, boolean, integer) TO tt_worker;

-- Retention of the audit log. tt.audit_log stays append-only for every other
-- path: its trigger refuses UPDATE and DELETE unless the current user is
-- tt_migrate, which inside this SECURITY DEFINER function (owned by tt_migrate)
-- is the case. At most max_rows rows go per call.
-- +goose StatementBegin
CREATE FUNCTION tt.retention_delete_audit(older_than interval, max_rows integer DEFAULT 10000)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = tt, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    deleted bigint := 0;
BEGIN
    -- Refused outside READ COMMITTED, like retention_delete_items.
    IF current_setting('transaction_isolation') <> 'read committed' THEN
        RAISE EXCEPTION '%: must run in a READ COMMITTED transaction, not %', 'retention_delete_audit', current_setting('transaction_isolation');
    END IF;
    IF older_than IS NULL OR max_rows IS NULL THEN
        RAISE EXCEPTION 'retention_delete_audit: arguments must not be NULL';
    END IF;
    IF older_than < interval '30 days' THEN
        RAISE EXCEPTION 'retention_delete_audit: older_than must be at least 30 days (retention.audit_log minimum), got %', older_than;
    END IF;
    IF max_rows < 1 OR max_rows > 100000 THEN
        RAISE EXCEPTION 'retention_delete_audit: max_rows must be between 1 and 100000, got %', max_rows;
    END IF;
    DELETE FROM audit_log
     WHERE id IN (SELECT id FROM audit_log WHERE at < now() - older_than ORDER BY at, id LIMIT max_rows);
    GET DIAGNOSTICS deleted = ROW_COUNT;
    RETURN deleted;
END
$$;
-- +goose StatementEnd

REVOKE ALL ON FUNCTION tt.retention_delete_audit(interval, integer) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.retention_delete_audit(interval, integer) TO tt_worker;

-- +goose Down
DROP FUNCTION tt.retention_delete_audit(interval, integer);
DROP FUNCTION tt.retention_delete_items(interval, boolean, integer);
-- +goose StatementBegin
CREATE FUNCTION tt.retention_delete_items(older_than interval)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = tt, pg_temp
SET timezone = 'UTC'
AS $$
DECLARE
    cutoff  timestamptz := now() - older_than;
    deleted bigint := 0;
    part    record;
    cnt     bigint;
BEGIN
    IF older_than IS NULL THEN
        RAISE EXCEPTION 'retention_delete_items: older_than must not be NULL';
    END IF;
    IF older_than < interval '7 days' THEN
        RAISE EXCEPTION 'retention_delete_items: older_than must be at least 7 days (retention.items minimum), got %', older_than;
    END IF;
    LOCK TABLE tt.items IN SHARE ROW EXCLUSIVE MODE;
    DELETE FROM items i
    WHERE i.fetched_at < cutoff
      AND NOT EXISTS (SELECT 1 FROM ioc_hits h WHERE h.item_id = i.id);
    GET DIAGNOSTICS deleted = ROW_COUNT;
    FOR part IN
        SELECT c.relname AS name,
               (regexp_match(
                   pg_get_expr(c.relpartbound, c.oid),
                   'TO \(''([^'']+)''\)'
               ))[1]::timestamptz AS upper_bound
        FROM pg_catalog.pg_inherits inh
        JOIN pg_catalog.pg_class c ON c.oid = inh.inhrelid
        JOIN pg_catalog.pg_class p ON p.oid = inh.inhparent
        JOIN pg_catalog.pg_namespace n ON n.oid = p.relnamespace
        WHERE n.nspname = 'tt'
          AND p.relname = 'items'
          AND c.relispartition
          AND pg_get_expr(c.relpartbound, c.oid) <> 'DEFAULT'
    LOOP
        IF part.upper_bound <= cutoff THEN
            EXECUTE format('SELECT count(*) FROM tt.%I', part.name) INTO cnt;
            IF cnt = 0 THEN
                EXECUTE format('ALTER TABLE tt.items DETACH PARTITION tt.%I', part.name);
                EXECUTE format('DROP TABLE tt.%I', part.name);
            END IF;
        END IF;
    END LOOP;
    RETURN deleted;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION tt.retention_delete_items(interval) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION tt.retention_delete_items(interval) TO tt_worker;

DROP TRIGGER cves_vendors_products_changed ON tt.cves;
DROP FUNCTION tt.cves_mark_items_unwatched();
REVOKE SELECT ON tt.item_sources FROM tt_web;
DROP TABLE tt.retention_runs;
DROP TABLE tt.item_watch;
DROP TABLE tt.grouping_state;
DROP INDEX tt.items_watch_epoch_idx;
DROP INDEX tt.items_grouping_epoch_idx;
ALTER TABLE tt.items DROP COLUMN watch_epoch;
ALTER TABLE tt.items DROP COLUMN grouping_epoch;
