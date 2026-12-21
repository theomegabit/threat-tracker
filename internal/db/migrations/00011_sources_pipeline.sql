-- +goose Up
-- Ingestion pipeline support (design §5): a connector cursor, duplicate counts
-- per run, the lookups cross-source dedupe needs, and the record of an item
-- seen again by another source.

-- A connector may keep one small cursor between runs (the NVD connector keeps
-- the end of the last time window it asked for). Nothing secret is stored here.
ALTER TABLE tt.source_state ADD COLUMN cursor text;

-- A fingerprint of the address the validators (etag, last_modified, cursor)
-- belong to. When a source's type or url changes in the config file the
-- stored validators are dropped instead of being sent to the new address.
ALTER TABLE tt.source_state ADD COLUMN fetch_key text;

-- Each run records how many entries were new and how many were already known.
ALTER TABLE tt.source_runs ADD COLUMN items_dup integer NOT NULL DEFAULT 0;

-- When this run scheduled the source's next one (after jitter, backoff and
-- Retry-After): the record of why a source is waiting.
ALTER TABLE tt.source_runs ADD COLUMN next_run_at timestamptz;

-- Dedupe looks an item up by its canonical-URL hash across every source (the
-- same story syndicated by two sources is one item), then by content hash.
CREATE INDEX items_url_hash_idx ON tt.items (url_hash);
CREATE INDEX items_content_hash_idx ON tt.items (content_hash);

-- A syndicated duplicate is stored once. item_sources records every other
-- source that carried it (the first source is items.source_id). Like the other
-- link tables it carries item_fetched_at so that it keeps an ON DELETE CASCADE
-- foreign key against the partitioned (id, fetched_at) primary key.
CREATE TABLE tt.item_sources (
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    source_id       text NOT NULL,
    seen_at         timestamptz NOT NULL DEFAULT now(),
    -- How the repeat was recognised: 'url' (same canonical URL) or 'content'.
    matched_by      text NOT NULL CHECK (matched_by IN ('url', 'content')),
    PRIMARY KEY (item_id, source_id),
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);

-- Every URL an item has been seen under. An item's own url_hash is in tt.items;
-- when a later entry is recognised as the same item by its content but came
-- under a different URL, that URL's hash is kept here, so a later fetch of that
-- URL is the same item even if its content has changed in the meantime. The
-- table is not partitioned, so the hash can be a real primary key.
CREATE TABLE tt.item_urls (
    url_hash        bytea PRIMARY KEY,
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);
CREATE INDEX item_urls_item_idx ON tt.item_urls (item_id, item_fetched_at);

GRANT SELECT ON tt.item_urls TO tt_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON tt.item_urls TO tt_worker;

-- "Poll now": web may only ask. It inserts the id of the source into this table
-- (one pending request per source) and the worker, which owns the job queue,
-- turns each request into a River job. web has no privilege on any river_ table.
CREATE TABLE tt.poll_requests (
    source_id    text PRIMARY KEY CHECK (length(source_id) BETWEEN 1 AND 128),
    requested_at timestamptz NOT NULL DEFAULT now()
);
GRANT INSERT ON tt.poll_requests TO tt_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON tt.poll_requests TO tt_worker;

-- A compromised web process could insert any number of distinct ids, and the
-- primary key bounds only duplicates. So the table holds at most 1000 pending
-- requests (far more than any configuration has sources): an insert beyond that
-- fails with a check violation, which the web API reports as "could not queue".
-- The bound is an atomic counter, not a count of the table: counting goes
-- through the caller's snapshot, which a REPEATABLE READ or SERIALIZABLE
-- transaction does not refresh, so concurrent inserters could each see room.
-- The single counter row is updated with UPDATE ... WHERE n < 1000, which takes
-- the row lock, waits for a concurrent holder and (under READ COMMITTED) looks
-- at the new value; under a stricter level it fails with a serialization error
-- instead of going over. The counter moves only with rows actually inserted (an
-- AFTER trigger does not fire for a conflicting row that ON CONFLICT skips) and
-- rows deleted. Nobody but the owner has any privilege on the counter table; the
-- trigger functions run as their owner (SECURITY DEFINER, pinned search_path,
-- schema-qualified names) because web may not read this table at all.
CREATE TABLE tt.poll_requests_pending (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    n        integer NOT NULL CHECK (n >= 0)
);
INSERT INTO tt.poll_requests_pending (n) SELECT count(*) FROM tt.poll_requests;
REVOKE ALL ON tt.poll_requests_pending FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION tt.poll_requests_cap() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tt AS $$
DECLARE
    taken integer;
BEGIN
    UPDATE tt.poll_requests_pending SET n = n + 1 WHERE n < 1000 RETURNING n INTO taken;
    IF taken IS NULL THEN
        RAISE EXCEPTION 'too many pending poll requests' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION tt.poll_requests_released() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tt AS $$
BEGIN
    UPDATE tt.poll_requests_pending
       SET n = GREATEST(n - (SELECT count(*) FROM old_rows)::integer, 0);
    RETURN NULL;
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION tt.poll_requests_emptied() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tt AS $$
BEGIN
    UPDATE tt.poll_requests_pending SET n = 0;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION tt.poll_requests_cap() FROM PUBLIC;
REVOKE ALL ON FUNCTION tt.poll_requests_released() FROM PUBLIC;
REVOKE ALL ON FUNCTION tt.poll_requests_emptied() FROM PUBLIC;
CREATE TRIGGER poll_requests_cap AFTER INSERT ON tt.poll_requests
    FOR EACH ROW EXECUTE FUNCTION tt.poll_requests_cap();
CREATE TRIGGER poll_requests_released AFTER DELETE ON tt.poll_requests
    REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION tt.poll_requests_released();
CREATE TRIGGER poll_requests_emptied AFTER TRUNCATE ON tt.poll_requests
    FOR EACH STATEMENT EXECUTE FUNCTION tt.poll_requests_emptied();

GRANT SELECT ON tt.item_sources TO tt_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON tt.item_sources TO tt_worker;

-- +goose Down
DROP TABLE tt.poll_requests;
DROP TABLE tt.poll_requests_pending;
DROP FUNCTION tt.poll_requests_cap();
DROP FUNCTION tt.poll_requests_released();
DROP FUNCTION tt.poll_requests_emptied();
DROP TABLE tt.item_urls;
DROP TABLE tt.item_sources;
DROP INDEX tt.items_content_hash_idx;
DROP INDEX tt.items_url_hash_idx;
ALTER TABLE tt.source_runs DROP COLUMN next_run_at;
ALTER TABLE tt.source_runs DROP COLUMN items_dup;
ALTER TABLE tt.source_state DROP COLUMN fetch_key;
ALTER TABLE tt.source_state DROP COLUMN cursor;
