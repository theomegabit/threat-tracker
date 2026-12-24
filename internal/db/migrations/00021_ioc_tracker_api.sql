-- +goose Up
-- IOC Tracker backend (design §8.6, §4.2): what the submit/list/hits API and the
-- re-check scheduler need on top of 00006 and 00008, and nothing more.
--
-- Roles after this migration (every GRANT/REVOKE is listed here):
--
--   tt_web    tracked_iocs  SELECT, DELETE (kept from 00008)
--                           INSERT only the columns a submission names
--                           UPDATE only the columns an edit, an archive or a
--                           re-check request changes
--                           (it can no longer write last_checked_at, changed_at,
--                           id, type, value_norm or added_*: those belong to the
--                           worker, or never change)
--             ioc_lookups, ioc_hits   SELECT; UPDATE (seen) on ioc_hits (kept)
--                           (no INSERT, no DELETE, no other UPDATE)
--   tt_worker tracked_iocs  SELECT; UPDATE (last_checked_at, changed_at) (kept)
--             ioc_lookups   SELECT, INSERT, DELETE (history pruning)
--             ioc_hits      SELECT, INSERT, DELETE
--                           (it loses the table-level UPDATE it had: a lookup
--                           result or a hit is never edited, only hits are
--                           marked seen, and that is web's column grant)
--
-- A re-check request is a timestamp web writes on the tracked IOC
-- (recheck_requested_at; the database stamps it now(), see the trigger). The worker looks for it; web holds no secret and has
-- no way out, so it cannot run a lookup itself.

ALTER TABLE tt.tracked_iocs ADD COLUMN recheck_requested_at timestamptz;

-- The request time is the database's, never the writer's: whatever value an
-- UPDATE sets, a new request is stamped now() (and clearing it is allowed). So
-- web cannot write a future time ('infinity') that would stay newer than every
-- lookup and re-check the indicator on every pass; a request is answered by the
-- next lookup and then spent.
-- +goose StatementBegin
CREATE FUNCTION tt.tracked_iocs_recheck_now() RETURNS trigger
    LANGUAGE plpgsql AS $$
BEGIN
    IF NEW.recheck_requested_at IS DISTINCT FROM OLD.recheck_requested_at AND NEW.recheck_requested_at IS NOT NULL THEN
        NEW.recheck_requested_at := now();
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER tracked_iocs_recheck_now BEFORE UPDATE OF recheck_requested_at ON tt.tracked_iocs
    FOR EACH ROW EXECUTE FUNCTION tt.tracked_iocs_recheck_now();

-- Bounds the API enforces are repeated here, so a compromised web process
-- cannot store more than the API would. (The table is empty or holds rows that
-- already satisfy them: nothing wrote to it before this card.)
-- +goose StatementBegin
CREATE FUNCTION tt.tags_ok(tags text[]) RETURNS boolean
    LANGUAGE sql IMMUTABLE PARALLEL SAFE AS $$
    SELECT cardinality(tags) <= 20
       AND NOT EXISTS (SELECT 1 FROM unnest(tags) AS t(x) WHERE x IS NULL OR length(x) NOT BETWEEN 1 AND 64)
$$;
-- +goose StatementEnd

ALTER TABLE tt.tracked_iocs
    ADD CONSTRAINT tracked_iocs_type_check CHECK (type IN
        ('ipv4', 'ipv6', 'domain', 'url', 'email', 'md5', 'sha1', 'sha256', 'sha512', 'asn', 'btc', 'eth', 'xmr')),
    ADD CONSTRAINT tracked_iocs_value_check CHECK (length(value_norm) BETWEEN 1 AND 2048),
    ADD CONSTRAINT tracked_iocs_interval_check CHECK (recheck_interval BETWEEN interval '1 hour' AND interval '30 days'),
    ADD CONSTRAINT tracked_iocs_tags_check CHECK (tt.tags_ok(tags)),
    ADD CONSTRAINT tracked_iocs_notes_check CHECK (notes IS NULL OR length(notes) <= 4000),
    ADD CONSTRAINT tracked_iocs_case_check CHECK (case_name IS NULL OR length(case_name) <= 200);

-- A lookup result is bounded too: the error is a fixed category, the raw
-- answer is kept only when small.
ALTER TABLE tt.ioc_lookups
    ADD CONSTRAINT ioc_lookups_error_check CHECK (error IS NULL OR length(error) <= 120),
    ADD CONSTRAINT ioc_lookups_provider_check CHECK (length(provider) BETWEEN 1 AND 64),
    ADD CONSTRAINT ioc_lookups_raw_check CHECK (raw_json IS NULL OR pg_column_size(raw_json) <= 65536);

-- Lists: unseen hits first, and the due scan of the re-check scheduler.
CREATE INDEX ioc_hits_unseen_idx ON tt.ioc_hits (at DESC) WHERE NOT seen;
CREATE INDEX tracked_iocs_due_idx ON tt.tracked_iocs (status, share) WHERE status = 'active' AND share;

-- ── web: columns, not the whole table ────────────────────────────────────
REVOKE INSERT, UPDATE ON tt.tracked_iocs FROM tt_web;
GRANT INSERT (type, value_norm, tags, notes, case_name, share, recheck_interval, status, added_by)
    ON tt.tracked_iocs TO tt_web;
GRANT UPDATE (tags, notes, case_name, share, recheck_interval, status, recheck_requested_at)
    ON tt.tracked_iocs TO tt_web;

-- ── worker: lookups and hits are written once, never edited ──────────────
REVOKE UPDATE ON tt.ioc_lookups, tt.ioc_hits FROM tt_worker;

-- +goose Down
GRANT UPDATE ON tt.ioc_lookups, tt.ioc_hits TO tt_worker;
REVOKE INSERT (type, value_norm, tags, notes, case_name, share, recheck_interval, status, added_by) ON tt.tracked_iocs FROM tt_web;
REVOKE UPDATE (tags, notes, case_name, share, recheck_interval, status, recheck_requested_at) ON tt.tracked_iocs FROM tt_web;
GRANT INSERT, UPDATE ON tt.tracked_iocs TO tt_web;
DROP INDEX tt.tracked_iocs_due_idx;
DROP INDEX tt.ioc_hits_unseen_idx;
ALTER TABLE tt.ioc_lookups
    DROP CONSTRAINT ioc_lookups_raw_check,
    DROP CONSTRAINT ioc_lookups_provider_check,
    DROP CONSTRAINT ioc_lookups_error_check;
ALTER TABLE tt.tracked_iocs
    DROP CONSTRAINT tracked_iocs_case_check,
    DROP CONSTRAINT tracked_iocs_notes_check,
    DROP CONSTRAINT tracked_iocs_tags_check,
    DROP CONSTRAINT tracked_iocs_interval_check,
    DROP CONSTRAINT tracked_iocs_value_check,
    DROP CONSTRAINT tracked_iocs_type_check;
DROP FUNCTION tt.tags_ok(text[]);
DROP TRIGGER tracked_iocs_recheck_now ON tt.tracked_iocs;
DROP FUNCTION tt.tracked_iocs_recheck_now();
ALTER TABLE tt.tracked_iocs DROP COLUMN recheck_requested_at;
