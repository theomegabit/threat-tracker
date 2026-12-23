-- +goose Up
-- Integration framework (design §10, §4.2): what the Test button needs, and
-- nothing more.
--
-- web holds no secret and has no egress, so "Test" cannot run in web. It asks:
-- web inserts the integration's id into tt.integration_test_requests and the
-- worker, which holds the secrets and the egress client, runs the test and
-- records the outcome in tt.integration_state (last_test_at, last_test_result).
-- web already has SELECT on tt.integration_state (00008_grants.sql), which
-- covers the new columns; it gains no UPDATE on it.

ALTER TABLE tt.integration_state
    ADD COLUMN last_test_at     timestamptz,
    ADD COLUMN last_test_result text;

-- One pending request per integration (the primary key). Like poll_requests
-- (00011), the table holds at most 100 pending rows however many distinct ids
-- a compromised web process invents, bounded by an atomic counter that only
-- the owner can touch (see 00011_sources_pipeline.sql for why a counter and
-- not a count of the table).
CREATE TABLE tt.integration_test_requests (
    integration_id text PRIMARY KEY CHECK (length(integration_id) BETWEEN 1 AND 64),
    requested_at   timestamptz NOT NULL DEFAULT now()
);
-- web may name the integration only: requested_at always comes from the
-- database (DEFAULT now()), so the worker's requeue grace can trust it.
GRANT INSERT (integration_id) ON tt.integration_test_requests TO tt_web;
GRANT SELECT, INSERT, UPDATE, DELETE ON tt.integration_test_requests TO tt_worker;

CREATE TABLE tt.integration_test_requests_pending (
    only_row boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    n        integer NOT NULL CHECK (n >= 0)
);
INSERT INTO tt.integration_test_requests_pending (n) SELECT count(*) FROM tt.integration_test_requests;
REVOKE ALL ON tt.integration_test_requests_pending FROM PUBLIC;

-- +goose StatementBegin
CREATE FUNCTION tt.integration_test_requests_cap() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tt AS $$
DECLARE
    taken integer;
BEGIN
    UPDATE tt.integration_test_requests_pending SET n = n + 1 WHERE n < 100 RETURNING n INTO taken;
    IF taken IS NULL THEN
        RAISE EXCEPTION 'too many pending integration test requests' USING ERRCODE = 'check_violation';
    END IF;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION tt.integration_test_requests_released() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tt AS $$
BEGIN
    UPDATE tt.integration_test_requests_pending
       SET n = GREATEST(n - (SELECT count(*) FROM old_rows)::integer, 0);
    RETURN NULL;
END
$$;
-- +goose StatementEnd
-- +goose StatementBegin
CREATE FUNCTION tt.integration_test_requests_emptied() RETURNS trigger
    LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, tt AS $$
BEGIN
    UPDATE tt.integration_test_requests_pending SET n = 0;
    RETURN NULL;
END
$$;
-- +goose StatementEnd
REVOKE ALL ON FUNCTION tt.integration_test_requests_cap() FROM PUBLIC;
REVOKE ALL ON FUNCTION tt.integration_test_requests_released() FROM PUBLIC;
REVOKE ALL ON FUNCTION tt.integration_test_requests_emptied() FROM PUBLIC;
CREATE TRIGGER integration_test_requests_cap AFTER INSERT ON tt.integration_test_requests
    FOR EACH ROW EXECUTE FUNCTION tt.integration_test_requests_cap();
CREATE TRIGGER integration_test_requests_released AFTER DELETE ON tt.integration_test_requests
    REFERENCING OLD TABLE AS old_rows
    FOR EACH STATEMENT EXECUTE FUNCTION tt.integration_test_requests_released();
CREATE TRIGGER integration_test_requests_emptied AFTER TRUNCATE ON tt.integration_test_requests
    FOR EACH STATEMENT EXECUTE FUNCTION tt.integration_test_requests_emptied();

-- +goose Down
DROP TABLE tt.integration_test_requests;
DROP TABLE tt.integration_test_requests_pending;
DROP FUNCTION tt.integration_test_requests_cap();
DROP FUNCTION tt.integration_test_requests_released();
DROP FUNCTION tt.integration_test_requests_emptied();
ALTER TABLE tt.integration_state DROP COLUMN last_test_at, DROP COLUMN last_test_result;
