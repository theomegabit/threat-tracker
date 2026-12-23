-- +goose Up
-- Worker status for the secrets wizard and the locked banner (design §4.7, §8.5).
--
-- web cannot reach the worker (its health endpoint is loopback only) and a
-- locked worker has no database password, so the worker reports its state the
-- only way it can: while unlocked it refreshes a heartbeat here every few
-- seconds, and it marks itself locked when it goes back to locked (a sealing key
-- rotation or new keychain references). A stale heartbeat therefore means
-- "locked after a restart, or not running"; web shows the banner for both.
--
-- The secrets test runs in the worker, which holds the resolved values. It
-- records only counts and the YAML paths of unresolved references, never a
-- reference or a value. web asks for a test by inserting the one request row.

CREATE TABLE tt.worker_status (
    only_row            boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    heartbeat_at        timestamptz NOT NULL,
    locked              boolean NOT NULL DEFAULT false,
    secrets_test_at     timestamptz,
    secrets_test_ok     boolean,
    secrets_test_detail jsonb CHECK (secrets_test_detail IS NULL OR octet_length(secrets_test_detail::text) <= 16384)
);
GRANT SELECT ON tt.worker_status TO tt_web;
GRANT SELECT, INSERT, UPDATE ON tt.worker_status TO tt_worker;

-- At most one pending request: the table has one possible row. web names
-- nothing (the column is a constant); requested_at always comes from the
-- database.
CREATE TABLE tt.secrets_test_requests (
    only_row     boolean PRIMARY KEY DEFAULT true CHECK (only_row),
    requested_at timestamptz NOT NULL DEFAULT now()
);
GRANT INSERT (only_row) ON tt.secrets_test_requests TO tt_web;
GRANT SELECT, DELETE ON tt.secrets_test_requests TO tt_worker;

-- +goose Down
DROP TABLE tt.secrets_test_requests;
DROP TABLE tt.worker_status;
