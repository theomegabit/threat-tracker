-- +goose Up
-- Bootstrap preconditions.
--
-- The superuser init script deploy/postgres/initdb/10-roles.sh owns ALL
-- bootstrap: it creates the roles, creates schema tt owned by tt_migrate,
-- installs the pg_trgm extension in schema tt, locks down the public schema and
-- sets search_path on every role. Migrations assume all of that is already in
-- place (tt_migrate is not superuser and cannot do it itself, and the runner
-- does not create schemas either).
--
-- This migration therefore creates nothing: it verifies the bootstrap, fails
-- loudly with a message naming the init script if a piece is missing, and grants
-- the two runtime roles USAGE on schema tt.

-- +goose StatementBegin
DO $$
DECLARE
    tt_owner text;
    trgm_ns  text;
BEGIN
    SELECT r.rolname
      INTO tt_owner
      FROM pg_catalog.pg_namespace n
      JOIN pg_catalog.pg_roles r ON r.oid = n.nspowner
     WHERE n.nspname = 'tt';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'schema tt is missing: deploy/postgres/initdb/10-roles.sh must create it as the postgres superuser before migrations run';
    END IF;

    IF tt_owner <> 'tt_migrate' THEN
        RAISE EXCEPTION 'schema tt must be owned by tt_migrate (currently owned by %): deploy/postgres/initdb/10-roles.sh must create it with AUTHORIZATION tt_migrate', tt_owner;
    END IF;

    SELECT n.nspname
      INTO trgm_ns
      FROM pg_catalog.pg_extension e
      JOIN pg_catalog.pg_namespace n ON n.oid = e.extnamespace
     WHERE e.extname = 'pg_trgm';

    IF NOT FOUND THEN
        RAISE EXCEPTION 'pg_trgm extension is missing: deploy/postgres/initdb/10-roles.sh must CREATE EXTENSION pg_trgm SCHEMA tt as the postgres superuser';
    END IF;

    IF trgm_ns <> 'tt' THEN
        RAISE EXCEPTION 'pg_trgm extension is installed in schema %, not tt: deploy/postgres/initdb/10-roles.sh must CREATE EXTENSION pg_trgm SCHEMA tt', trgm_ns;
    END IF;
END
$$;
-- +goose StatementEnd

GRANT USAGE ON SCHEMA tt TO tt_web, tt_worker;

-- +goose Down
-- The schema and extension are owned by the init script, not by this migration,
-- so the rollback only takes back what Up granted.
REVOKE USAGE ON SCHEMA tt FROM tt_web, tt_worker;
