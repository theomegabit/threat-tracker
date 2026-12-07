-- +goose Up
-- Configuration change history and the append-only audit log.

CREATE TABLE tt.config_versions (
    id        bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at        timestamptz NOT NULL DEFAULT now(),
    actor     text NOT NULL,
    origin    text NOT NULL CHECK (origin IN ('ui', 'disk')),
    file_hash text NOT NULL,
    diff      text
);

CREATE TABLE tt.audit_log (
    id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    at          timestamptz NOT NULL DEFAULT now(),
    -- user_id is a plain bigint, deliberately not a foreign key. User IDs are
    -- never reused, and the audit row must keep the original ID after the user
    -- is deleted: an ON DELETE SET NULL would rewrite the append-only audit log.
    -- The trigger below still forbids UPDATE and DELETE for everyone but
    -- tt_migrate.
    user_id     bigint,
    action      text NOT NULL,
    target      text,
    detail_json jsonb,
    ip          inet
);

CREATE INDEX audit_log_at_idx ON tt.audit_log (at);
CREATE INDEX audit_log_user_id_idx ON tt.audit_log (user_id);

-- audit_log is append-only (design §4.8): UPDATE/DELETE raise unless the
-- session user is tt_migrate. tt_web may INSERT and SELECT; tt_worker may only
-- INSERT (see 00008_grants.sql).
-- +goose StatementBegin
CREATE FUNCTION tt.audit_log_disallow_write()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = tt, pg_temp
AS $$
BEGIN
    IF current_user <> 'tt_migrate' THEN
        RAISE EXCEPTION 'tt.audit_log is append-only: % is not allowed for role %',
            TG_OP, current_user;
    END IF;
    IF TG_OP = 'DELETE' THEN
        RETURN OLD;
    END IF;
    RETURN NEW;
END
$$;
-- +goose StatementEnd

CREATE TRIGGER audit_log_no_update_delete
BEFORE UPDATE OR DELETE ON tt.audit_log
FOR EACH ROW EXECUTE FUNCTION tt.audit_log_disallow_write();

-- +goose Down
DROP TRIGGER audit_log_no_update_delete ON tt.audit_log;
DROP FUNCTION tt.audit_log_disallow_write();
DROP TABLE tt.audit_log;
DROP TABLE tt.config_versions;
