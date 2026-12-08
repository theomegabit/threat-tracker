-- +goose Up
-- Preserve go-webauthn's credential flags (notably immutable backup eligibility)
-- and attestation metadata. The normalized ID/key/counter columns remain used
-- for uniqueness and atomic counter checks. Existing table grants cover record.
ALTER TABLE tt.webauthn_credentials ADD COLUMN record jsonb NOT NULL DEFAULT '{}';
GRANT SELECT, INSERT, UPDATE, DELETE ON tt.webauthn_credentials TO tt_web;
REVOKE ALL ON tt.webauthn_credentials FROM tt_worker;

-- Re-authentication freshness is persisted for deterministic expiry and revocation.
ALTER TABLE tt.sessions ADD COLUMN reauth_at timestamptz;

-- +goose Down
ALTER TABLE tt.sessions DROP COLUMN reauth_at;
ALTER TABLE tt.webauthn_credentials DROP COLUMN record;
