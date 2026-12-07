-- +goose Up
-- Identity: users, their WebAuthn credentials and server-side sessions.
-- tt_worker has no access to any of these tables (see 00008_grants.sql).

CREATE TABLE tt.users (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    username      text NOT NULL UNIQUE,
    -- Argon2id password hash (design §4.3). NULL when the account is
    -- passkey-only and has no password.
    password_hash text,
    -- Per-user sign-in mode: password+passkey (2FA) or passkey-only.
    auth_mode     text NOT NULL CHECK (auth_mode IN ('password+passkey', 'passkey-only')),
    created_at    timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tt.webauthn_credentials (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    user_id       bigint NOT NULL REFERENCES tt.users (id) ON DELETE CASCADE,
    -- go-webauthn credential ID (raw bytes, not the base64url form).
    credential_id bytea NOT NULL UNIQUE,
    -- CBOR-encoded public key.
    public_key    bytea NOT NULL,
    sign_count    bigint NOT NULL DEFAULT 0,
    transports    text[] NOT NULL DEFAULT '{}',
    name          text,
    created_at    timestamptz NOT NULL DEFAULT now()
);

-- Sessions are keyed by the SHA-256 hash of the random 256-bit session ID
-- (design §4.3), so a leaked database dump cannot be replayed as a live session.
CREATE TABLE tt.sessions (
    id_hash      bytea PRIMARY KEY,
    user_id      bigint NOT NULL REFERENCES tt.users (id) ON DELETE CASCADE,
    created_at   timestamptz NOT NULL DEFAULT now(),
    last_seen_at timestamptz NOT NULL DEFAULT now(),
    expires_at   timestamptz NOT NULL,
    ip           inet,
    user_agent   text
);

CREATE INDEX sessions_user_id_idx ON tt.sessions (user_id);
CREATE INDEX sessions_expires_at_idx ON tt.sessions (expires_at);

-- +goose Down
DROP TABLE tt.sessions;
DROP TABLE tt.webauthn_credentials;
DROP TABLE tt.users;
