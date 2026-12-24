-- +goose Up
-- IOC lookup providers (design §10.1): the times of a provider's requests in the
-- last minute, for its per-minute limit, in its state row ("ioc:<provider>").
-- The worker already reads and writes this table (00008); web only reads it.

ALTER TABLE tt.integration_state ADD COLUMN recent_calls timestamptz[] NOT NULL DEFAULT '{}';

-- +goose Down
ALTER TABLE tt.integration_state DROP COLUMN recent_calls;
