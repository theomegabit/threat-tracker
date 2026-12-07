-- +goose Up
-- Discussion results (one row per external post) and per-integration runtime
-- state. discussions.group_key links a post to the group it was looked up for
-- (a CVE ID, or a canonical URL plus key title terms — design §10).

CREATE TABLE tt.discussions (
    id         bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    group_key  text NOT NULL,
    platform   text NOT NULL,
    url        text,
    title      text,
    author     text,
    score      numeric,
    posted_at  timestamptz,
    fetched_at timestamptz NOT NULL DEFAULT now()
);

CREATE INDEX discussions_group_key_idx ON tt.discussions (group_key);

-- Per-integration daily/usage counters and last error. integration_id matches
-- the config file's integrations[].id and has no foreign key (configuration is
-- not in the database).
CREATE TABLE tt.integration_state (
    integration_id text PRIMARY KEY,
    calls_today    integer NOT NULL DEFAULT 0,
    tokens_month   bigint NOT NULL DEFAULT 0,
    est_cost_month numeric NOT NULL DEFAULT 0,
    last_run_at    timestamptz,
    last_error     text
);

-- +goose Down
DROP TABLE tt.integration_state;
DROP TABLE tt.discussions;
