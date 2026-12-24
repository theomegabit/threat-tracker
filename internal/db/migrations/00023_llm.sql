-- +goose Up
-- AI/LLM providers and features (design §11, §4.2, §4.5).
--
-- Roles after this migration (every GRANT is listed here):
--
--   tt_web    llm_results, llm_usage, llm_provider_state   SELECT
--             llm_test_requests                            INSERT (provider)
--             (no access to llm_attempts; it can write no result, no count
--             and no model list)
--   tt_worker llm_results      SELECT, INSERT, DELETE (a result is written
--                              once, never edited)
--             llm_attempts     SELECT, INSERT, UPDATE, DELETE
--             llm_usage        SELECT, INSERT, UPDATE
--             llm_provider_state  SELECT, INSERT, UPDATE
--             llm_test_requests   SELECT, DELETE, INSERT, UPDATE (requeue)
--
-- Daily call caps are counted in tt.integration_state (ids "llm:<feature>"),
-- which both roles can already use as they need (00008). Summaries are also
-- copied to tt.items.summary_llm, which the worker already writes.

CREATE TABLE tt.llm_results (
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    feature         text NOT NULL CHECK (feature IN ('summaries', 'extraction_review', 'tagging')),
    provider        text NOT NULL CHECK (provider IN ('anthropic', 'openai', 'xai', 'gemini', 'compatible')),
    model           text NOT NULL CHECK (length(model) BETWEEN 1 AND 128),
    created_at      timestamptz NOT NULL DEFAULT now(),
    result          jsonb NOT NULL CHECK (pg_column_size(result) <= 65536),
    PRIMARY KEY (item_id, feature),
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);

-- An item that was tried and gave nothing: so a bad answer is not asked for
-- (and paid for) again and again.
CREATE TABLE tt.llm_attempts (
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    feature         text NOT NULL CHECK (feature IN ('summaries', 'extraction_review', 'tagging')),
    attempts        integer NOT NULL,
    last_at         timestamptz NOT NULL,
    PRIMARY KEY (item_id, feature),
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);

-- One row per provider and UTC month (month is its first day). reserved holds
-- the worst case of the calls in flight; blocked_budget is the budget that
-- refused a call, so the provider stays paused until the month ends or the
-- budget is changed.
CREATE TABLE tt.llm_usage (
    provider        text NOT NULL CHECK (provider IN ('anthropic', 'openai', 'xai', 'gemini', 'compatible')),
    month           date NOT NULL,
    input_tokens    bigint NOT NULL DEFAULT 0,
    output_tokens   bigint NOT NULL DEFAULT 0,
    reserved_tokens bigint NOT NULL DEFAULT 0,
    calls           bigint NOT NULL DEFAULT 0,
    blocked_budget  bigint,
    PRIMARY KEY (provider, month)
);

CREATE TABLE tt.llm_provider_state (
    provider         text PRIMARY KEY CHECK (provider IN ('anthropic', 'openai', 'xai', 'gemini', 'compatible')),
    last_run_at      timestamptz,
    last_error       text CHECK (last_error IS NULL OR length(last_error) <= 120),
    last_test_at     timestamptz,
    last_test_result text CHECK (last_test_result IS NULL OR length(last_test_result) <= 120),
    models           jsonb CHECK (models IS NULL OR pg_column_size(models) <= 131072)
);

-- web cannot run a test (no secret, no egress): it asks, the worker answers.
-- The primary key and the CHECK bound the table at five rows.
CREATE TABLE tt.llm_test_requests (
    provider     text PRIMARY KEY CHECK (provider IN ('anthropic', 'openai', 'xai', 'gemini', 'compatible')),
    requested_at timestamptz NOT NULL DEFAULT now()
);

GRANT SELECT ON tt.llm_results, tt.llm_usage, tt.llm_provider_state TO tt_web;
GRANT INSERT (provider) ON tt.llm_test_requests TO tt_web;
GRANT SELECT, INSERT, DELETE ON tt.llm_results TO tt_worker;
GRANT SELECT, INSERT, UPDATE, DELETE ON tt.llm_attempts, tt.llm_test_requests TO tt_worker;
GRANT SELECT, INSERT, UPDATE ON tt.llm_usage, tt.llm_provider_state TO tt_worker;

-- +goose Down
DROP TABLE tt.llm_test_requests;
DROP TABLE tt.llm_provider_state;
DROP TABLE tt.llm_usage;
DROP TABLE tt.llm_attempts;
DROP TABLE tt.llm_results;
