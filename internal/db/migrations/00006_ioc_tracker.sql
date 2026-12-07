-- +goose Up
-- IOC Tracker (design §8.6): tracked indicators, per-provider lookup results,
-- and hits (feed mentions or lookup changes).

CREATE TABLE tt.tracked_iocs (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    type            text NOT NULL,
    value_norm      text NOT NULL,
    tags            text[] NOT NULL DEFAULT '{}',
    notes           text,
    case_name       text,
    share           boolean NOT NULL DEFAULT false,
    recheck_interval interval NOT NULL DEFAULT interval '24 hours',
    status          text NOT NULL DEFAULT 'active'
                     CHECK (status IN ('active', 'archived')),
    added_at        timestamptz NOT NULL DEFAULT now(),
    added_by        bigint NOT NULL REFERENCES tt.users (id),
    last_checked_at timestamptz,
    changed_at      timestamptz,
    UNIQUE (type, value_norm)
);

CREATE TABLE tt.ioc_lookups (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tracked_ioc_id bigint NOT NULL REFERENCES tt.tracked_iocs (id) ON DELETE CASCADE,
    provider       text NOT NULL,
    checked_at     timestamptz NOT NULL DEFAULT now(),
    verdict        text,
    score          numeric,
    summary_json   jsonb,
    raw_json       jsonb,
    error          text
);

CREATE INDEX ioc_lookups_tracked_ioc_id_idx
    ON tt.ioc_lookups (tracked_ioc_id, provider, checked_at);

CREATE TABLE tt.ioc_hits (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    tracked_ioc_id bigint NOT NULL REFERENCES tt.tracked_iocs (id) ON DELETE CASCADE,
    kind           text NOT NULL CHECK (kind IN ('feed-mention', 'lookup-change')),
    -- item_id is a plain reference, not a foreign key. items is partitioned by
    -- fetched_at (its PK is (id, fetched_at)), and a feed-mention hit must
    -- survive item deletion anyway: retention keeps watchlist-hit items (see
    -- tt.retention_delete_items), so a cascading FK here would be wrong.
    item_id        bigint,
    lookup_id      bigint REFERENCES tt.ioc_lookups (id) ON DELETE CASCADE,
    at             timestamptz NOT NULL DEFAULT now(),
    seen           boolean NOT NULL DEFAULT false
);

CREATE INDEX ioc_hits_tracked_ioc_id_idx ON tt.ioc_hits (tracked_ioc_id, at);
CREATE INDEX ioc_hits_item_id_idx ON tt.ioc_hits (item_id);

-- +goose Down
DROP TABLE tt.ioc_hits;
DROP TABLE tt.ioc_lookups;
DROP TABLE tt.tracked_iocs;
