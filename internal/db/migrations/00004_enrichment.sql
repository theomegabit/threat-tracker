-- +goose Up
-- Enrichment: CVEs, threat actors/campaigns, ATT&CK techniques and IOCs,
-- plus the item link tables for each.

-- CVEs with CVSS/EPSS/KEV enrichment. The unique CVE identifier
-- ("CVE-2024-3400") is stored in cve_id; id is the surrogate key. (design §13
-- lists cves(id, ...) without naming a string column; cve_id carries the
-- regex-extracted identifier from §6.1.)
CREATE TABLE tt.cves (
    id              bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    cve_id          text NOT NULL UNIQUE,
    cvss_v3         numeric,
    cvss_v4         numeric,
    severity        text,
    cwe             text[] NOT NULL DEFAULT '{}',
    epss            numeric,
    epss_percentile numeric,
    kev             boolean NOT NULL DEFAULT false,
    kev_added_at    timestamptz,
    vendors         text[] NOT NULL DEFAULT '{}',
    products        text[] NOT NULL DEFAULT '{}',
    updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE tt.item_cves (
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    cve_id          bigint NOT NULL REFERENCES tt.cves (id) ON DELETE CASCADE,
    PRIMARY KEY (item_id, cve_id),
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);

-- Threat actors and campaigns; aliases fold to one canonical name (design §6.1).
CREATE TABLE tt.actors (
    id             bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    canonical_name text NOT NULL UNIQUE,
    aliases        text[] NOT NULL DEFAULT '{}',
    kind           text NOT NULL CHECK (kind IN ('group', 'campaign'))
);

CREATE TABLE tt.item_actors (
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    actor_id        bigint NOT NULL REFERENCES tt.actors (id) ON DELETE CASCADE,
    PRIMARY KEY (item_id, actor_id),
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);

-- ATT&CK techniques, referenced by their ID ("T1059.001"). There is no
-- techniques table: technique IDs are validated against bundled ATT&CK data at
-- extraction time (design §6.1), not stored as rows.
CREATE TABLE tt.item_techniques (
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    technique_id    text NOT NULL,
    PRIMARY KEY (item_id, technique_id),
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);

-- Indicators of compromise, normalized. (type, value_norm) is unique so a value
-- is stored once and linked from many items.
CREATE TABLE tt.iocs (
    id            bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
    type          text NOT NULL,
    value_norm    text NOT NULL,
    first_seen_at timestamptz NOT NULL DEFAULT now(),
    last_seen_at  timestamptz NOT NULL DEFAULT now(),
    UNIQUE (type, value_norm)
);

CREATE TABLE tt.item_iocs (
    item_id         bigint NOT NULL,
    item_fetched_at timestamptz NOT NULL,
    ioc_id          bigint NOT NULL REFERENCES tt.iocs (id) ON DELETE CASCADE,
    -- Extraction confidence for this (item, ioc) pairing.
    confidence      real,
    -- How the IOC was extracted from the item.
    source          text NOT NULL CHECK (source IN ('regex', 'llm')),
    PRIMARY KEY (item_id, ioc_id),
    FOREIGN KEY (item_id, item_fetched_at)
        REFERENCES tt.items (id, fetched_at) ON DELETE CASCADE
);

CREATE INDEX item_cves_cve_id_idx ON tt.item_cves (cve_id);
CREATE INDEX item_actors_actor_id_idx ON tt.item_actors (actor_id);
CREATE INDEX item_techniques_technique_id_idx ON tt.item_techniques (technique_id);
CREATE INDEX item_iocs_ioc_id_idx ON tt.item_iocs (ioc_id);
CREATE INDEX iocs_type_idx ON tt.iocs (type);

-- +goose Down
DROP TABLE tt.item_iocs;
DROP TABLE tt.item_techniques;
DROP TABLE tt.item_actors;
DROP TABLE tt.item_cves;
DROP TABLE tt.iocs;
DROP TABLE tt.actors;
DROP TABLE tt.cves;
