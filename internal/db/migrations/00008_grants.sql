-- +goose Up
-- Role privileges, per the "Grants" section of the P1 DB contract (design §4.2).
--
-- tt_web and tt_worker start with no access to tt.* and receive exactly what is
-- listed here. ALTER DEFAULT PRIVILEGES is deliberately NOT used: every grant is
-- explicit. For the partitioned tt.items, privileges are granted on the parent
-- only — Postgres checks the parent's ACL when the table is accessed through the
-- parent (all app access does this), so the partitions created by
-- tt.ensure_item_partitions need no grants of their own, and that function adds
-- none.

-- ---------------------------------------------------------------------------
-- tt_web: reads collected data and runtime state; writes account/session data,
-- marks and tracked IOCs; appends to the audit log. Cannot write items or
-- lookup results (except marking a hit as seen).
-- ---------------------------------------------------------------------------

-- Collected data + runtime state (SELECT only).
GRANT SELECT ON tt.items, tt.cves, tt.actors, tt.iocs, tt.discussions,
    tt.item_cves, tt.item_actors, tt.item_techniques, tt.item_iocs,
    tt.source_state, tt.source_runs, tt.integration_state,
    tt.ioc_lookups, tt.ioc_hits
    TO tt_web;

-- Account/session data, marks and tracked IOCs: full DML.
GRANT SELECT, INSERT, UPDATE, DELETE ON tt.users, tt.webauthn_credentials,
    tt.sessions, tt.item_marks, tt.tracked_iocs
    TO tt_web;

-- audit_log: read + append (append-only enforced by trigger).
GRANT SELECT, INSERT ON tt.audit_log TO tt_web;

-- config_versions: append the record of a change (INSERT only; the UI reads
-- history from the audit log / config file, not from here).
GRANT INSERT ON tt.config_versions TO tt_web;

-- The one write tt_web has on lookup results: mark a hit as seen.
GRANT UPDATE (seen) ON tt.ioc_hits TO tt_web;

-- Sequence usage for the identity columns tt_web inserts into.
GRANT USAGE ON SEQUENCE tt.users_id_seq, tt.webauthn_credentials_id_seq,
    tt.tracked_iocs_id_seq, tt.audit_log_id_seq, tt.config_versions_id_seq
    TO tt_web;

-- ---------------------------------------------------------------------------
-- tt_worker: writes items, IOCs, enrichment, discussions, lookup results and
-- runtime state; reads tracked IOCs; appends to the audit log. No access at all
-- (not even SELECT) to users, webauthn_credentials, sessions.
-- ---------------------------------------------------------------------------

GRANT SELECT, INSERT, UPDATE, DELETE ON tt.items, tt.cves, tt.actors, tt.iocs,
    tt.discussions, tt.item_cves, tt.item_actors, tt.item_techniques,
    tt.item_iocs, tt.source_state, tt.source_runs, tt.integration_state,
    tt.ioc_lookups, tt.ioc_hits
    TO tt_worker;

-- tracked_iocs: read all columns, but only ever update the two re-check fields.
GRANT SELECT ON tt.tracked_iocs TO tt_worker;
GRANT UPDATE (last_checked_at, changed_at) ON tt.tracked_iocs TO tt_worker;

-- audit_log: append only (no SELECT; no UPDATE/DELETE — the trigger enforces the
-- latter for everyone but tt_migrate).
GRANT INSERT ON tt.audit_log TO tt_worker;

GRANT INSERT ON tt.config_versions TO tt_worker;

-- Sequence usage for the identity columns tt_worker inserts into.
GRANT USAGE ON SEQUENCE tt.items_id_seq, tt.source_runs_id_seq, tt.cves_id_seq,
    tt.actors_id_seq, tt.iocs_id_seq, tt.discussions_id_seq,
    tt.ioc_lookups_id_seq, tt.ioc_hits_id_seq, tt.audit_log_id_seq,
    tt.config_versions_id_seq
    TO tt_worker;

-- Defensive: tt_worker must have no access to account data, even if a future
-- migration or default grants it accidentally.
REVOKE ALL ON tt.users, tt.webauthn_credentials, tt.sessions FROM tt_worker;

-- ---------------------------------------------------------------------------
-- pg_trgm. deploy/postgres/initdb/10-roles.sh runs CREATE EXTENSION IF NOT
-- EXISTS pg_trgm SCHEMA tt as the superuser, so the extension and its
-- functions (similarity(), gin_trgm_ops) live in schema tt, owned by the
-- superuser. Functions in tt are executable by PUBLIC by default, and tt_web
-- and tt_worker have USAGE on tt (00001_extensions_schema.sql), so with
-- search_path = tt they can call similarity() for the title-similarity
-- grouping (design §7). Nothing needs granting here.
-- ---------------------------------------------------------------------------

-- +goose Down
REVOKE UPDATE (seen) ON tt.ioc_hits FROM tt_web;
REVOKE UPDATE (last_checked_at, changed_at) ON tt.tracked_iocs FROM tt_worker;
REVOKE ALL ON ALL TABLES IN SCHEMA tt FROM tt_web, tt_worker;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA tt FROM tt_web, tt_worker;
