-- +goose Up
-- Vulnerability enrichment (design §6.1): when each CVE was last looked up, so
-- the worker re-queries only CVEs that are new or older than the configured TTL
-- and does not ask again about a CVE the NVD does not know. The values
-- themselves (cvss, cwe, epss, kev, vendors, products) are the columns the
-- cves table already has.

-- When the NVD was last asked about the CVE (NULL: never) and what it said:
-- 'ok' (the record was read) or 'not_found' (cached so it is not re-queried
-- every cycle).
ALTER TABLE tt.cves ADD COLUMN nvd_checked_at timestamptz;
ALTER TABLE tt.cves ADD COLUMN nvd_status text CHECK (nvd_status IN ('ok', 'not_found'));
-- When the EPSS score was last refreshed (NULL: never) and when the row was last
-- compared with the KEV catalog (NULL: never). They let a CVE that arrived after
-- the daily run be picked up without waiting for the next one.
ALTER TABLE tt.cves ADD COLUMN epss_updated_at timestamptz;
ALTER TABLE tt.cves ADD COLUMN kev_checked_at timestamptz;

-- Candidate queries order by how recently a CVE was seen and filter on these.
CREATE INDEX cves_nvd_checked_idx ON tt.cves (nvd_checked_at NULLS FIRST);
CREATE INDEX cves_epss_updated_idx ON tt.cves (epss_updated_at NULLS FIRST);
-- The NVD lookup serves the CVEs of the newest items first.
CREATE INDEX item_cves_cve_seen_idx ON tt.item_cves (cve_id, item_fetched_at);

-- tt_worker already has SELECT, INSERT, UPDATE and DELETE on tt.cves
-- (00008_grants.sql); new columns need no further grant.

-- +goose Down
DROP INDEX tt.item_cves_cve_seen_idx;
DROP INDEX tt.cves_epss_updated_idx;
DROP INDEX tt.cves_nvd_checked_idx;
ALTER TABLE tt.cves DROP COLUMN kev_checked_at;
ALTER TABLE tt.cves DROP COLUMN epss_updated_at;
ALTER TABLE tt.cves DROP COLUMN nvd_status;
ALTER TABLE tt.cves DROP COLUMN nvd_checked_at;
