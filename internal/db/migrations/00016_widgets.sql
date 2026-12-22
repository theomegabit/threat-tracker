-- +goose Up
-- Widget catalog (design §8.2): what the read-only widget queries and the live
-- refresh need, and nothing more. The web role already has SELECT on every
-- table the widgets read (00008_grants.sql, 00014_grouping_retention.sql), so
-- there is no grant here.

-- The KEV widget lists the CVEs added to the catalog in a window.
CREATE INDEX cves_kev_added_idx ON tt.cves (kev_added_at) WHERE kev;

-- Live refresh. Enrichment (NVD, EPSS, KEV) updates tt.cves from several places
-- in the worker; a statement-level trigger publishes one change notice on the
-- channel web already listens on (the worker's NOTIFY, so web gets no write
-- path). The notice carries no data: web turns it into a debounced "items"
-- event and the open pages read the widgets again. It fires only for the
-- columns a widget shows, not for bookkeeping columns such as epss_updated_at.
-- +goose StatementBegin
CREATE FUNCTION tt.cves_notify_changed() RETURNS trigger
    LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
    PERFORM pg_notify('tt_changes', '{"kind":"items","source_id":"enrichment"}');
    RETURN NULL;
END
$$;
-- +goose StatementEnd
CREATE TRIGGER cves_notify_changed
AFTER UPDATE OF cvss_v3, cvss_v4, severity, epss, epss_percentile, kev, kev_added_at ON tt.cves
FOR EACH STATEMENT EXECUTE FUNCTION tt.cves_notify_changed();

-- +goose Down
DROP TRIGGER cves_notify_changed ON tt.cves;
DROP FUNCTION tt.cves_notify_changed();
DROP INDEX tt.cves_kev_added_idx;
