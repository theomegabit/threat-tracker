-- +goose Up
-- Extraction (design §6): which items have been extracted. The reference data
-- the extractor matches against is bundled in the binary and is not stored here.

-- The version of the extractor that last processed the item (0: never). The
-- extraction stage sets it after it has written the item's links; the backfill
-- job picks up every item whose version is below the current one, so raising the
-- constant in the code re-extracts everything. The column default is a metadata
-- change only (no table rewrite).
ALTER TABLE tt.items ADD COLUMN extracted_version integer NOT NULL DEFAULT 0;
CREATE INDEX items_extracted_version_idx ON tt.items (extracted_version, id);

-- +goose Down
DROP INDEX tt.items_extracted_version_idx;
ALTER TABLE tt.items DROP COLUMN extracted_version;
