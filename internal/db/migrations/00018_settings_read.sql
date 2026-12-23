-- +goose Up
-- The Settings → Config file page (design §8.5) shows when the config file was
-- last changed and from where (the UI or a hand edit on disk). web can only
-- append to tt.config_versions today; this lets it read the four columns the
-- page needs. The diff column stays unreadable to web, and so does every
-- other privilege: web still cannot UPDATE or DELETE, and SELECT * is still
-- refused (it names the diff column).
GRANT SELECT (id, at, origin, file_hash) ON tt.config_versions TO tt_web;

-- +goose Down
REVOKE SELECT (id, at, origin, file_hash) ON tt.config_versions FROM tt_web;
