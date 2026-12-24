-- +goose Up
-- Discussion clients (design §10, card #28).
--
-- A post is stored once per group and platform: the same URL found again by a
-- later pass updates its row (score, title) instead of adding another. Only
-- posts with an http(s) URL are stored (the worker checks), so the URL is part
-- of the key.
--
-- Posts of a social query (X, Bluesky, Mastodon) use the group key
-- "social:<query>"; the key of an item's discussion is a CVE ID or a canonical
-- URL, which never starts with "social:", so the two never mix.
--
-- No new grant: tt_web already has SELECT on tt.discussions (00008) and
-- tt_worker has SELECT, INSERT, UPDATE and DELETE (the DELETE prunes old rows).

CREATE UNIQUE INDEX discussions_group_platform_url_key ON tt.discussions (group_key, platform, url);

-- The read side lists the newest posts of a window, and the worker prunes by age.
CREATE INDEX discussions_fetched_at_idx ON tt.discussions (fetched_at DESC);

-- +goose Down
DROP INDEX tt.discussions_fetched_at_idx;
DROP INDEX tt.discussions_group_platform_url_key;
