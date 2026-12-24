-- +goose Up
-- Web search results (design §10, card #29).
--
-- A web result is a row of tt.discussions with platform 'web', under the same
-- unique key and pruning as a post (00020). It also carries the provider's
-- snippet, stored as plain text (at most 500 characters, the worker cleans it);
-- the other platforms leave it null.
--
-- No new grant: the grants of 00008 are on the table, so tt_web reads the new
-- column and tt_worker writes it.

ALTER TABLE tt.discussions ADD COLUMN snippet text;

-- +goose Down
ALTER TABLE tt.discussions DROP COLUMN snippet;
