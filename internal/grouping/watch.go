package grouping

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// MaxWatchTerms bounds each watchlist list (the configuration is refused above
// it), so one evaluation stays cheap.
const MaxWatchTerms = 500

// watchBatch is how many items one evaluation statement takes.
const watchBatch = 100

// watchTimeout bounds one evaluation transaction (the pass budget bounds it
// further).
const watchTimeout = 10 * time.Second

// watchHash fingerprints the watchlist: a change starts a new epoch.
func watchHash(w config.Watchlist) string {
	h := sha256.New()
	for _, list := range [][]string{w.Keywords, w.Vendors, w.Products, w.CVEs, w.Actors} {
		for _, s := range list {
			h.Write([]byte(strings.ToLower(strings.TrimSpace(s))))
			h.Write([]byte{0})
		}
		h.Write([]byte{1})
	}
	return hex.EncodeToString(h.Sum(nil))
}

// norm folds a term for comparison: lower case, surrounding space gone, one
// space in place of underscores (the NVD writes vendors as palo_alto_networks).
func norm(s string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(s)), "_", " ")
}

// terms returns the non-empty, folded, de-duplicated, capped terms of a list.
func terms(in []string, fold func(string) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		t := fold(s)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		out = append(out, t)
		if len(out) == MaxWatchTerms {
			break
		}
	}
	sort.Strings(out)
	return out
}

// keywordPattern matches the keyword as a whole word (or phrase), case
// insensitively: it may not touch a letter, digit or underscore on either side.
func keywordPattern(k string) string {
	return `(^|[^[:alnum:]_])` + regexp.QuoteMeta(k) + `($|[^[:alnum:]_])`
}

// errStaleWatch means the stored watchlist state no longer stands for the
// watchlist the caller evaluated: nothing was written.
var errStaleWatch = errors.New("watchlist state moved on")

// watchPending checks up to passMax*2 items whose watch result is not current
// (epoch below the current one, or reset by extraction or a CVE change) and that
// are extracted at the current version, newest first, stopping at the pass
// deadline. It returns how many it handled. It only speeds the work up:
// retention does not rely on it (the retention function checks for itself).
func (e *Engine) watchPending(ctx context.Context, w config.Watchlist, ep epochs) int {
	if ep.watch <= 0 {
		return 0
	}
	deadline := time.Now().Add(passBudget)
	done := 0
	for done < passMax*2 && time.Now().Before(deadline) && ctx.Err() == nil {
		rows, err := e.Pool.Query(ctx, `SELECT i.id, i.fetched_at FROM tt.items i, tt.grouping_state s
			WHERE i.watch_epoch < $1 AND i.extracted_version >= s.extract_version ORDER BY i.id DESC LIMIT $2`, ep.watch, watchBatch)
		if err != nil {
			if ctx.Err() == nil {
				e.Logger.Warn("watchlist could not read pending items")
			}
			return done
		}
		batch, err := scanPending(rows)
		if err != nil || len(batch) == 0 {
			return done
		}
		n, ok := e.watchIDs(ctx, idsOf(batch), w, ep.watch, ep.hash, deadline)
		done += n
		if !ok || n < len(batch) {
			return done
		}
	}
	return done
}

// watchIDs replaces the watchlist hits of the items with what the watchlist
// matches now and stamps them with the epoch, in one transaction, and returns
// how many items it did (ok is false if it stopped on an error or because the
// state moved on). The stamp is bound to the exact watchlist: the transaction
// starts by locking the state row and requires it to still carry this epoch and
// this watchlist's hash (so an evaluation whose watchlist state was replaced by
// anything else cannot write hits or stamp; the engine is the only writer in
// normal operation), then locks the item rows for writing, in id order (so
// extraction or a CVE change that rewrites their inputs waits for the stamp and
// resets the epoch after it, and two evaluators never wait on each other in
// opposite orders). Items are handled one at a time and the deadline is checked
// before each; the transaction's timeout never exceeds what is left of the
// budget. Items not extracted at the current version get their hits but no
// stamp. epoch <= 0 does nothing.
//
// This runs on the pool, not on the engine lock's connection, on purpose: an
// engine that has lost the lock can still reach this point with a watchlist it
// captured earlier, but the epoch only ever rises and rises with every change
// of the hash, so the pair (epoch, hash) it must find in the state row exists
// only while the stored watchlist is still the one it evaluated. Whatever it
// writes then is what the current watchlist gives, the same as the holder
// would write; once any other watchlist has been published the check fails and
// it writes nothing. (State publication and deletion, which that argument does
// not cover, are fenced to the lock's connection.)
func (e *Engine) watchIDs(ctx context.Context, ids []int64, w config.Watchlist, epoch int, hash string, deadline time.Time) (int, bool) {
	if len(ids) == 0 || epoch <= 0 {
		return 0, true
	}
	var labels, pats []string
	for _, k := range terms(w.Keywords, func(s string) string { return strings.ToLower(strings.TrimSpace(s)) }) {
		labels = append(labels, k)
		pats = append(pats, keywordPattern(k))
	}
	vendors := terms(w.Vendors, norm)
	products := terms(w.Products, norm)
	cves := terms(w.CVEs, func(s string) string { return strings.ToUpper(strings.TrimSpace(s)) })
	actors := terms(w.Actors, func(s string) string { return strings.ToLower(strings.TrimSpace(s)) })
	if labels == nil {
		labels, pats = []string{}, []string{}
	}
	left := time.Until(deadline)
	if left <= 0 {
		return 0, true
	}
	sctx, cancel := context.WithTimeout(ctx, min(watchTimeout, left))
	defer cancel()
	done := 0
	err := pgx.BeginFunc(sctx, e.Pool, func(tx pgx.Tx) error {
		if !broken("watch-hash-unbound") {
			var one int
			err := tx.QueryRow(sctx, `SELECT 1 FROM tt.grouping_state WHERE watch_epoch = $1 AND watch_hash = $2 FOR SHARE`, epoch, hash).Scan(&one)
			if errors.Is(err, pgx.ErrNoRows) {
				return errStaleWatch
			}
			if err != nil {
				return err
			}
		}
		if _, err := tx.Exec(sctx, `SELECT 1 FROM tt.items WHERE id = ANY($1) ORDER BY id FOR NO KEY UPDATE`, ids); err != nil {
			return err
		}
		for _, id := range ids {
			if time.Now().After(deadline) {
				break
			}
			if err := evalItem(sctx, tx, id, epoch, labels, pats, cves, vendors, products, actors); err != nil {
				return err
			}
			done++
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, errStaleWatch) {
			return 0, false
		}
		if ctx.Err() == nil {
			e.Logger.Warn("watchlist check failed for a batch of items")
		}
		return 0, false
	}
	return done, true
}

// evalItem replaces one item's hits and stamps it (see watchIDs).
func evalItem(ctx context.Context, tx pgx.Tx, id int64, epoch int, labels, pats, cves, vendors, products, actors []string) error {
	ids := []int64{id}
	if _, err := tx.Exec(ctx, `DELETE FROM tt.item_watch WHERE item_id = ANY($1)`, ids); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO tt.item_watch (item_id, item_fetched_at, reason)
			SELECT id, fetched_at, reason FROM (
				SELECT i.id, i.fetched_at, 'keyword:' || k.label AS reason
				  FROM tt.items i, unnest($2::text[], $3::text[]) AS k(label, pat)
				 WHERE i.id = ANY($1)
				   AND (i.title || ' ' || coalesce(left(i.text_sanitized, 1048576), '')) ~* k.pat
				UNION
				SELECT ic.item_id, ic.item_fetched_at, 'cve:' || c.cve_id
				  FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id
				 WHERE ic.item_id = ANY($1) AND upper(c.cve_id) = ANY($4)
				UNION
				SELECT ic.item_id, ic.item_fetched_at, 'vendor:' || v
				  FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id, unnest(c.vendors) AS v
				 WHERE ic.item_id = ANY($1) AND replace(lower(v), '_', ' ') = ANY($5)
				UNION
				SELECT ic.item_id, ic.item_fetched_at, 'product:' || p
				  FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id, unnest(c.products) AS p
				 WHERE ic.item_id = ANY($1) AND replace(lower(p), '_', ' ') = ANY($6)
				UNION
				SELECT ia.item_id, ia.item_fetched_at, 'actor:' || a.canonical_name
				  FROM tt.item_actors ia JOIN tt.actors a ON a.id = ia.actor_id
				 WHERE ia.item_id = ANY($1)
				   AND (lower(a.canonical_name) = ANY($7)
				        OR EXISTS (SELECT 1 FROM unnest(a.aliases) al WHERE lower(al) = ANY($7)))
			) hits ON CONFLICT DO NOTHING`,
		ids, labels, pats, cves, vendors, products, actors); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, `UPDATE tt.items i SET watch_epoch = $2 FROM tt.grouping_state s
		WHERE i.id = ANY($1) AND i.extracted_version >= s.extract_version`, ids, epoch)
	return err
}
