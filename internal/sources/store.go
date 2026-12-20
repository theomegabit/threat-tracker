package sources

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// ChangeChannel is the Postgres NOTIFY channel the worker publishes on and the
// web service listens to (design §5.3 "publish"). A payload names sources and
// item ids only, never any text.
const ChangeChannel = "tt_changes"

// ingestLock serializes dedupe-and-insert across the worker: the URL and
// content lookups and the insert must not interleave with another source's
// (the unique constraints a partitioned table could carry are impossible,
// see migration 00003). One advisory lock id, held for one item's transaction.
const ingestLock = 7403001

// Pipeline stores normalized items and announces them.
type Pipeline struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	Now    func() time.Time
	// AfterStore, when set, receives the ids of the items just stored, before
	// they are announced. Extraction and enrichment (later cards) attach here.
	AfterStore func(ctx context.Context, src config.Source, ids []int64)
}

// IngestResult counts what a batch did.
type IngestResult struct {
	New     int
	Dup     int
	Skipped int // entries with nothing usable
	IDs     []int64
}

// Ingest runs normalize → dedupe → store → publish for the items a connector
// returned.
//
// Dedupe rules, in order, over every source:
//  1. the canonical-URL hash matches a stored item, or a URL already recorded
//     as another address of one (tt.item_urls) → duplicate;
//  2. the content hash (the whole folded title and body) matches → duplicate;
//     the entry's URL is then recorded as another address of that item, so a
//     later fetch of it matches by URL even if its content has changed.
//
// A duplicate is never stored twice. When another source carried it, that
// source is recorded in tt.item_sources (matched_by 'url' or 'content'), so the
// item shows every source that had it. A repeat inside the same source is
// simply dropped.
func (p *Pipeline) Ingest(ctx context.Context, src config.Source, items []Item) (IngestResult, error) {
	var res IngestResult
	if !broken("maxitems") && len(items) > MaxItemsPerFetch {
		items = items[:MaxItemsPerFetch]
	}
	now := p.Now()
	for _, it := range items {
		entry, ok := Normalize(src.ID, src.URL, it, now)
		if !ok {
			res.Skipped++
			continue
		}
		var id int64
		var isNew bool
		err := pgx.BeginFunc(ctx, p.Pool, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock($1)", ingestLock); err != nil {
				return err
			}
			var err error
			id, isNew, err = storeEntry(ctx, tx, src.ID, entry)
			return err
		})
		if err != nil {
			return res, &fetchError{catStore, "storing an item failed"}
		}
		if isNew {
			res.New++
			res.IDs = append(res.IDs, id)
		} else {
			res.Dup++
		}
	}
	if len(res.IDs) > 0 && p.AfterStore != nil {
		p.AfterStore(ctx, src, res.IDs)
	}
	return res, nil
}

// storeEntry is the dedupe and insert for one entry, inside the ingest lock.
func storeEntry(ctx context.Context, tx pgx.Tx, sourceID string, e Entry) (id int64, isNew bool, err error) {
	var foundID int64
	var foundAt time.Time
	var foundSource string
	matched := ""
	if !broken("dedupe-url") {
		err = tx.QueryRow(ctx, "SELECT id, fetched_at, source_id FROM tt.items WHERE url_hash=$1 ORDER BY fetched_at LIMIT 1", e.URLHash).Scan(&foundID, &foundAt, &foundSource)
		switch {
		case err == nil:
			matched = "url"
		case errors.Is(err, pgx.ErrNoRows):
		default:
			return 0, false, err
		}
		if matched == "" && !broken("dedupe-alturl") {
			// An address this item was seen under before, by another URL.
			err = tx.QueryRow(ctx, `SELECT i.id, i.fetched_at, i.source_id FROM tt.item_urls u
				JOIN tt.items i ON i.id = u.item_id AND i.fetched_at = u.item_fetched_at
				WHERE u.url_hash=$1`, e.URLHash).Scan(&foundID, &foundAt, &foundSource)
			switch {
			case err == nil:
				matched = "url"
			case errors.Is(err, pgx.ErrNoRows):
			default:
				return 0, false, err
			}
		}
	}
	if matched == "" && !broken("dedupe-content") {
		err = tx.QueryRow(ctx, "SELECT id, fetched_at, source_id FROM tt.items WHERE content_hash=$1 ORDER BY fetched_at LIMIT 1", e.ContentHash).Scan(&foundID, &foundAt, &foundSource)
		switch {
		case err == nil:
			matched = "content"
		case errors.Is(err, pgx.ErrNoRows):
		default:
			return 0, false, err
		}
	}
	if matched == "content" && !broken("dedupe-alturl") {
		_, err = tx.Exec(ctx, `INSERT INTO tt.item_urls (url_hash, item_id, item_fetched_at)
			VALUES ($1, $2, $3) ON CONFLICT (url_hash) DO NOTHING`, e.URLHash, foundID, foundAt)
		if err != nil {
			return 0, false, err
		}
	}
	if matched != "" {
		if foundSource != sourceID {
			_, err = tx.Exec(ctx, `INSERT INTO tt.item_sources (item_id, item_fetched_at, source_id, matched_by)
				VALUES ($1, $2, $3, $4) ON CONFLICT (item_id, source_id) DO NOTHING`, foundID, foundAt, sourceID, matched)
			if err != nil {
				return 0, false, err
			}
		}
		return foundID, false, nil
	}
	var canonical, author *string
	if e.CanonicalURL != "" {
		canonical = &e.CanonicalURL
	}
	if e.Author != "" {
		author = &e.Author
	}
	err = tx.QueryRow(ctx, `INSERT INTO tt.items
		(source_id, canonical_url, url_hash, content_hash, title, title_norm, author, published_at, text_sanitized)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9) RETURNING id`,
		sourceID, canonical, e.URLHash, e.ContentHash, e.Title, e.TitleNorm, author, e.Published, e.Text).Scan(&id)
	if err != nil {
		return 0, false, err
	}
	return id, true, nil
}

// Change is the payload of a ChangeChannel notification.
type Change struct {
	// Kind is "items" (new items were stored) or "source" (a source's state or
	// health changed).
	Kind     string  `json:"kind"`
	SourceID string  `json:"source_id"`
	New      int     `json:"new,omitempty"`
	IDs      []int64 `json:"ids,omitempty"`
}

// maxNotifyIDs keeps a payload far below Postgres' 8000-byte limit.
const maxNotifyIDs = 100

// Publish tells listeners that something changed. Ids only, no text.
func (p *Pipeline) Publish(ctx context.Context, c Change) {
	if len(c.IDs) > maxNotifyIDs {
		c.IDs = c.IDs[:maxNotifyIDs]
	}
	payload, err := json.Marshal(c)
	if err != nil {
		return
	}
	if _, err := p.Pool.Exec(ctx, "SELECT pg_notify($1, $2)", ChangeChannel, string(payload)); err != nil {
		p.Logger.Warn("could not publish a change notice", "source", c.SourceID)
	}
}

// ── Runtime state and run records ──────────────────────────────────────────

// SourceState is a source's row in tt.source_state.
type SourceState struct {
	ETag         string
	LastModified string
	Cursor       string
	FetchKey     string
	NextRunAt    *time.Time
	Failures     int
	Health       string
}

func loadState(ctx context.Context, pool *pgxpool.Pool, id string) (SourceState, error) {
	var st SourceState
	var etag, lastMod, cursor, key *string
	err := pool.QueryRow(ctx, `SELECT etag, last_modified, cursor, fetch_key, next_run_at, consecutive_failures, health
		FROM tt.source_state WHERE source_id=$1`, id).Scan(&etag, &lastMod, &cursor, &key, &st.NextRunAt, &st.Failures, &st.Health)
	if errors.Is(err, pgx.ErrNoRows) {
		return SourceState{Health: "unknown"}, nil
	}
	if err != nil {
		return st, err
	}
	st.ETag, st.LastModified, st.Cursor, st.FetchKey = deref(etag), deref(lastMod), deref(cursor), deref(key)
	return st, nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}

func nilIfEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// saveState upserts a source's runtime state.
func saveState(ctx context.Context, pool *pgxpool.Pool, id string, st SourceState, success bool, at time.Time) error {
	var lastSuccess *time.Time
	if success {
		lastSuccess = &at
	}
	_, err := pool.Exec(ctx, `INSERT INTO tt.source_state
		(source_id, etag, last_modified, cursor, fetch_key, next_run_at, consecutive_failures, health, last_success_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
		ON CONFLICT (source_id) DO UPDATE SET
			etag = EXCLUDED.etag, last_modified = EXCLUDED.last_modified, cursor = EXCLUDED.cursor,
			fetch_key = EXCLUDED.fetch_key,
			next_run_at = EXCLUDED.next_run_at, consecutive_failures = EXCLUDED.consecutive_failures,
			health = EXCLUDED.health,
			last_success_at = COALESCE(EXCLUDED.last_success_at, tt.source_state.last_success_at)`,
		id, nilIfEmpty(st.ETag), nilIfEmpty(st.LastModified), nilIfEmpty(st.Cursor), nilIfEmpty(st.FetchKey), st.NextRunAt, st.Failures, st.Health, lastSuccess)
	return err
}

// scheduleOnly records just the first next_run_at of a source that has no
// state yet.
func scheduleOnly(ctx context.Context, pool *pgxpool.Pool, id string, next time.Time) error {
	_, err := pool.Exec(ctx, `INSERT INTO tt.source_state (source_id, next_run_at) VALUES ($1, $2)
		ON CONFLICT (source_id) DO UPDATE SET next_run_at = COALESCE(tt.source_state.next_run_at, EXCLUDED.next_run_at)`, id, next)
	return err
}

func startRun(ctx context.Context, pool *pgxpool.Pool, id string) (int64, error) {
	var run int64
	err := pool.QueryRow(ctx, "INSERT INTO tt.source_runs (source_id, status) VALUES ($1, 'running') RETURNING id", id).Scan(&run)
	return run, err
}

func finishRun(ctx context.Context, pool *pgxpool.Pool, run int64, r runOutcome) error {
	var hs *int
	if r.HTTPStatus != 0 {
		hs = &r.HTTPStatus
	}
	_, err := pool.Exec(ctx, `UPDATE tt.source_runs SET finished_at=$2, status=$3, http_status=$4, items_new=$5, items_dup=$6, error=$7, next_run_at=$8
		WHERE id=$1`, run, r.Finished, r.Status, hs, r.New, r.Dup, nilIfEmpty(r.Error), r.Next)
	return err
}

// runOutcome is what a finished run records.
type runOutcome struct {
	Status     string // ok, not_modified, error, rate_limited
	HTTPStatus int
	New, Dup   int
	Error      string
	Finished   time.Time
	Next       time.Time
}

// abortStaleRuns closes the runs a stopped worker left open.
func abortStaleRuns(ctx context.Context, pool *pgxpool.Pool) error {
	_, err := pool.Exec(ctx, `UPDATE tt.source_runs SET finished_at=now(), status='aborted', error='the worker stopped during this run'
		WHERE status='running'`)
	return err
}

// redact removes every known secret value, however short, from a message.
func redact(msg string, secrets ...string) string {
	for _, s := range secrets {
		if s != "" {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
		}
	}
	return msg
}

// redactMin4 is redact as it was before: a secret under four bytes was left
// alone. It exists only for the suite's broken build.
func redactMin4(msg string, secrets ...string) string {
	for _, s := range secrets {
		if len(s) >= 4 {
			msg = strings.ReplaceAll(msg, s, "[redacted]")
		}
	}
	return msg
}
