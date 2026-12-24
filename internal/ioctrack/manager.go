package ioctrack

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/integrations"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

const (
	defTick       = 15 * time.Second
	lookupTimeout = 30 * time.Second
	batch         = 50    // indicators examined per provider and pass
	keepLookups   = 100   // history kept per indicator and provider
	maxRaw        = 65536 // bytes of a raw answer kept (migration 00021 ioc_lookups_raw_check)
)

// Manager is the re-check scheduler and the cross-reference of the worker.
type Manager struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	HTTP   sources.Fetcher
	// Config returns the current configuration (nil when there is none).
	Config func() *config.Config
	Secret func(config.SecretRef) (string, bool)
	// IntervalScale and Tick exist for the end-to-end suite (compressed
	// intervals); a real build leaves them alone. IntervalScale divides each
	// indicator's re-check interval only: a day is always the UTC day.
	IntervalScale float64
	Tick          time.Duration

	provs []LookupProvider
	xmu   sync.Mutex // one cross-reference writer at a time (one worker process)
}

func (m *Manager) init() {
	if m.IntervalScale <= 0 {
		m.IntervalScale = 1
	}
	if m.Tick <= 0 {
		m.Tick = defTick
	}
	m.provs = providers()
}

func (m *Manager) cfg() *config.Config {
	if m.Config == nil {
		return nil
	}
	return m.Config()
}

// Run runs the re-check scheduler and the periodic cross-reference sweep until
// ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.init()
	m.Logger.Info("ioc tracker started", "providers", len(m.provs))
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		for ctx.Err() == nil {
			func() {
				defer func() {
					if r := recover(); r != nil {
						m.Logger.Error("an ioc tracker sweep failed unexpectedly")
					}
				}()
				m.Sweep(ctx, nil)
			}()
			if !sleep(ctx, m.Tick*2) {
				return
			}
		}
	}()
	wg.Add(1)
	go func() { // the Test button (test.go)
		defer wg.Done()
		for ctx.Err() == nil {
			func() {
				defer func() {
					if r := recover(); r != nil {
						m.Logger.Error("an ioc provider test failed unexpectedly")
					}
				}()
				m.drainTests(ctx)
			}()
			if !sleep(ctx, testTick) {
				return
			}
		}
	}()
	for ctx.Err() == nil {
		func() {
			defer func() {
				if r := recover(); r != nil {
					m.Logger.Error("an ioc tracker pass failed unexpectedly")
				}
			}()
			m.pass(ctx)
		}()
		if !sleep(ctx, m.Tick) {
			break
		}
	}
	wg.Wait()
}

func sleep(ctx context.Context, d time.Duration) bool {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ── Local cross-reference (no network) ────────────────────────────────────

// crossrefWindow is how far back the periodic sweep looks for items that
// mention a tracked indicator.
const crossrefWindow = 7 * 24 * time.Hour

// Sweep creates a feed-mention hit for every active tracked indicator that a
// collected item mentions, once per item and indicator. With ids it looks at
// those items only (called right after they are stored); without, at the items
// of the last week. Only items fetched after the indicator was added count:
// older ones are history, shown as "seen in N feed items", not new hits.
// It reads the database only.
func (m *Manager) Sweep(ctx context.Context, ids []int64) {
	if cfg := m.cfg(); cfg == nil || !cfg.IOCTracker.Enabled {
		return
	}
	m.xmu.Lock()
	defer m.xmu.Unlock()
	where := `i.fetched_at >= now() - $1::interval`
	args := []any{fmt.Sprintf("%d seconds", int64(crossrefWindow/time.Second))}
	if ids != nil {
		if len(ids) == 0 {
			return
		}
		where = `i.id = ANY($1)`
		args = []any{ids}
	}
	dedupe := `AND NOT EXISTS (SELECT 1 FROM tt.ioc_hits h
		           WHERE h.tracked_ioc_id = t.id AND h.kind = 'feed-mention' AND h.item_id = i.id)`
	if sources.Broken("ioc-nodedupe") { // fault for the end-to-end suite: a mention is recorded again at every sweep
		dedupe = ""
	}
	_, err := m.Pool.Exec(ctx, `INSERT INTO tt.ioc_hits (tracked_ioc_id, kind, item_id)
		SELECT DISTINCT t.id, 'feed-mention', i.id
		  FROM tt.tracked_iocs t
		  JOIN tt.iocs x ON x.type = t.type AND x.value_norm = t.value_norm
		  JOIN tt.item_iocs ii ON ii.ioc_id = x.id
		  JOIN tt.items i ON i.id = ii.item_id AND i.fetched_at = ii.item_fetched_at
		 WHERE t.status = 'active' AND i.fetched_at >= t.added_at AND `+where+` `+dedupe, args...)
	if err != nil && ctx.Err() == nil {
		m.Logger.Warn("ioc tracker cross-reference failed", "err", err)
	}
}

// ── Re-check scheduler ────────────────────────────────────────────────────

// pass asks every enabled provider about the indicators that are due.
func (m *Manager) pass(ctx context.Context) {
	cfg := m.cfg()
	if cfg == nil || !cfg.IOCTracker.Enabled {
		return
	}
	for _, p := range m.provs {
		if ctx.Err() != nil {
			return
		}
		if !p.Settings(cfg).Enabled {
			continue // off or incomplete: no call
		}
		m.providerPass(ctx, p)
	}
}

type due struct {
	id         int64
	typ, value string
}

// due lists up to batch indicators the provider may be asked about, oldest
// checked first: active, shared, of a type the provider handles, and either never
// checked by it, past their interval, or with a re-check requested since.
func (m *Manager) due(ctx context.Context, p LookupProvider) ([]due, error) {
	share := shareCond()
	rows, err := m.Pool.Query(ctx, `SELECT t.id, t.type, t.value_norm
		  FROM tt.tracked_iocs t
		  LEFT JOIN LATERAL (SELECT l.checked_at FROM tt.ioc_lookups l
		        WHERE l.tracked_ioc_id = t.id AND l.provider = $1
		        ORDER BY l.checked_at DESC, l.id DESC LIMIT 1) lk ON true
		 WHERE t.status = 'active' `+share+` AND t.type = ANY($2)
		   AND (lk.checked_at IS NULL
		        OR lk.checked_at + (extract(epoch FROM t.recheck_interval) / $3) * interval '1 second' <= now()
		        OR t.recheck_requested_at > lk.checked_at)
		 ORDER BY lk.checked_at NULLS FIRST, t.id
		 LIMIT $4`, p.ID(), p.Types(), m.IntervalScale, batch)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []due
	for rows.Next() {
		var d due
		if err := rows.Scan(&d.id, &d.typ, &d.value); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

func (m *Manager) providerPass(ctx context.Context, p LookupProvider) {
	list, err := m.due(ctx, p)
	if err != nil {
		if ctx.Err() == nil {
			m.Logger.Warn("ioc tracker could not list what is due", "provider", p.ID(), "err", err)
		}
		return
	}
	for _, d := range list {
		if ctx.Err() != nil {
			return
		}
		// The provider and the configuration are read again before every
		// request: it may have been switched off, or its cap lowered, since
		// the pass began.
		cur := m.cfg()
		if cur == nil || !cur.IOCTracker.Enabled {
			return
		}
		st := p.Settings(cur)
		if !st.Enabled {
			return
		}
		if !m.lookup(ctx, p, st, d) {
			return // an allowance is used up (or cannot be counted)
		}
	}
}

// shareCond is the share condition of the due scan and of the check made again
// just before a request.
func shareCond() string {
	if sources.Broken("ioc-noshare") { // fault for the end-to-end suite: the share flag is not looked at
		return ``
	}
	return `AND t.share`
}

func (m *Manager) reserve(ctx context.Context, provider string, limit int) bool {
	if sources.Broken("ioc-noreserve") { // fault for the end-to-end suite: calls are not counted or capped
		return true
	}
	return integrations.Reserve(ctx, m.Pool, m.Logger, nil, "ioc:"+provider, limit)
}

// reserveMinute takes one of the provider's per-minute slots: at most limit
// requests are counted in any 60 seconds, by the database's clock, so a restart
// of the worker does not reset the window. One statement; no lock outlives it.
// A slot that cannot be counted is not taken (fails closed).
func (m *Manager) reserveMinute(ctx context.Context, provider string, limit int) bool {
	if limit <= 0 || sources.Broken("ioc-nominute") { // the fault for the end-to-end suite: the limit is not looked at
		return true
	}
	var n int
	err := m.Pool.QueryRow(ctx, `INSERT INTO tt.integration_state AS s (integration_id, recent_calls)
		VALUES ($1, ARRAY[clock_timestamp()])
		ON CONFLICT (integration_id) DO UPDATE SET recent_calls = ARRAY(
			SELECT t FROM unnest(s.recent_calls) AS t WHERE t > clock_timestamp() - interval '60 seconds') || clock_timestamp()
		WHERE (SELECT count(*) FROM unnest(s.recent_calls) AS t WHERE t > clock_timestamp() - interval '60 seconds') < $2
		RETURNING cardinality(recent_calls)`, "ioc:"+provider, limit).Scan(&n)
	if err != nil {
		if !errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
			m.Logger.Warn("ioc tracker could not count a call; the request is not sent", "provider", provider, "err", err)
		}
		return false
	}
	return true
}

// allow takes the request's per-minute slot, then counts it against the day.
func (m *Manager) allow(ctx context.Context, provider string, st Settings) bool {
	return m.reserveMinute(ctx, provider, st.PerMinute) && m.reserve(ctx, provider, st.DailyCap)
}

// call runs one lookup with its deadline; a panic is a failed lookup.
func (m *Manager) call(ctx context.Context, cfg *config.Config, p LookupProvider, ioc IOC) (res Result, err error) {
	lctx, cancel := context.WithTimeout(ctx, lookupTimeout)
	defer cancel()
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("internal")
		}
	}()
	c := &Call{Cfg: cfg, HTTP: m.HTTP, Secret: m.Secret}
	res, err = p.Lookup(lctx, c, ioc)
	// Defence in depth: the provider refused an answer that echoed its key,
	// but its mapping also builds text (prefixed tags, related names). The
	// result as it would be stored is checked once more for every key the
	// lookup placed.
	if err == nil && c.echoed(res) && !sources.Broken("ioc-echo") {
		return Result{}, ErrAnswerHasCredential
	}
	return res, err
}

// normalized is a result's summary as stored: tags and related names cleaned,
// dates checked, the link printable and cut.
func normalized(res Result) summary {
	return summary{Tags: clean(res.Tags, 50, 100), Related: clean(res.Related, 50, 200), FirstSeen: sane(res.FirstSeen), LastSeen: sane(res.LastSeen), Link: strings.ToValidUTF8(truncate(printable(res.Link), 500), "")}
}

// lookup asks the provider about one indicator and stores the answer. It
// returns false when an allowance is used up (or cannot be counted).
//
// The due list is read once per pass, and the indicator may have been unshared,
// archived or deleted since. So the row is read again as the last step before
// the request (after the reservation, which can wait on a lock), and the
// request is made only if it is still active and shared then; nothing that can
// block lies between that read and the request. An edit committed before the
// read is always seen; one committed after it is ordered after a request already
// on its way. No lock is held during the request, so an edit never waits for a
// slow provider (web's own deadline is shorter than lookupTimeout). A
// reservation spent on an indicator that turns out to be no longer due is lost
// (fails closed: it only lowers the day's allowance).
func (m *Manager) lookup(ctx context.Context, p LookupProvider, st Settings, d due) bool {
	if !m.allow(ctx, p.ID(), st) {
		return false
	}
	still := `AND t.status = 'active' ` + shareCond()
	if sources.Broken("ioc-norecheck") { // fault for the end-to-end suite: the due list is trusted as it was read
		still = ``
	}
	var typ, value string
	err := m.Pool.QueryRow(ctx, `SELECT t.type, t.value_norm FROM tt.tracked_iocs t WHERE t.id = $1 `+still, d.id).Scan(&typ, &value)
	if errors.Is(err, pgx.ErrNoRows) {
		return true // no longer due: unshared, archived or deleted
	}
	if err != nil {
		if ctx.Err() == nil {
			m.Logger.Warn("ioc tracker could not read an indicator", "provider", p.ID(), "err", err)
		}
		return true
	}
	d.typ, d.value = typ, value
	// The configuration is read again here too: the reservation can wait on a
	// lock, and the provider (or the tracker) may have been switched off while
	// it did. The request uses the configuration as it is now.
	cfg := m.cfg()
	if cfg == nil || !cfg.IOCTracker.Enabled || !p.Settings(cfg).Enabled {
		return false
	}
	res, lerr := m.call(ctx, cfg, p, IOC{ID: d.id, Type: d.typ, Value: d.value})
	err = pgx.BeginFunc(ctx, m.Pool, func(tx pgx.Tx) error { return m.store(ctx, tx, p.ID(), d, res, lerr) })
	if err != nil && ctx.Err() == nil {
		m.Logger.Warn("ioc tracker could not store a lookup", "provider", p.ID(), "err", err)
	}
	return true
}

// summary is what a lookup keeps beside its verdict and score.
type summary struct {
	Tags      []string   `json:"tags"`
	Related   []string   `json:"related"`
	FirstSeen *time.Time `json:"first_seen,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	Link      string     `json:"link,omitempty"`
}

// printable keeps provider text storable and safe to show: valid UTF-8 with no
// control or format characters (jsonb refuses a NUL, and a summary that cannot
// be stored would lose the verdict with it).
func printable(s string) string {
	s = strings.ToValidUTF8(s, "")
	return strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
}

// finiteScore drops a score that cannot be stored or compared (NaN, ±Inf, or
// absurdly large): the verdict is kept without it.
func finiteScore(v *float64) *float64 {
	if v == nil || math.IsNaN(*v) || math.IsInf(*v, 0) || math.Abs(*v) > 1e9 {
		return nil
	}
	return v
}

// sane drops a provider date that JSON cannot encode (years 0 to 9999 only) or
// that is plainly wrong, so the summary always stores.
func sane(t *time.Time) *time.Time {
	if t == nil {
		return nil
	}
	u := t.UTC() // the year is checked as stored: a zone offset can move it across 9999
	if u.Year() < 1970 || u.Year() > 9999 {
		return nil
	}
	return &u
}

func clean(in []string, limit, width int) []string {
	out := make([]string, 0, len(in))
	seen := map[string]bool{}
	for _, s := range in {
		s = strings.TrimSpace(printable(s))
		if s == "" || seen[s] {
			continue
		}
		if len(s) > width {
			s = s[:width]
		}
		seen[s] = true
		out = append(out, s)
		if len(out) >= limit {
			break
		}
	}
	sort.Strings(out)
	return out
}

// signature is what a difference is measured on: the verdict, the score, the tags
// and the related indicators. Dates and links are left out: a provider's "last
// seen" moves every day and would make every re-check a change.
func signature(verdict string, score *float64, s summary) string {
	b, _ := json.Marshal(struct {
		V  string   `json:"v"`
		S  *float64 `json:"s"`
		T  []string `json:"t"`
		Re []string `json:"r"`
	}{verdict, score, s.Tags, s.Related})
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// describe is the fixed text kept for a failed lookup: a category, never the
// server's words.
func describe(err error) string {
	if sources.Broken("ioc-errtext") || sources.Broken("ioc-rawerr") { // faults for the end-to-end suite: the error's own words are kept
		return truncate(err.Error(), 120)
	}
	switch {
	case errors.Is(err, ErrNoCredential):
		return "auth: a credential is not set or cannot be read"
	case errors.Is(err, ErrLookupFailed):
		return "request: the lookup request failed"
	case errors.Is(err, ErrAnswerHasCredential):
		return "answer: the answer contained the credential; nothing was kept"
	case errors.Is(err, errAnswer), errors.Is(err, errRefused):
		return err.Error()
	}
	return truncate(sources.Describe(err), 120)
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

// store records one lookup (or its failure), the change hit when the answer
// differs from the previous successful one, and the indicator's check times, in
// one transaction.
func (m *Manager) store(ctx context.Context, tx pgx.Tx, provider string, d due, res Result, lerr error) error {
	return pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error {
		var lookupID int64
		var changed bool
		if lerr != nil {
			msg := describe(lerr)
			if err := tx.QueryRow(ctx, `INSERT INTO tt.ioc_lookups (tracked_ioc_id, provider, error) VALUES ($1, $2, $3) RETURNING id`,
				d.id, provider, msg).Scan(&lookupID); err != nil {
				return err
			}
		} else {
			verdict := res.Verdict
			switch verdict {
			case VerdictMalicious, VerdictSuspicious, VerdictBenign, VerdictUnknown:
			default:
				verdict = VerdictUnknown
			}
			res.Score = finiteScore(res.Score)
			s := normalized(res)
			sj, err := json.Marshal(s)
			if err != nil {
				return err
			}
			var raw any
			// The raw answer is optional: kept only when it fits maxRaw as
			// stored (the constraint's measure, pg_column_size, which can
			// exceed the text's length), otherwise dropped in the INSERT below,
			// never failing the lookup and the normalized result with it.
			if len(res.Raw) > 0 && len(res.Raw) <= maxRaw && json.Valid(res.Raw) {
				raw = string(res.Raw)
			}
			// The previous successful answer, to compare with.
			var pv *string
			var ps *float64
			var psj []byte
			err = tx.QueryRow(ctx, `SELECT verdict, score::float8, summary_json FROM tt.ioc_lookups
				 WHERE tracked_ioc_id = $1 AND provider = $2 AND error IS NULL
				 ORDER BY checked_at DESC, id DESC LIMIT 1`, d.id, provider).Scan(&pv, &ps, &psj)
			havePrev := err == nil
			if err != nil && err != pgx.ErrNoRows {
				return err
			}
			insert := func(q pgx.Tx, raw any) error {
				return q.QueryRow(ctx, `INSERT INTO tt.ioc_lookups (tracked_ioc_id, provider, verdict, score, summary_json, raw_json)
					SELECT $1, $2, $3, $4, $5, CASE WHEN pg_column_size(r.j) <= $7 THEN r.j END
					  FROM (SELECT $6::text::jsonb AS j) r RETURNING id`, d.id, provider, verdict, res.Score, sj, raw, maxRaw).Scan(&lookupID)
			}
			// Valid JSON can still be refused as jsonb (a \u0000, a lone
			// surrogate): the raw part is tried in a savepoint and dropped if
			// refused, so the verdict and the check time are always kept.
			stored := false
			if raw != nil {
				stored = pgx.BeginFunc(ctx, tx, func(sp pgx.Tx) error { return insert(sp, raw) }) == nil
			}
			if !stored {
				if err := insert(tx, nil); err != nil {
					return err
				}
			}
			if havePrev {
				var prev summary
				_ = json.Unmarshal(psj, &prev)
				pvs := ""
				if pv != nil {
					pvs = *pv
				}
				changed = signature(pvs, ps, summary{Tags: clean(prev.Tags, 50, 100), Related: clean(prev.Related, 50, 200)}) != signature(verdict, res.Score, s)
			}
		}
		if changed {
			if _, err := tx.Exec(ctx, `INSERT INTO tt.ioc_hits (tracked_ioc_id, kind, lookup_id) VALUES ($1, 'lookup-change', $2)`, d.id, lookupID); err != nil {
				return err
			}
			if _, err := tx.Exec(ctx, `UPDATE tt.tracked_iocs SET last_checked_at = now(), changed_at = now() WHERE id = $1`, d.id); err != nil {
				return err
			}
		} else if _, err := tx.Exec(ctx, `UPDATE tt.tracked_iocs SET last_checked_at = now() WHERE id = $1`, d.id); err != nil {
			return err
		}
		// Keep the newest keepLookups results of this indicator and provider,
		// and any result a hit points at (deleting it would delete the hit).
		_, err := tx.Exec(ctx, `DELETE FROM tt.ioc_lookups l WHERE l.tracked_ioc_id = $1 AND l.provider = $2 AND l.id NOT IN (
			SELECT id FROM tt.ioc_lookups WHERE tracked_ioc_id = $1 AND provider = $2 ORDER BY checked_at DESC, id DESC LIMIT $3)
			AND NOT EXISTS (SELECT 1 FROM tt.ioc_hits h WHERE h.lookup_id = l.id)`,
			d.id, provider, keepLookups)
		return err
	})
}
