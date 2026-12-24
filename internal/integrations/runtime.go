package integrations

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// Runner is the client of one integration. The framework owns everything
// around it: when it runs, whether it may run at all, the daily cap, the
// recorded status and the Test button. A Runner makes its requests only through
// Call.HTTP (the egress client) and counts each one with Call.Reserve first.
type Runner interface {
	// Run is one scheduled pass: look up the candidates, newest and
	// highest-ranked first, until the candidates or the day's allowance run out.
	Run(ctx context.Context, c *Call) error
	// Test makes one request that shows the settings work.
	Test(ctx context.Context, c *Call) error
}

// Call is what a Runner gets for one pass or one test.
type Call struct {
	// Cfg is the configuration as it was when the pass started.
	Cfg *config.Config
	// HTTP is the egress client: the only way out.
	HTTP sources.Fetcher
	// Secret resolves a secret reference the worker holds (wiring only: the
	// framework never reads a secret itself).
	Secret func(config.SecretRef) (string, bool)
	// Reserve counts one request against today's allowance before it is sent
	// and reports whether it may go out. It answers false when the integration
	// has been switched off or lost a required field meanwhile, when the day's
	// cap is used up and when the count cannot be saved: a request that is not
	// counted is never sent.
	Reserve func(ctx context.Context) bool
	// Lookback is the integration's lookback window (how far back its
	// candidates and its social feed reach).
	Lookback time.Duration
	// Store saves the posts found for a group key (a CVE ID or canonical URL;
	// "social:<query>" for a social query). The Manager cleans them again and
	// keeps one row per platform and URL.
	Store func(ctx context.Context, groupKey string, posts []Post) error
	// Candidates returns up to limit items from the lookback window, KEV
	// first, then highest CVSS, then newest.
	Candidates func(ctx context.Context, limit int) ([]Candidate, error)
}

// Candidate is something to look up: the CVE ID when the item has one,
// otherwise its canonical URL (design §10).
type Candidate struct {
	ItemID  int64
	Query   string
	Title   string
	Fetched time.Time
}

// Manager runs the integrations that have a Runner.
type Manager struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	HTTP   sources.Fetcher
	// Config returns the current configuration (nil when there is none).
	Config func() *config.Config
	Secret func(config.SecretRef) (string, bool)
	// Now, IntervalScale and Tick exist for the end-to-end suite (compressed
	// intervals); a real build leaves them alone. IntervalScale divides the
	// interval only: a day is always the UTC day.
	Now           func() time.Time
	IntervalScale float64
	Tick          time.Duration

	runners map[string]Runner
}

const (
	defTick     = 5 * time.Second
	testTimeout = 30 * time.Second
	passTimeout = 10 * time.Minute
	maxCands    = 200
)

// Results of a test that is not a provider answer. They are fixed words.
const (
	resultOK            = "ok"
	resultDisabled      = "disabled"
	resultNotConfigured = "not_configured"
	resultCap           = "cap_reached"
	resultUnavailable   = "unavailable"
	resultInternal      = "internal"
)

func (m *Manager) init() {
	if m.Now == nil {
		m.Now = time.Now
	}
	if m.IntervalScale <= 0 {
		m.IntervalScale = 1
	}
	if m.Tick <= 0 {
		m.Tick = defTick
	}
	m.runners = runners()
}

func (m *Manager) cfg() *config.Config {
	if m.Config == nil {
		return nil
	}
	return m.Config()
}

// HasRunner reports whether this build has a client for the integration.
func HasRunner(id string) bool { _, ok := runners()[id]; return ok }

// Run starts one loop per integration that has a client, and the test loop,
// and returns when ctx ends.
func (m *Manager) Run(ctx context.Context) {
	m.init()
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); m.testLoop(ctx) }()
	for _, d := range All() {
		if _, ok := m.runners[d.ID]; !ok {
			continue
		}
		wg.Add(1)
		go func() { defer wg.Done(); m.schedule(ctx, d) }()
	}
	m.Logger.Info("integrations started", "clients", len(m.runners))
	wg.Wait()
}

// ready reports whether the integration may make calls under cfg: it is on and
// every required field is set. Anything else makes zero calls.
func (m *Manager) ready(cfg *config.Config, d Definition) bool {
	if sources.Broken("int-disabled") { // fault for the end-to-end suite: the toggle is not looked at
		return len(Missing(cfg, d)) == 0
	}
	return Enabled(cfg, d) && len(Missing(cfg, d)) == 0
}

func (m *Manager) tick(ctx context.Context) bool {
	t := time.NewTimer(m.Tick)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// schedule runs the integration's passes: at its interval while it is ready, and
// never while it is not.
func (m *Manager) schedule(ctx context.Context, d Definition) {
	var next time.Time
	for ctx.Err() == nil {
		func() {
			defer func() {
				if r := recover(); r != nil {
					m.Logger.Error("an integration pass failed unexpectedly", "integration", d.ID)
				}
			}()
			cfg := m.cfg()
			if cfg == nil || !m.ready(cfg, d) {
				next = time.Time{} // off or incomplete: no call, and a fresh start when it comes back
				return
			}
			if now := m.Now(); next.IsZero() || !now.Before(next) {
				m.pass(ctx, d, cfg)
				next = m.Now().Add(time.Duration(float64(intervalOf(cfg, d)) / m.IntervalScale))
			}
		}()
		if !m.tick(ctx) {
			return
		}
	}
}

func intervalOf(cfg *config.Config, d Definition) time.Duration {
	dur, err := config.ParseDuration(Read(cfg, d).Interval)
	if err != nil || dur <= 0 {
		return time.Hour
	}
	return time.Duration(dur)
}

func lookbackOf(cfg *config.Config, d Definition) time.Duration {
	dur, err := config.ParseDuration(Read(cfg, d).Lookback)
	if err != nil || dur <= 0 {
		return 7 * 24 * time.Hour
	}
	return time.Duration(dur)
}

func (m *Manager) call(d Definition, cfg *config.Config) *Call {
	lookback := lookbackOf(cfg, d)
	return &Call{
		Cfg: cfg, HTTP: m.HTTP, Secret: m.Secret, Lookback: lookback,
		Store: m.store,
		Reserve: func(ctx context.Context) bool {
			// The integration may have been switched off, or its cap lowered,
			// since the pass began: both are read from the current config.
			cur := m.cfg()
			// A provider changed meanwhile: what is left of the pass is for the
			// old one, which is no longer the configured provider.
			if cur == nil || !m.ready(cur, d) || Read(cur, d).Provider != Read(cfg, d).Provider {
				return false
			}
			limit := math.MaxInt32
			if d.DailyCap {
				limit = Read(cur, d).DailyCap
			}
			return m.reserve(ctx, d.StateID, limit)
		},
		Candidates: func(ctx context.Context, n int) ([]Candidate, error) {
			return m.candidates(ctx, lookback, min(n, maxCands))
		},
	}
}

// pass runs one scheduled pass and records its outcome.
func (m *Manager) pass(ctx context.Context, d Definition, cfg *config.Config) {
	pctx, cancel := context.WithTimeout(ctx, passTimeout)
	defer cancel()
	err := m.runners[d.ID].Run(pctx, m.call(d, cfg))
	m.setError(ctx, d.StateID, err)
	if r, ok := m.runners[d.ID].(discussionStore); ok {
		m.prune(ctx, r.platform())
	}
}

// ── Daily cap and status (tt.integration_state) ───────────────────────────

func dayStart(t time.Time) time.Time { return t.UTC().Truncate(24 * time.Hour) }

// reserve counts one request against the day's allowance before it is sent, in
// one statement: the count goes up only while it is below limit (the UTC day
// rolling over is handled in the same statement). It reports whether the
// request may go out. If the allowance is used up, or the count cannot be
// saved, the answer is no.
func (m *Manager) reserve(ctx context.Context, id string, limit int) bool {
	if sources.Broken("int-nocap") { // fault for the end-to-end suite: the cap is not looked at
		limit = math.MaxInt32
	}
	if limit <= 0 {
		return false
	}
	now := m.Now()
	day := dayStart(now)
	var n int
	err := m.Pool.QueryRow(ctx, `INSERT INTO tt.integration_state AS s (integration_id, calls_today, last_run_at)
		VALUES ($1, 1, $2)
		ON CONFLICT (integration_id) DO UPDATE SET
			calls_today = CASE WHEN s.last_run_at >= $3 THEN s.calls_today + 1 ELSE 1 END,
			last_run_at = GREATEST(s.last_run_at, $2)
		WHERE (CASE WHEN s.last_run_at >= $3 THEN s.calls_today ELSE 0 END) < $4
		RETURNING calls_today`, id, now, day, limit).Scan(&n)
	switch {
	case err == nil:
		// Counted against the day of now. If that day ended while the
		// statement ran, the request would go out on a day it was not counted
		// against, so it is not sent (the slot is lost).
		return sources.Broken("int-nocap") || dayStart(m.Now()).Equal(day)
	case errors.Is(err, pgx.ErrNoRows):
		return false // the day's allowance is used up
	}
	if ctx.Err() == nil {
		m.Logger.Warn("an integration could not count a call; the request is not sent", "integration", id, "err", err)
	}
	return false
}

// Reserve counts one request against today's allowance of the state row id
// before it is sent, exactly as an integration's own calls are counted (the
// IOC lookup providers use it with ids of the form "ioc:<provider>"). It
// reports whether the request may go out; a request that is not counted is
// never sent. now is the clock (nil: the real one).
func Reserve(ctx context.Context, pool *pgxpool.Pool, logger *slog.Logger, now func() time.Time, id string, limit int) bool {
	if now == nil {
		now = time.Now
	}
	m := &Manager{Pool: pool, Logger: logger, Now: now}
	return m.reserve(ctx, id, limit)
}

// setError records the outcome of the last pass: the error category, or none.
// What is stored is a fixed category (sources.Describe), never a server's text.
func (m *Manager) setError(ctx context.Context, id string, err error) {
	var msg *string
	if err != nil {
		s := describe(err)
		msg = &s
	}
	_, derr := m.Pool.Exec(ctx, `INSERT INTO tt.integration_state (integration_id, last_run_at, last_error)
		VALUES ($1, $2, $3)
		ON CONFLICT (integration_id) DO UPDATE SET last_error = $3`, id, m.Now(), msg)
	if derr != nil && ctx.Err() == nil {
		m.Logger.Warn("an integration could not record a run", "integration", id, "err", derr)
	}
}

// describe is the fixed text kept for a failed call.
func describe(err error) string {
	if sources.Broken("int-errtext") { // fault for the end-to-end suite: the server's words are kept
		return err.Error()
	}
	var s string
	var raw rawSearchError // only the broken build makes one
	switch {
	case errors.As(err, &raw):
		s = raw.Error()
	case errors.Is(err, ErrSearchFailed):
		s = "request: the web search request failed"
	case errors.Is(err, ErrNoCredential):
		s = "auth: a credential is not set or cannot be read"
	case errors.Is(err, ErrCredentialRefused):
		s = "auth: the service refused the credentials"
	case errors.Is(err, ErrNoAllowance):
		s = "cap: no allowance left for a token request"
	case errors.Is(err, errRateLimited):
		s = "rate_limited: the service asked for a pause"
	case errors.Is(err, errParse):
		s = "parse: the answer could not be read"
	case errors.Is(err, errStoreFailed):
		s = "store: discussions could not be stored"
	default:
		s = sources.Describe(err)
	}
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// ── Candidates ────────────────────────────────────────────────────────────

// candidates lists the items newer than the lookback window: KEV first, then
// highest CVSS, then newest. The query is the item's top CVE ID, or its
// canonical URL when it has none.
func (m *Manager) candidates(ctx context.Context, lookback time.Duration, limit int) ([]Candidate, error) {
	if sources.Broken("int-nolookback") { // fault for the end-to-end suite: the window is not looked at
		lookback = 100 * 365 * 24 * time.Hour
	}
	rows, err := m.Pool.Query(ctx, `SELECT i.id, i.fetched_at, coalesce(top.cve_id, i.canonical_url, ''), i.title
		FROM tt.items i
		LEFT JOIN LATERAL (
			SELECT c.cve_id, c.kev, c.cvss_v3
			FROM tt.item_cves ic JOIN tt.cves c ON c.id = ic.cve_id
			WHERE ic.item_id = i.id AND ic.item_fetched_at = i.fetched_at
			ORDER BY c.kev DESC, c.cvss_v3 DESC NULLS LAST, c.id LIMIT 1) top ON true
		WHERE i.fetched_at >= $1
		ORDER BY coalesce(top.kev, false) DESC, top.cvss_v3 DESC NULLS LAST, i.fetched_at DESC, i.id DESC
		LIMIT $2`, m.Now().Add(-lookback), limit)
	if err != nil {
		return nil, fmt.Errorf("candidates: %w", err)
	}
	defer rows.Close()
	var out []Candidate
	for rows.Next() {
		var c Candidate
		if err := rows.Scan(&c.ItemID, &c.Fetched, &c.Query, &c.Title); err != nil {
			return nil, fmt.Errorf("candidates: %w", err)
		}
		if c.Query != "" {
			out = append(out, c)
		}
	}
	return out, rows.Err()
}

// ── Tests ─────────────────────────────────────────────────────────────────

// testLoop takes the test requests web has queued and runs them.
func (m *Manager) testLoop(ctx context.Context) {
	for ctx.Err() == nil {
		m.drainTests(ctx)
		if !m.tick(ctx) {
			return
		}
	}
}

func (m *Manager) drainTests(ctx context.Context) {
	// Look before deleting: a delete that finds nothing still fires the
	// statement trigger that keeps the queue's counter, and this runs every tick.
	var pending bool
	if err := m.Pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM tt.integration_test_requests WHERE integration_id NOT LIKE 'ioc:%')`).Scan(&pending); err != nil || !pending {
		if err != nil && ctx.Err() == nil {
			m.Logger.Warn("integration test requests could not be read", "err", err)
		}
		return
	}
	rows, err := m.Pool.Query(ctx, `DELETE FROM tt.integration_test_requests WHERE integration_id IN (
		SELECT integration_id FROM tt.integration_test_requests WHERE integration_id NOT LIKE 'ioc:%' ORDER BY requested_at LIMIT 5 FOR UPDATE SKIP LOCKED)
		RETURNING integration_id, requested_at`)
	if err != nil {
		if ctx.Err() == nil {
			m.Logger.Warn("integration test requests could not be read", "err", err)
		}
		return
	}
	type request struct {
		id string
		at time.Time
	}
	reqs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (request, error) {
		var q request
		return q, r.Scan(&q.id, &q.at)
	})
	if err != nil {
		return
	}
	for _, q := range reqs {
		m.runTest(ctx, q.id, q.at)
	}
}

// testConfigGrace is how long a test request may wait for this worker to see
// the configuration web saw. web queues a test only when the integration is on
// and complete in the file it read; a worker whose copy still says otherwise is
// just behind (the file watcher), so a young request goes back in the queue
// instead of being recorded as "disabled" (a user who saves and tests at once).
const testConfigGrace = 15 * time.Second

// runTest runs one test and records its result. A test is one real request: it
// is held to the same rules as a scheduled one (the integration must be on and
// complete, and the request is counted against the daily cap).
func (m *Manager) runTest(ctx context.Context, id string, requestedAt time.Time) {
	d, known := ByID(id)
	if !known {
		// Not an integration of this build: web queues only registered ids, so
		// this came from somewhere else. Dropped, and no state row is written
		// (state rows exist only for registered integrations).
		return
	}
	result := resultUnavailable
	cfg := m.cfg()
	stateID := id
	if known {
		stateID = d.StateID
		runner := m.runners[d.ID]
		switch {
		case runner == nil || cfg == nil:
		case !Enabled(cfg, d):
			result = resultDisabled
		case len(Missing(cfg, d)) > 0:
			result = resultNotConfigured
		default:
			result = m.test(ctx, d, runner, cfg)
		}
	}
	if age := m.Now().Sub(requestedAt); (result == resultDisabled || result == resultNotConfigured) && age >= 0 && age < testConfigGrace {
		// Not yet: this worker may not have read the saved file. Back in the
		// queue with its original time, so the grace period still ends.
		_, err := m.Pool.Exec(ctx, `INSERT INTO tt.integration_test_requests (integration_id, requested_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`, id, requestedAt)
		if err != nil && ctx.Err() == nil {
			m.Logger.Warn("an integration test request could not be requeued", "integration", id, "err", err)
		}
		return
	}
	_, err := m.Pool.Exec(ctx, `INSERT INTO tt.integration_state (integration_id, last_test_at, last_test_result)
		VALUES ($1, $2, $3)
		ON CONFLICT (integration_id) DO UPDATE SET last_test_at = $2, last_test_result = $3`, stateID, m.Now(), result)
	if err != nil && ctx.Err() == nil {
		m.Logger.Warn("an integration test result could not be recorded", "integration", id, "err", err)
	}
}

func (m *Manager) test(ctx context.Context, d Definition, runner Runner, cfg *config.Config) (result string) {
	defer func() {
		if r := recover(); r != nil {
			result = resultInternal
		}
	}()
	tctx, cancel := context.WithTimeout(ctx, testTimeout)
	defer cancel()
	c := m.call(d, cfg)
	if !c.Reserve(tctx) {
		return resultCap
	}
	if err := runner.Test(tctx, c); err != nil {
		return describe(err)
	}
	return resultOK
}
