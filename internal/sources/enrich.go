package sources

import (
	"context"
	"errors"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
)

// Enricher fills in what the worker knows about each CVE in tt.cves (design
// §6.1): CVSS, severity, CWE, vendors and products from the NVD (one request per
// CVE, cached), the EPSS score from FIRST (batched) and the CISA KEV flag (one
// catalog). Each lookup is off until the configuration (enrichment.*) turns it
// on, and the configuration is read again on every tick, so a change applies
// without a restart.
//
// The three lookups run independently, so a long NVD backlog does not hold up
// the daily EPSS and KEV runs. Everything goes through the egress client. The
// responses are hostile JSON: sizes and counts are bounded, values are
// validated, and a response that does not pass stores nothing, so a bad answer
// never overwrites a good stored value.
type Enricher struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	HTTP   Fetcher
	// Config returns the current configuration (nil when there is none).
	Config func() *config.Config
	// Secret resolves a secret reference the worker holds (the NVD key).
	Secret func(config.SecretRef) (string, bool)
	// Now, Random, TimeScale, RateScale and Tick exist for the end-to-end suite
	// (compressed time); normal builds leave them alone.
	Now    func() time.Time
	Random func() float64
	// TimeScale divides the TTL, the intervals and the length of a "day".
	TimeScale float64
	// RateScale divides the 30-second NVD rate-limit window.
	RateScale float64
	Tick      time.Duration

	dayOrigin time.Time
}

// Integration ids in tt.integration_state: calls today, the last run and the
// category of the last error (never the server's text).
const (
	enrichNVDID  = "enrichment-nvd"
	enrichEPSSID = "enrichment-epss"
	enrichKEVID  = "enrichment-kev"
)

const (
	// nvdWindow is the NVD's rate-limit window; the limits are per window.
	nvdRateWindow    = 30 * time.Second
	nvdLimitNoKey    = 5
	nvdLimitWithKey  = 50
	nvdCandidateRows = 50
	// nvdBadRun is how many answers in a row may be unusable before the whole
	// lookup backs off (a maintenance page that answers 200 for everything).
	nvdBadRun = 5
	// nvdNotFoundTTL is the longest a "the NVD does not know it" answer is kept:
	// a brand-new CVE often appears in the NVD within hours.
	nvdNotFoundTTL = 24 * time.Hour
	// nvdSkipFor keeps a CVE whose answer was unusable out of the next passes.
	nvdSkipFor = 10 * time.Minute
	nvdSkipMax = 10000

	feedMinGap     = 10 * time.Minute // between two runs started by "a CVE has never been checked"
	feedRetryBase  = 15 * time.Minute // first retry after a failed feed run
	enrichDefTick  = 5 * time.Second
	enrichMaxDelay = 24 * time.Hour
)

func (e *Enricher) init() {
	if e.Now == nil {
		e.Now = time.Now
	}
	if e.Random == nil {
		e.Random = func() float64 { return 0.5 }
	}
	if e.TimeScale <= 0 {
		e.TimeScale = 1
	}
	if e.RateScale <= 0 {
		e.RateScale = 1
	}
	if e.Tick <= 0 {
		e.Tick = enrichDefTick
	}
	// A real day is a UTC day. The end-to-end suite compresses days, and then
	// counts them from its own start, so a run never straddles a day boundary by
	// accident.
	e.dayOrigin = time.Unix(0, 0).UTC()
	if e.TimeScale > 1 {
		e.dayOrigin = e.Now()
	}
}

func (e *Enricher) cfg() *config.Config {
	if e.Config == nil {
		return nil
	}
	return e.Config()
}

// scaled shortens a real duration by the suite's time scale.
func (e *Enricher) scaled(d time.Duration) time.Duration {
	return time.Duration(float64(d) / e.TimeScale)
}

// Run starts the lookups and returns when ctx ends.
func (e *Enricher) Run(ctx context.Context) {
	e.init()
	e.Logger.Info("vulnerability enrichment started")
	var wg sync.WaitGroup
	for _, run := range []func(context.Context){e.runNVD, e.runEPSS, e.runKEV} {
		wg.Add(1)
		go func() {
			defer wg.Done()
			run(ctx)
		}()
	}
	wg.Wait()
}

// loop calls pass on every tick until ctx ends. A panic in a pass (a parser
// given hostile input) is logged and the loop carries on.
func (e *Enricher) loop(ctx context.Context, name string, pass func(context.Context)) {
	t := time.NewTicker(e.Tick)
	defer t.Stop()
	for {
		func() {
			defer func() {
				if r := recover(); r != nil {
					e.Logger.Error("enrichment pass failed unexpectedly", "job", name)
				}
			}()
			pass(ctx)
		}()
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}

// sleep waits d or until ctx ends; it reports whether the wait completed.
func sleep(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

// ── Daily cap and status (tt.integration_state) ───────────────────────────

// dayLen is the length of a "day" for the daily cap.
func (e *Enricher) dayLen() time.Duration { return e.scaled(24 * time.Hour) }

// dayStart is the start of the day that contains t.
func (e *Enricher) dayStart(t time.Time) time.Time {
	n := t.Sub(e.dayOrigin) / e.dayLen()
	return e.dayOrigin.Add(n * e.dayLen())
}

// callsToday is how many requests the lookup has made in the current day.
func (e *Enricher) callsToday(ctx context.Context, id string) (int, error) {
	var n int
	err := e.Pool.QueryRow(ctx, `SELECT CASE WHEN last_run_at >= $2 THEN calls_today ELSE 0 END
		FROM tt.integration_state WHERE integration_id = $1`, id, e.dayStart(e.Now())).Scan(&n)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, nil
	}
	return n, err
}

// reserve counts one request against the day's allowance before it is sent,
// in one statement: the count goes up only if it is still below limit (the UTC
// day rolling over is handled in the same statement). It reports whether the
// request may go out. If the allowance is used up, or the count cannot be
// saved, the answer is no: a request that is not counted is never sent (a
// request that then fails still used the provider's allowance).
func (e *Enricher) reserve(ctx context.Context, id string, limit int) bool {
	if broken("nocap") {
		limit = math.MaxInt32
	}
	if limit <= 0 {
		return false
	}
	now := e.Now()
	day := e.dayStart(now)
	var n int
	err := e.Pool.QueryRow(ctx, `INSERT INTO tt.integration_state AS s (integration_id, calls_today, last_run_at)
		VALUES ($1, 1, $2)
		ON CONFLICT (integration_id) DO UPDATE SET
			calls_today = CASE WHEN s.last_run_at >= $3 THEN s.calls_today + 1 ELSE 1 END,
			last_run_at = GREATEST(s.last_run_at, $2)
		WHERE (CASE WHEN s.last_run_at >= $3 THEN s.calls_today ELSE 0 END) < $4
		RETURNING calls_today`, id, now, day, limit).Scan(&n)
	switch {
	case err == nil:
		// The call was counted against the day of now. If that day has ended
		// while the statement ran (or before it), the request would go out on
		// a day it was not counted against, so it is not sent; the slot is
		// simply lost. last_run_at never moves backwards (GREATEST above).
		if !broken("nocap") && !e.dayStart(e.Now()).Equal(day) {
			return false
		}
		return true
	case errors.Is(err, pgx.ErrNoRows):
		return false // the day's allowance is used up
	}
	if ctx.Err() == nil {
		e.Logger.Warn("enrichment could not count a call; the request is not sent", "job", id, "err", err)
	}
	return broken("reserve-open") // a broken build sends it anyway
}

// errNoAllowance is the status of a feed run whose request could not be reserved.
func errNoAllowance() error {
	return &fetchError{catStore, "the request could not be counted or the daily limit is reached; nothing was sent"}
}

// setError records the outcome of the last run: the error category, or none.
// What is stored is a fixed category (Describe), never anything a server said.
func (e *Enricher) setError(ctx context.Context, id string, err error) {
	var msg *string
	if err != nil {
		s := Describe(err)
		if broken("errtext") {
			s = err.Error() + " " + lastServerText
		}
		if len(s) > maxError {
			s = s[:maxError]
		}
		msg = &s
	}
	_, derr := e.Pool.Exec(ctx, `INSERT INTO tt.integration_state (integration_id, last_run_at, last_error)
		VALUES ($1, $2, $3)
		ON CONFLICT (integration_id) DO UPDATE SET last_error = $3`, id, e.Now(), msg)
	if derr != nil && ctx.Err() == nil {
		e.Logger.Warn("enrichment could not record a run", "job", id, "err", derr)
	}
}

// lastServerText is used only by the suite's broken build (errtext), which
// stores a server's words in the status. It stays empty otherwise.
var lastServerText string

// ── Requests ──────────────────────────────────────────────────────────────

// fetchJSON makes one request through the egress client and decodes the JSON
// answer into dst. maxBody is a cap on the decoded size, below the egress
// client's own. The HTTP status of a failed request is in the returned error
// (an *egress.StatusError); nothing the server said is in any error.
func (e *Enricher) fetchJSON(ctx context.Context, url string, headers map[string]string, maxBody int, dst any) error {
	fctx, cancel := context.WithTimeout(ctx, 40*time.Second)
	defer cancel()
	resp, err := e.HTTP.Do(fctx, egress.Request{
		URL:     url,
		Accept:  []string{"application/json", "text/json"},
		Headers: headers,
		// The provider's own, smaller limit applies while the body is read.
		MaxBody: lateLimit(maxBody),
	})
	if err != nil {
		return err
	}
	if len(resp.Body) > maxBody {
		return egress.ErrTooLarge
	}
	derr := decodeJSON(resp.Body, dst)
	if derr != nil && broken("errtext") {
		lastServerText = string(resp.Body[:min(len(resp.Body), 200)])
	}
	return derr
}

// lateLimit is the per-request body limit passed to the egress client. The
// suite's broken build (late-limit) passes none, so the provider's limit is
// applied only after the whole body has been read.
func lateLimit(n int) int64 {
	if broken("late-limit") {
		return 0
	}
	return int64(n)
}

// blocking reports whether err means "the provider is not usable right now"
// (rate limited, refused, overloaded or unreachable), as opposed to an answer
// that was received but is unusable.
func blocking(err error) bool {
	var se *egress.StatusError
	if errors.As(err, &se) {
		return se.Code == 429 || se.Code == 403 || se.Code >= 500
	}
	var fe *fetchError
	if errors.As(err, &fe) {
		return false
	}
	switch {
	case errors.Is(err, egress.ErrContentType), errors.Is(err, egress.ErrTooLarge), errors.Is(err, egress.ErrEncoding):
		return false
	}
	return true // transport trouble, a timeout, a proxy refusal
}

// retryAfterOf is the server's Retry-After in err, or zero.
func retryAfterOf(err error) time.Duration {
	var se *egress.StatusError
	if errors.As(err, &se) && !broken("noretryafter") {
		return min(se.RetryAfter, enrichMaxDelay)
	}
	return 0
}

// nvdKey is the NVD API key to send (empty: none). It comes from
// integrations.nvd and is used only when that integration is enabled.
func (e *Enricher) nvdKey(cfg *config.Config) string {
	in := cfg.Integrations.NVD
	if !in.Enabled || in.APIKey == "" || e.Secret == nil {
		return ""
	}
	v, ok := e.Secret(in.APIKey)
	if !ok {
		e.Logger.Warn("an integration key is not available to the worker; the request is sent without it")
		return ""
	}
	if looksSourceBound(v) && !broken("intbound") {
		e.Logger.Warn("an integration key is a source-bound secret and is not used; the request is sent without it", "integration", "nvd")
		return ""
	}
	return v
}
