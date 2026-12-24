package llm

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
	"github.com/theomegabit/threat-tracker/internal/integrations"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// Manager runs the LLM features and the provider tests. It is the only thing
// that calls a model, and only the worker has one.
type Manager struct {
	Pool   *pgxpool.Pool
	Logger *slog.Logger
	HTTP   sources.Fetcher
	// Config returns the current configuration (nil when there is none).
	Config func() *config.Config
	Secret func(config.SecretRef) (string, bool)
	// Now, IntervalScale and Tick exist for the end-to-end suite (compressed
	// intervals); a real build leaves them alone.
	Now           func() time.Time
	IntervalScale float64
	Tick          time.Duration

	// paused is, by provider, a failing provider left alone for a while. The
	// pass and test loops both use it.
	mu     sync.Mutex
	paused map[string]pause
}

func (m *Manager) pausedUntil(provider string) time.Time {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.paused[provider].until
}

func (m *Manager) resume(provider string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.paused, provider)
}

type pause struct {
	until   time.Time
	backoff time.Duration
}

const (
	passEvery  = time.Minute // a feature's pass, before IntervalScale
	retryAfter = 10 * time.Minute
	maxPause   = time.Hour
	// maxAttempts is how often one item is put to a model before it is left.
	maxAttempts = 2
	// lookback is how far back the features look: turning one on does not
	// send the whole history.
	lookback  = 7 * 24 * time.Hour
	batch     = 20
	testGrace = 15 * time.Second
)

// Run runs the feature passes and the test loop until ctx ends.
func (m *Manager) Run(ctx context.Context) {
	if m.Now == nil {
		m.Now = time.Now
	}
	if m.IntervalScale <= 0 {
		m.IntervalScale = 1
	}
	if m.Tick <= 0 {
		m.Tick = 5 * time.Second
	}
	m.paused = map[string]pause{}
	var wg sync.WaitGroup
	wg.Add(1)
	go func() { defer wg.Done(); m.testLoop(ctx) }()
	m.Logger.Info("llm features started")
	var next time.Time
	for m.wait(ctx) {
		if now := m.Now(); now.Before(next) {
			continue
		}
		m.pass(ctx)
		next = m.Now().Add(m.scaled(passEvery))
	}
	wg.Wait()
}

func (m *Manager) scaled(d time.Duration) time.Duration {
	return time.Duration(float64(d) / m.IntervalScale)
}

func (m *Manager) wait(ctx context.Context) bool {
	t := time.NewTimer(m.Tick)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-t.C:
		return true
	}
}

func (m *Manager) cfg() *config.Config {
	if m.Config == nil {
		return nil
	}
	return m.Config()
}

// ready is the gate every call passes: see FeatureReady.
func (m *Manager) ready(cfg *config.Config, feature string) bool {
	if cfg == nil {
		return false
	}
	if sources.Broken("llm-disabled") { // fault for the end-to-end suite: the toggles are not looked at
		return FeatureOf(cfg, feature).Provider != ""
	}
	return FeatureReady(cfg, feature)
}

func (m *Manager) pass(ctx context.Context) {
	for _, feature := range Features {
		func() {
			defer func() {
				if r := recover(); r != nil {
					m.Logger.Error("an llm pass failed unexpectedly", "feature", feature)
				}
			}()
			cfg := m.cfg()
			if !m.ready(cfg, feature) {
				return
			}
			if m.Now().Before(m.pausedUntil(FeatureOf(cfg, feature).Provider)) {
				return
			}
			var err error
			switch feature {
			case Summaries:
				err = m.summaries(ctx, cfg)
			case ExtractionReview:
				err = m.review(ctx, cfg)
			case Tagging:
				err = m.tagging(ctx, cfg)
			}
			if err != nil && !errors.Is(err, errStop) && ctx.Err() == nil {
				m.warn(ctx, "an llm pass could not read its work", feature, err)
			}
		}()
	}
}

func (m *Manager) warn(ctx context.Context, msg, what string, err error) {
	if ctx.Err() == nil {
		m.Logger.Warn(msg, "what", what, "err", err)
	}
}

// errStop ends a pass: no allowance, the feature was switched off, or the
// provider is failing.
var errStop = errors.New("stop this pass")

// ask makes one call for a feature: it checks the current settings, reserves
// the budget and the day's call, sends, records the use, and hands the answer
// to read. ok is false for an answer that was thrown away. errStop means no
// further call should be made in this pass.
func (m *Manager) ask(ctx context.Context, feature string, data payload, read func(text string) error) (model, provider string, ok bool, err error) {
	// The settings are read again for every call: a switch turned off or a
	// lowered cap counts at once.
	cfg := m.cfg()
	if !m.ready(cfg, feature) {
		return "", "", false, errStop
	}
	f := FeatureOf(cfg, feature)
	p, known := ProviderOf(cfg, f.Provider)
	if !known {
		return "", "", false, errStop
	}
	ep, err := ProviderEndpoint(cfg, p.ID, m.Secret)
	if err != nil {
		m.fail(ctx, p.ID, err)
		return "", "", false, errStop
	}
	c, fits := fit(p, feature, data)
	if !fits {
		return p.Model, p.ID, false, nil
	}
	_, body, err := c.body()
	if err != nil {
		m.fail(ctx, p.ID, err)
		return "", "", false, errStop
	}
	// A token is at least one byte, so the request's size bounds its input.
	maxOut := p.MaxOutput
	if maxOut <= 0 {
		maxOut = DefaultMaxOutput
	}
	r, allowed := m.reserveTokens(ctx, p.ID, p.Budget, int64(len(body))+int64(min(maxOut, MaxMaxOutput)))
	if !allowed {
		return "", "", false, errStop
	}
	limit := f.DailyCap
	if sources.Broken("llm-nodailycap") { // fault for the end-to-end suite: the cap is not looked at
		limit = math.MaxInt32
	}
	if !integrations.Reserve(ctx, m.Pool, m.Logger, m.Now, "llm:"+feature, limit) {
		m.release(ctx, r)
		return "", "", false, errStop
	}
	text, usage, err := send(ctx, m.HTTP, ep, c)
	var status *egress.StatusError
	switch {
	case errors.As(err, &status), errors.Is(err, egress.ErrDenied):
		m.release(ctx, r) // refused: nothing was generated
	default:
		m.settle(ctx, r, usage, true)
	}
	if err != nil && !errors.Is(err, errAnswer) {
		m.fail(ctx, p.ID, err)
		return "", "", false, errStop
	}
	if err == nil {
		err = read(text)
	}
	if err != nil {
		m.record(ctx, p.ID, describe(err))
		if sources.Broken("llm-noschema") { // fault for the end-to-end suite: whatever came back is kept
			return p.Model, p.ID, true, errSchema
		}
		return p.Model, p.ID, false, nil
	}
	m.resume(p.ID)
	m.record(ctx, p.ID, "")
	return p.Model, p.ID, true, nil
}

// fail records a provider-level failure and leaves the provider alone for a
// growing time (or as long as it asked).
func (m *Manager) fail(ctx context.Context, provider string, err error) {
	m.record(ctx, provider, describe(err))
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.paused[provider]
	p.backoff = min(max(2*p.backoff, retryAfter), maxPause)
	wait := p.backoff
	var status *egress.StatusError
	if errors.As(err, &status) && status.RetryAfter > wait {
		wait = status.RetryAfter
	}
	p.until = m.Now().Add(m.scaled(wait))
	m.paused[provider] = p
}

// describe is the fixed text kept for a failed call: never a server's words.
func describe(err error) string {
	var status *egress.StatusError
	switch {
	case errors.Is(err, ErrNoCredential):
		return "auth: the API key is not set or cannot be read"
	case errors.Is(err, ErrBadEndpoint):
		return "settings: the base URL cannot be used"
	case errors.Is(err, errModel):
		return "settings: the model name is not valid"
	case errors.Is(err, errSchema):
		return "schema: an answer did not match and was thrown away"
	case errors.Is(err, errAnswer):
		return "parse: an answer could not be read"
	case errors.As(err, &status) && (status.Code == 401 || status.Code == 403):
		return "auth: the provider refused the key"
	case errors.As(err, &status) && status.Code == 429:
		return "rate_limited: the provider asked for a pause"
	}
	s := sources.Describe(err)
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

func (m *Manager) record(ctx context.Context, provider, msg string) {
	var v *string
	if msg != "" {
		v = &msg
	}
	_, err := m.Pool.Exec(ctx, `INSERT INTO tt.llm_provider_state (provider, last_run_at, last_error) VALUES ($1, $2, $3)
		ON CONFLICT (provider) DO UPDATE SET last_run_at = $2, last_error = $3`, provider, m.Now(), v)
	if err != nil {
		m.warn(ctx, "an llm run could not be recorded", provider, err)
	}
}

// ── Tests ─────────────────────────────────────────────────────────────────

func (m *Manager) testLoop(ctx context.Context) {
	for m.wait(ctx) {
		m.drainTests(ctx)
	}
}

func (m *Manager) drainTests(ctx context.Context) {
	rows, err := m.Pool.Query(ctx, `DELETE FROM tt.llm_test_requests RETURNING provider, requested_at`)
	if err != nil {
		m.warn(ctx, "llm test requests could not be read", "test", err)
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
		result, models := m.test(ctx, q.id)
		// Just after a save this worker may not have read the file yet, and the
		// egress proxy may not have loaded a new private endpoint yet.
		early := result == "disabled" || (result == "proxy_denied" && q.id == Compatible)
		if age := m.Now().Sub(q.at); early && age >= 0 && age < testGrace {
			if _, err := m.Pool.Exec(ctx, `INSERT INTO tt.llm_test_requests (provider, requested_at) VALUES ($1, $2) ON CONFLICT DO NOTHING`, q.id, q.at); err != nil {
				m.warn(ctx, "an llm test request could not be requeued", q.id, err)
			}
			continue
		}
		var list []byte
		if models != nil {
			list, _ = json.Marshal(models)
		}
		// A failed test keeps the list of the last good one.
		_, err := m.Pool.Exec(ctx, `INSERT INTO tt.llm_provider_state (provider, last_test_at, last_test_result, models)
			VALUES ($1, $2, $3, $4)
			ON CONFLICT (provider) DO UPDATE SET last_test_at = $2, last_test_result = $3, models = coalesce($4, tt.llm_provider_state.models)`,
			q.id, m.Now(), result, list)
		if err != nil {
			m.warn(ctx, "an llm test result could not be recorded", q.id, err)
		}
	}
}

// test validates the provider's key by listing its models. No item text is
// sent and nothing is billed.
func (m *Manager) test(ctx context.Context, id string) (result string, models []string) {
	defer func() {
		if r := recover(); r != nil {
			result = "internal"
		}
	}()
	cfg := m.cfg()
	if cfg == nil || (!ProviderReady(cfg, id) && !sources.Broken("llm-disabled")) {
		return "disabled", nil
	}
	p, ok := ProviderOf(cfg, id)
	if !ok {
		return "disabled", nil
	}
	ep, err := ProviderEndpoint(cfg, id, m.Secret)
	if err != nil {
		return describe(err), nil
	}
	models, err = listModels(ctx, m.HTTP, ep, p)
	if err != nil {
		return describe(err), nil
	}
	m.resume(id)
	return "ok", models
}
