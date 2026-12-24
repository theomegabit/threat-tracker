package auth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/integrations"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// integrationAPI is what the integration endpoints need: the config file, the
// writer that saves it (the one the rest of web uses, so the watcher records a
// change as made in the UI) and the clock of the per-integration test limit.
// web holds no secret and makes no request to any provider: a test is a row in
// tt.integration_test_requests that the worker acts on.
type integrationAPI struct {
	path   string
	writer *config.Writer

	mu       sync.Mutex
	lastTest map[string]time.Time
}

// testGap is the shortest time between two tests of one integration. Tests are
// real requests to a provider, some of them paid.
const testGap = 5 * time.Second

// EnableIntegrations turns on GET/PUT /api/integrations and the test endpoint
// (design §10, §8.5). A change is validated and saved through the config writer
// exactly as a hand edit would be checked. Call it before the server starts
// serving.
func (s *Service) EnableIntegrations(path string, writer *config.Writer) {
	s.integrations = &integrationAPI{path: path, writer: writer, lastTest: map[string]time.Time{}}
}

// integrationInput is the JSON a save accepts. A member that is absent is left
// as it is. Fields holds the non-secret settings by name; a secret field in it
// is refused.
type integrationInput struct {
	Base     string                     `json:"base"`
	Enabled  *bool                      `json:"enabled"`
	Interval *string                    `json:"interval"`
	DailyCap *int                       `json:"daily_cap"`
	Lookback *string                    `json:"lookback"`
	Provider *string                    `json:"provider"`
	Fields   map[string]json.RawMessage `json:"fields"`
}

type integrationFieldView struct {
	integrations.Field
	// Value is the saved value of a non-secret field. A secret field has none.
	Value  any          `json:"value"`
	Secret *secretState `json:"secret,omitempty"`
}

type integrationStateView struct {
	CallsToday     int        `json:"calls_today"`
	DailyCap       *int       `json:"daily_cap"`
	LastRunAt      *time.Time `json:"last_run_at"`
	LastError      *string    `json:"last_error"`
	LastTestAt     *time.Time `json:"last_test_at"`
	LastTestResult *string    `json:"last_test_result"`
}

type integrationView struct {
	ID        string                  `json:"id"`
	Label     string                  `json:"label"`
	Purpose   string                  `json:"purpose"`
	Offer     integrations.Offer      `json:"offer"`
	Providers []integrations.Provider `json:"providers,omitempty"`
	Interval  bool                    `json:"has_interval"`
	DailyCap  bool                    `json:"has_daily_cap"`
	Lookback  bool                    `json:"has_lookback"`
	Egress    []string                `json:"egress"`
	Test      string                  `json:"test"`
	Available bool                    `json:"available"`
	Settings  integrations.Settings   `json:"settings"`
	Fields    []integrationFieldView  `json:"fields"`
	State     integrationStateView    `json:"state"`
}

func (q *request) integrationCfg() (raw []byte, cfg *config.Config, ok bool) {
	api := q.s.integrations
	if api == nil {
		jsonError(q.w, 503, "integrations are unavailable")
		return nil, nil, false
	}
	raw, err := os.ReadFile(api.path) // #nosec G304 G703 -- the operator-named config file
	if err != nil {
		jsonError(q.w, 503, "configuration unavailable")
		return nil, nil, false
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		jsonError(q.w, 409, "configuration is invalid")
		return nil, nil, false
	}
	return raw, cfg, true
}

func (q *request) integrationStates(ctx context.Context) (map[string]integrationStateView, error) {
	day := time.Now().UTC().Truncate(24 * time.Hour)
	// Only the rows of registered integrations (state ids), so the size of the
	// answer does not depend on what else the table holds.
	ids := make([]string, 0, len(integrations.All()))
	for _, d := range integrations.All() {
		ids = append(ids, d.StateID)
	}
	rows, err := q.s.pool.Query(ctx, `SELECT integration_id, CASE WHEN last_run_at >= $1 THEN calls_today ELSE 0 END,
			last_run_at, last_error, last_test_at, last_test_result FROM tt.integration_state WHERE integration_id = ANY($2)`, day, ids)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := map[string]integrationStateView{}
	for rows.Next() {
		var id string
		var v integrationStateView
		if err := rows.Scan(&id, &v.CallsToday, &v.LastRunAt, &v.LastError, &v.LastTestAt, &v.LastTestResult); err != nil {
			return nil, err
		}
		out[id] = v
	}
	return out, rows.Err()
}

func (q *request) listIntegrations() {
	raw, cfg, ok := q.integrationCfg()
	if !ok {
		return
	}
	if q.s.pool == nil {
		jsonError(q.w, 503, "state unavailable")
		return
	}
	states, err := q.integrationStates(q.r.Context())
	if err != nil {
		jsonError(q.w, 503, "state unavailable")
		return
	}
	defs := integrations.All()
	out := make([]integrationView, 0, len(defs))
	for _, d := range defs {
		set := integrations.Read(cfg, d)
		v := integrationView{
			ID: d.ID, Label: d.Label, Purpose: d.Purpose, Offer: d.Offer, Providers: d.Providers,
			Interval: d.Interval, DailyCap: d.DailyCap, Lookback: d.Lookback, Test: d.Test,
			Egress: integrations.Domains(cfg, d), Available: integrations.HasRunner(d.ID),
			Settings: set, Fields: make([]integrationFieldView, 0, len(d.Fields)),
			State: states[d.StateID],
		}
		if d.DailyCap {
			c := set.DailyCap
			v.State.DailyCap = &c
		}
		for _, f := range d.Fields {
			fv := integrationFieldView{Field: f}
			if f.Kind == integrations.KindSecret {
				st := describeSecret(integrations.SecretRefOf(cfg, d.ID, f))
				fv.Secret = &st
			} else {
				fv.Value = set.Values[f.Name]
			}
			v.Fields = append(v.Fields, fv)
		}
		out = append(out, v)
	}
	// secrets_provider tells the page how a pasted key is stored (design §4.7).
	jsonOK(q.w, map[string]any{"integrations": out, "hash": config.Hash(raw), "secrets_provider": cfg.Secrets.Provider})
}

func (q *request) putIntegration() {
	var in integrationInput
	if !q.decode(&in) {
		return
	}
	d, found := integrations.ByID(q.r.PathValue("id"))
	if !found {
		jsonError(q.w, 404, "no such integration")
		return
	}
	raw, before, ok := q.integrationCfg()
	if !ok {
		return
	}
	current := config.Hash(raw)
	if in.Base == "" {
		jsonError(q.w, 400, "base is required")
		return
	}
	if in.Base != current && !sources.Broken("int-noconflict") {
		jsonError(q.w, 409, "configuration changed; reloaded")
		return
	}
	changes, err := integrations.Plan(d, integrations.Edit{
		Enabled: in.Enabled, Interval: in.Interval, DailyCap: in.DailyCap,
		Lookback: in.Lookback, Provider: in.Provider, Fields: in.Fields,
	})
	var problem *integrations.Problem
	if errors.As(err, &problem) {
		jsonError(q.w, 400, problem.Message)
		return
	}
	if err != nil {
		jsonError(q.w, 400, "invalid request")
		return
	}
	edited, err := config.ApplyChanges(raw, changes)
	if err != nil {
		jsonError(q.w, 400, "invalid request")
		return
	}
	// Turning an integration on needs its required fields, and the answer says
	// which are missing (a secret is set first, with the paste-a-key control).
	if after, _ := config.CheckRaw(edited); after != nil && integrations.Enabled(after, d) {
		if missing := integrations.Missing(after, d); len(missing) > 0 {
			labels := make([]string, 0, len(missing))
			for _, name := range missing {
				if f, ok := d.Field(name); ok {
					labels = append(labels, f.Label)
				}
			}
			w := q.w
			w.WriteHeader(400)
			jsonOK(w, map[string]any{"error": "cannot turn on " + d.Label + ": " + strings.Join(labels, ", ") + " not set", "missing": missing})
			return
		}
	}
	// An alias in the file must not carry this edit to another section (the
	// compatible LLM endpoint, say, which needs a fresh re-authentication).
	paths := make([]string, len(changes))
	for i, c := range changes {
		paths[i] = c.Path
	}
	if !q.onlyChanges(before, edited, paths) {
		return
	}
	api := q.s.integrations
	newHash, err := api.writer.Save(edited, current)
	if err != nil && !config.Committed(err) {
		if auditErr := q.s.auditSource(q.r.Context(), q, "integration.update.failed", d.ID); auditErr != nil {
			q.s.logger.Warn("integration change failed and its failure could not be audited", "integration", d.ID)
		}
		var invalid *config.InvalidError
		switch {
		case errors.Is(err, config.ErrConflict):
			jsonError(q.w, 409, "configuration changed; reloaded")
		case errors.As(err, &invalid):
			q.w.WriteHeader(422)
			type issue struct {
				Path    string `json:"path"`
				Message string `json:"message"`
			}
			issues := []issue{}
			for _, i := range invalid.Issues {
				if i.Severity != "warning" {
					issues = append(issues, issue{Path: i.Path, Message: i.Message})
				}
			}
			jsonOK(q.w, map[string]any{"error": "configuration is invalid", "issues": issues})
		default:
			jsonError(q.w, 500, "could not save the configuration")
		}
		return
	}
	if err != nil {
		q.s.logger.Warn("integration change saved; configuration maintenance or sync failed", "integration", d.ID)
	}
	if err := q.s.auditSource(q.r.Context(), q, "integration.update", d.ID); err != nil {
		q.s.logger.Warn("integration change saved; it could not be audited", "integration", d.ID)
	}
	jsonOK(q.w, map[string]string{"status": "saved", "hash": newHash})
}

// testIntegration queues a test. web cannot run it: it holds no secret and has
// no way out. It inserts the integration's id into tt.integration_test_requests
// (one pending request per integration) and the worker runs the test with the
// resolved secrets through the egress client, then records the outcome in
// tt.integration_state, which the page reads.
func (q *request) testIntegration() {
	if !q.empty() {
		return
	}
	d, found := integrations.ByID(q.r.PathValue("id"))
	if !found {
		jsonError(q.w, 404, "no such integration")
		return
	}
	_, cfg, ok := q.integrationCfg()
	if !ok {
		return
	}
	switch {
	case q.s.pool == nil:
		jsonError(q.w, 503, "tests are unavailable")
		return
	case !integrations.HasRunner(d.ID):
		jsonError(q.w, 409, "the client for "+d.Label+" is not part of this release yet")
		return
	case !integrations.Enabled(cfg, d):
		jsonError(q.w, 409, d.Label+" is off: turn it on first")
		return
	}
	if missing := integrations.Missing(cfg, d); len(missing) > 0 {
		jsonError(q.w, 409, "set the required fields of "+d.Label+" first")
		return
	}
	api := q.s.integrations
	api.mu.Lock()
	last := api.lastTest[d.ID]
	wait := testGap - time.Since(last)
	if wait > 0 {
		api.mu.Unlock()
		q.w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		jsonError(q.w, 429, "a test of "+d.Label+" was just started; wait a few seconds")
		return
	}
	api.lastTest[d.ID] = time.Now()
	api.mu.Unlock()
	if sources.Broken("int-webtest") {
		// Fault for the end-to-end suite: the test "runs" in web and answers at
		// once, though web has no secret and no way out.
		jsonOK(q.w, map[string]string{"status": "done", "result": "ok"})
		return
	}
	var baseline *time.Time
	if err := q.s.pool.QueryRow(q.r.Context(), "SELECT last_test_at FROM tt.integration_state WHERE integration_id = $1", d.StateID).Scan(&baseline); err != nil {
		baseline = nil // no row yet
	}
	// One pending request per integration (the primary key). ON CONFLICT without
	// a target needs only INSERT: naming the column would also require SELECT.
	tag, err := q.s.pool.Exec(q.r.Context(), "INSERT INTO tt.integration_test_requests (integration_id) VALUES ($1) ON CONFLICT DO NOTHING", d.ID)
	if err != nil {
		q.s.logger.Warn("could not queue an integration test", "integration", d.ID, "err", err)
		jsonError(q.w, 503, "could not queue the test")
		return
	}
	if err := q.s.auditSource(q.r.Context(), q, "integration.test", d.ID); err != nil {
		q.s.logger.Warn("integration test queued; it could not be audited", "integration", d.ID)
	}
	status := "queued"
	if tag.RowsAffected() == 0 {
		status = "already_queued"
	}
	q.w.WriteHeader(http.StatusAccepted)
	jsonOK(q.w, map[string]any{"status": status, "baseline": baseline})
}
