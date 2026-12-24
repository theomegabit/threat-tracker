package auth

import (
	"errors"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/ioctrack"
)

// The IOC Tracker's settings page (design §8.6, §10.1): the tracker settings
// (GET/PUT /api/ioc-tracker/settings, a settings section with its own route)
// and one card per lookup provider. web holds no key and asks no provider: a
// test is a row the worker acts on.

const maxIOCCap = 1000000

var iocSettingsSection = &settingSection{
	ID: "ioc_tracker",
	Fields: []settingField{
		{Key: "enabled", Path: "ioc_tracker.enabled", Label: "IOC Tracker on", Kind: kindBool,
			Help: "When off, nothing is cross-referenced or looked up, and nothing can be added."},
		{Key: "default_share", Path: "ioc_tracker.default_share", Label: "Share new indicators with lookup providers by default", Kind: kindBool,
			Help: "When off, a new indicator is only checked against your own feeds until you share it."},
		durationField("ioc_tracker", "default_recheck", "Re-check new indicators every", "", config.Duration(minRecheck), config.Duration(maxRecheck), "1h", "30d"),
		intField("ioc_tracker", "max_tracked", "Most tracked indicators", "", 0, 100000, "0", "100000"),
	},
	read: func(c *config.Config) map[string]any {
		t := c.IOCTracker
		return map[string]any{"enabled": t.Enabled, "default_share": t.DefaultShare,
			"default_recheck": t.DefaultRecheck.String(), "max_tracked": t.MaxTracked}
	},
}

func (q *request) getIOCSettings() { q.getSection(iocSettingsSection) }

func (q *request) putIOCSettings() {
	var in settingsInput
	if !q.decode(&in) {
		return
	}
	q.putSection(iocSettingsSection, in)
}

type iocProviderView struct {
	ioctrack.Info
	Types          []string     `json:"types"`
	Enabled        bool         `json:"enabled"`
	DailyCap       int          `json:"daily_cap"`
	PerMinute      int          `json:"per_minute"`
	Secret         *secretState `json:"secret,omitempty"`
	CallsToday     int          `json:"calls_today"`
	LastTestAt     *time.Time   `json:"last_test_at"`
	LastTestResult *string      `json:"last_test_result"`
}

func secretFor(info ioctrack.Info, p config.IOCProvider) config.SecretRef {
	if info.KeyField == "auth_key" {
		return p.AuthKey
	}
	return p.APIKey
}

func (q *request) iocProviderCfg() (raw []byte, cfg *config.Config, ok bool) {
	api := q.s.iocs
	if api == nil || q.s.pool == nil {
		jsonError(q.w, 503, "the IOC Tracker is unavailable")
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

func iocProviderByID(id string) (ioctrack.Info, ioctrack.LookupProvider, bool) {
	for _, info := range ioctrack.Infos() {
		if info.ID != id {
			continue
		}
		for _, p := range ioctrack.Registered() {
			if p.ID() == id {
				return info, p, true
			}
		}
	}
	return ioctrack.Info{}, nil, false
}

func (q *request) listIOCProviders() {
	raw, cfg, ok := q.iocProviderCfg()
	if !ok {
		return
	}
	type state struct {
		calls  int
		at     *time.Time
		result *string
	}
	states := map[string]state{}
	rows, err := q.s.pool.Query(q.r.Context(), `SELECT integration_id, CASE WHEN last_run_at >= $1 THEN calls_today ELSE 0 END,
		last_test_at, last_test_result FROM tt.integration_state WHERE integration_id LIKE 'ioc:%'`, time.Now().UTC().Truncate(24*time.Hour))
	if err != nil {
		jsonError(q.w, 503, "state unavailable")
		return
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var s state
		if err := rows.Scan(&id, &s.calls, &s.at, &s.result); err != nil {
			jsonError(q.w, 503, "state unavailable")
			return
		}
		states[id] = s
	}
	if rows.Err() != nil {
		jsonError(q.w, 503, "state unavailable")
		return
	}
	out := []iocProviderView{}
	for _, info := range ioctrack.Infos() {
		_, p, found := iocProviderByID(info.ID)
		if !found {
			continue
		}
		c := ioctrack.ProviderConfig(cfg, info.ID)
		s := states[ioctrack.TestPrefix+info.ID]
		v := iocProviderView{Info: info, Types: p.Types(), Enabled: c.Enabled, DailyCap: c.DailyCap, PerMinute: c.PerMinute,
			CallsToday: s.calls, LastTestAt: s.at, LastTestResult: s.result}
		if info.KeyField != "" {
			st := describeSecret(secretFor(info, c))
			v.Secret = &st
		}
		out = append(out, v)
	}
	jsonOK(q.w, map[string]any{"providers": out, "hash": config.Hash(raw), "secrets_provider": cfg.Secrets.Provider})
}

// putIOCProvider saves the toggle, daily cap and per-minute limit of one
// provider. A key is written only through the secret endpoints.
func (q *request) putIOCProvider() {
	var in struct {
		Base      string `json:"base"`
		Enabled   *bool  `json:"enabled"`
		DailyCap  *int   `json:"daily_cap"`
		PerMinute *int   `json:"per_minute"`
	}
	if !q.decode(&in) {
		return
	}
	info, _, found := iocProviderByID(q.r.PathValue("id"))
	if !found {
		jsonError(q.w, 404, "no such lookup provider")
		return
	}
	raw, before, ok := q.iocProviderCfg()
	if !ok {
		return
	}
	current := config.Hash(raw)
	if in.Base == "" {
		jsonError(q.w, 400, "base is required")
		return
	}
	if in.Base != current {
		jsonError(q.w, 409, "configuration changed; reloaded")
		return
	}
	was := ioctrack.ProviderConfig(before, info.ID)
	prefix := "ioc_tracker.providers." + info.ID + "."
	var changes []config.RawChange
	add := func(key string, v any) { changes = append(changes, config.RawChange{Path: prefix + key, Value: v}) }
	if in.Enabled != nil && *in.Enabled != was.Enabled {
		add("enabled", *in.Enabled)
	}
	for _, n := range []struct {
		key      string
		v        *int
		was      int
		offered  bool
		describe string
	}{{"daily_cap", in.DailyCap, was.DailyCap, true, "the daily cap"}, {"per_minute", in.PerMinute, was.PerMinute, info.PerMinute, "the per-minute limit"}} {
		if n.v == nil || *n.v == n.was {
			continue
		}
		if !n.offered {
			jsonError(q.w, 400, info.Label+" has no per-minute limit")
			return
		}
		if *n.v < 0 || *n.v > maxIOCCap {
			jsonError(q.w, 400, n.describe+" must be between 0 and "+strconv.Itoa(maxIOCCap))
			return
		}
		add(n.key, *n.v)
	}
	if len(changes) == 0 {
		jsonOK(q.w, map[string]string{"status": "unchanged", "hash": current})
		return
	}
	edited, err := config.ApplyChanges(raw, changes)
	if err != nil {
		jsonError(q.w, 400, "invalid request")
		return
	}
	paths := make([]string, len(changes))
	for i, c := range changes {
		paths[i] = c.Path
	}
	if !q.onlyChanges(before, edited, paths) {
		return
	}
	// A keyed provider cannot be turned on without its key: say which.
	if after, issues := config.CheckRaw(edited); after == nil || config.HasErrors(issues) {
		msg := "configuration is invalid"
		for _, i := range issues {
			if i.Severity != "warning" {
				msg = i.Message
				break
			}
		}
		jsonError(q.w, 400, msg)
		return
	}
	newHash, err := q.s.iocs.writer.Save(edited, current)
	if err != nil && !config.Committed(err) {
		if auditErr := q.s.auditSource(q.r.Context(), q, "ioc.provider.update.failed", info.ID); auditErr != nil {
			q.s.logger.Warn("provider change failed and its failure could not be audited", "provider", info.ID)
		}
		if errors.Is(err, config.ErrConflict) {
			jsonError(q.w, 409, "configuration changed; reloaded")
			return
		}
		jsonError(q.w, 500, "could not save the configuration")
		return
	}
	if err != nil {
		q.s.logger.Warn("provider change saved; configuration maintenance or sync failed", "provider", info.ID)
	}
	if err := q.s.auditSource(q.r.Context(), q, "ioc.provider.update", info.ID); err != nil {
		q.s.logger.Warn("provider change saved; it could not be audited", "provider", info.ID)
	}
	jsonOK(q.w, map[string]string{"status": "saved", "hash": newHash})
}

type iocTests struct {
	mu   sync.Mutex
	last map[string]time.Time
}

// testIOCProvider queues a test of one provider (see ioctrack/test.go).
func (q *request) testIOCProvider() {
	if !q.empty() {
		return
	}
	info, p, found := iocProviderByID(q.r.PathValue("id"))
	if !found {
		jsonError(q.w, 404, "no such lookup provider")
		return
	}
	_, cfg, ok := q.iocProviderCfg()
	if !ok {
		return
	}
	if !cfg.IOCTracker.Enabled {
		jsonError(q.w, 409, "the IOC Tracker is switched off")
		return
	}
	if !p.Settings(cfg).Enabled {
		jsonError(q.w, 409, info.Label+" is off: turn it on first")
		return
	}
	t := &q.s.iocs.tests
	t.mu.Lock()
	if wait := testGap - time.Since(t.last[info.ID]); wait > 0 {
		t.mu.Unlock()
		q.w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		jsonError(q.w, 429, "a test of "+info.Label+" was just started; wait a few seconds")
		return
	}
	t.last[info.ID] = time.Now()
	t.mu.Unlock()
	id := ioctrack.TestPrefix + info.ID
	var baseline *time.Time
	if err := q.s.pool.QueryRow(q.r.Context(), "SELECT last_test_at FROM tt.integration_state WHERE integration_id = $1", id).Scan(&baseline); err != nil {
		baseline = nil // no row yet
	}
	tag, err := q.s.pool.Exec(q.r.Context(), "INSERT INTO tt.integration_test_requests (integration_id) VALUES ($1) ON CONFLICT DO NOTHING", id)
	if err != nil {
		q.s.logger.Warn("could not queue a provider test", "provider", info.ID, "err", err)
		jsonError(q.w, 503, "could not queue the test")
		return
	}
	if err := q.s.auditSource(q.r.Context(), q, "ioc.provider.test", info.ID); err != nil {
		q.s.logger.Warn("provider test queued; it could not be audited", "provider", info.ID)
	}
	status := "queued"
	if tag.RowsAffected() == 0 {
		status = "already_queued"
	}
	q.w.WriteHeader(http.StatusAccepted)
	jsonOK(q.w, map[string]any{"status": status, "baseline": baseline})
}
