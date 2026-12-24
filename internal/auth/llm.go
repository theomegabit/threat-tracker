package auth

import (
	"context"
	"encoding/json"
	"errors"
	"math"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/llm"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// The LLM settings API (design §11, §8.5). The generic settings API refuses the
// llm section on purpose; this one knows its rules: keys are never accepted
// here (they are stored through the secrets endpoints), turning a provider on
// needs the data-egress warning acknowledged, the private-endpoint exception
// needs a fresh re-authentication, and the audit row names the changed paths
// only. web holds no key and makes no request to a provider: a test is a row
// the worker acts on.

// llmTests paces the Test button per provider.
var llmTests = struct {
	sync.Mutex
	last map[*Service]map[string]time.Time
}{last: map[*Service]map[string]time.Time{}}

type llmUsageView struct {
	Month        string  `json:"month"`
	InputTokens  int64   `json:"input_tokens"`
	OutputTokens int64   `json:"output_tokens"`
	Calls        int64   `json:"calls"`
	Spend        float64 `json:"spend_estimate"`
	Paused       bool    `json:"paused"`
}

type llmProviderView struct {
	ID           string       `json:"id"`
	Label        string       `json:"label"`
	Enabled      bool         `json:"enabled"`
	KeyPath      string       `json:"key_path"`
	Key          secretState  `json:"key"`
	Model        string       `json:"model"`
	MaxOutput    int          `json:"max_output_tokens"`
	Timeout      string       `json:"timeout"`
	Budget       int64        `json:"monthly_token_budget"`
	PriceInput   float64      `json:"price_input"`
	PriceOutput  float64      `json:"price_output"`
	Organization string       `json:"organization"`
	Project      string       `json:"project"`
	BaseURL      string       `json:"base_url"`
	DisplayName  string       `json:"display_name"`
	AllowPrivate string       `json:"allow_private_endpoint"`
	Models       []string     `json:"models"`
	LastTestAt   *time.Time   `json:"last_test_at"`
	LastTest     *string      `json:"last_test_result"`
	LastError    *string      `json:"last_error"`
	Usage        llmUsageView `json:"usage"`
}

type llmFeatureView struct {
	ID         string `json:"id"`
	Enabled    bool   `json:"enabled"`
	Provider   string `json:"provider"`
	DailyCap   int    `json:"daily_cap"`
	CallsToday int    `json:"calls_today"`
	Groups     string `json:"groups,omitempty"`
	MinSources int    `json:"min_sources,omitempty"`
}

// llmProviders reads each provider's settings, state and use this month.
func (q *request) llmProviders(ctx context.Context, cfg *config.Config) ([]llmProviderView, error) {
	now := time.Now().UTC()
	month := time.Date(now.Year(), now.Month(), 1, 0, 0, 0, 0, time.UTC)
	out := make([]llmProviderView, 0, len(llm.Providers))
	for _, id := range llm.Providers {
		p, _ := llm.ProviderOf(cfg, id)
		out = append(out, llmProviderView{
			ID: id, Label: llm.Label(cfg, id), Enabled: p.Enabled, KeyPath: "llm.providers." + id + ".api_key", Key: describeSecret(p.APIKey),
			Model: p.Model, MaxOutput: p.MaxOutput, Timeout: config.Duration(p.Timeout).String(), Budget: p.Budget,
			PriceInput: p.PriceInput, PriceOutput: p.PriceOutput, Organization: p.Organization, Project: p.Project,
			BaseURL: p.BaseURL, DisplayName: p.DisplayName, AllowPrivate: p.AllowPrivate, Models: []string{},
			Usage: llmUsageView{Month: month.Format("2006-01")},
		})
	}
	byID := func(id string) *llmProviderView {
		for i := range out {
			if out[i].ID == id {
				return &out[i]
			}
		}
		return nil
	}
	rows, err := q.s.pool.Query(ctx, `SELECT provider, last_test_at, last_test_result, last_error, models FROM tt.llm_provider_state`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var id string
		var at *time.Time
		var test, lastErr *string
		var models []byte
		if err := rows.Scan(&id, &at, &test, &lastErr, &models); err != nil {
			return nil, err
		}
		if v := byID(id); v != nil {
			v.LastTestAt, v.LastTest, v.LastError = at, test, lastErr
			var list []string
			if len(models) > 0 && json.Unmarshal(models, &list) == nil {
				v.Models = list
			}
		}
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	use, err := q.s.pool.Query(ctx, `SELECT provider, input_tokens, output_tokens, calls, coalesce(blocked_budget, -1) FROM tt.llm_usage WHERE month = $1`, month)
	if err != nil {
		return nil, err
	}
	defer use.Close()
	for use.Next() {
		var id string
		var in, outTokens, calls, blocked int64
		if err := use.Scan(&id, &in, &outTokens, &calls, &blocked); err != nil {
			return nil, err
		}
		if v := byID(id); v != nil {
			p, _ := llm.ProviderOf(cfg, id)
			v.Usage.InputTokens, v.Usage.OutputTokens, v.Usage.Calls = in, outTokens, calls
			v.Usage.Spend = p.Spend(in, outTokens)
			v.Usage.Paused = p.Budget > 0 && (blocked == p.Budget || in+outTokens >= p.Budget)
		}
	}
	return out, use.Err()
}

func (q *request) getLLM() {
	raw, cfg, ok := q.settingsCfg()
	if !ok {
		return
	}
	if q.s.pool == nil {
		jsonError(q.w, 503, "state unavailable")
		return
	}
	ctx := q.r.Context()
	providers, err := q.llmProviders(ctx, cfg)
	if err != nil {
		jsonError(q.w, 503, "state unavailable")
		return
	}
	day := time.Now().UTC().Truncate(24 * time.Hour)
	features := make([]llmFeatureView, 0, len(llm.Features))
	for _, id := range llm.Features {
		f := llm.FeatureOf(cfg, id)
		v := llmFeatureView{ID: id, Enabled: f.Enabled, Provider: f.Provider, DailyCap: f.DailyCap, Groups: f.Groups, MinSources: f.MinSources}
		// No row means no call yet today.
		if err := q.s.pool.QueryRow(ctx, `SELECT coalesce(sum(calls_today), 0) FROM tt.integration_state WHERE integration_id = $1 AND last_run_at >= $2`, "llm:"+id, day).Scan(&v.CallsToday); err != nil {
			jsonError(q.w, 503, "state unavailable")
			return
		}
		features = append(features, v)
	}
	jsonOK(q.w, map[string]any{"hash": config.Hash(raw), "secrets_provider": cfg.Secrets.Provider,
		"acknowledged_data_egress": cfg.LLM.AcknowledgedDataEgress, "providers": providers, "features": features})
}

type llmInput struct {
	Base              string                                `json:"base"`
	AcknowledgeEgress bool                                  `json:"acknowledge_egress"`
	Providers         map[string]map[string]json.RawMessage `json:"providers"`
	Features          map[string]map[string]json.RawMessage `json:"features"`
}

func llmBool(raw json.RawMessage) (any, bool) {
	var v bool
	return v, json.Unmarshal(raw, &v) == nil
}

func llmInt(lo, hi int64) func(json.RawMessage) (any, bool) {
	return func(raw json.RawMessage) (any, bool) {
		var v int64
		return v, json.Unmarshal(raw, &v) == nil && v >= lo && v <= hi
	}
}

func llmString(ok func(string) bool) func(json.RawMessage) (any, bool) {
	return func(raw json.RawMessage) (any, bool) {
		var v string
		if json.Unmarshal(raw, &v) != nil {
			return nil, false
		}
		v = strings.TrimSpace(v)
		return v, utf8.RuneCountInString(v) <= 512 && !strings.ContainsFunc(v, func(r rune) bool { return r < 0x20 || r == 0x7f }) && ok(v)
	}
}

func llmPrice(raw json.RawMessage) (any, bool) {
	var v float64
	return v, json.Unmarshal(raw, &v) == nil && v >= 0 && v <= 10000 && !math.IsNaN(v)
}

type llmField struct {
	path  string // under llm.providers.<id> or llm.features.<id>
	only  string // the one provider or feature that has it ("" = all)
	parse func(json.RawMessage) (any, bool)
}

var llmProviderFields = map[string]llmField{
	"enabled":           {path: "enabled", parse: llmBool},
	"model":             {path: "model", parse: llmString(func(s string) bool { return s == "" || llm.ValidModel(s) })},
	"max_output_tokens": {path: "max_output_tokens", parse: llmInt(1, llm.MaxMaxOutput)},
	"timeout": {path: "timeout", parse: llmString(func(s string) bool {
		d, err := config.ParseDuration(s)
		return err == nil && time.Duration(d) >= llm.MinTimeout && time.Duration(d) <= llm.MaxTimeout
	})},
	"monthly_token_budget": {path: "monthly_token_budget", parse: llmInt(0, 1_000_000_000_000)},
	"price_input":          {path: "price_per_mtok.input", parse: llmPrice},
	"price_output":         {path: "price_per_mtok.output", parse: llmPrice},
	"organization":         {path: "organization", only: llm.OpenAI, parse: llmString(func(s string) bool { return len(s) <= 128 })},
	"project":              {path: "project", only: llm.OpenAI, parse: llmString(func(s string) bool { return len(s) <= 128 })},
	"base_url": {path: "base_url", only: llm.Compatible, parse: llmString(func(s string) bool {
		if s == "" {
			return true
		}
		u, err := url.Parse(s)
		return err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Hostname() != "" && u.User == nil && !strings.ContainsAny(s, "?#")
	})},
	"display_name":           {path: "display_name", only: llm.Compatible, parse: llmString(func(s string) bool { return utf8.RuneCountInString(s) <= 64 })},
	"allow_private_endpoint": {path: "allow_private_endpoint", only: llm.Compatible, parse: llmString(func(s string) bool { return len(s) <= 260 })},
}

var llmFeatureFields = map[string]llmField{
	"enabled":     {path: "enabled", parse: llmBool},
	"provider":    {path: "provider", parse: llmString(func(s string) bool { return slices.Contains(llm.Providers, s) })},
	"daily_cap":   {path: "daily_cap", parse: llmInt(0, config.IntegrationMaxDailyCap)},
	"groups":      {path: "groups", only: llm.Summaries, parse: llmString(func(s string) bool { return s == "all" || s == "min-sources" || s == "watchlist" })},
	"min_sources": {path: "min_sources", only: llm.Summaries, parse: llmInt(1, 100)},
}

// llmSettingPaths lists every path this API can write, for the audit page.
func llmSettingPaths() []string {
	out := []string{"llm.acknowledged_data_egress"}
	for _, id := range llm.Providers {
		for _, f := range llmProviderFields {
			if f.only == "" || f.only == id {
				out = append(out, "llm.providers."+id+"."+f.path)
			}
		}
	}
	for _, id := range llm.Features {
		for _, f := range llmFeatureFields {
			if f.only == "" || f.only == id {
				out = append(out, "llm.features."+id+"."+f.path)
			}
		}
	}
	return out
}

// llmChanges turns the submitted values into config writes, or says which was
// refused. A secret is never accepted.
func llmChanges(kind string, ids []string, fields map[string]llmField, in map[string]map[string]json.RawMessage) ([]config.RawChange, error) {
	var out []config.RawChange
	for id := range in {
		if !slices.Contains(ids, id) {
			return nil, errors.New("unknown " + kind + " " + strconv.Quote(safeKey(id)))
		}
	}
	for _, id := range ids { // a fixed order
		names := make([]string, 0, len(in[id]))
		for n := range in[id] {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, name := range names {
			if name == "api_key" {
				return nil, errors.New("a key is never set here: use the key control of the provider")
			}
			f, ok := fields[name]
			if !ok || (f.only != "" && f.only != id) {
				return nil, errors.New(strconv.Quote(safeKey(name)) + " is not a setting of " + id)
			}
			v, valid := f.parse(in[id][name])
			if !valid {
				return nil, errors.New("llm." + kind + "s." + id + "." + f.path + " is not valid")
			}
			out = append(out, config.RawChange{Path: "llm." + kind + "s." + id + "." + f.path, Value: v})
		}
	}
	return out, nil
}

func (q *request) putLLM() {
	var in llmInput
	if !q.decode(&in) {
		return
	}
	raw, cfg, ok := q.settingsCfg()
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
	providers, err := llmChanges("provider", llm.Providers, llmProviderFields, in.Providers)
	if err != nil {
		jsonError(q.w, 400, err.Error())
		return
	}
	features, err := llmChanges("feature", llm.Features, llmFeatureFields, in.Features)
	if err != nil {
		jsonError(q.w, 400, err.Error())
		return
	}
	changes := append(providers, features...)
	// Turning a provider on needs the warning acknowledged in this very save.
	var turningOn []string
	for _, id := range llm.Providers {
		was, _ := llm.ProviderOf(cfg, id)
		if string(in.Providers[id]["enabled"]) == "true" && !was.Enabled {
			turningOn = append(turningOn, id)
		}
	}
	if len(turningOn) > 0 && !in.AcknowledgeEgress {
		q.w.WriteHeader(400)
		jsonOK(q.w, map[string]any{"error": "Item text from your feeds will be sent to " + llm.Label(cfg, turningOn[0]) + ". Acknowledge this to turn it on.", "acknowledge_required": turningOn})
		return
	}
	if in.AcknowledgeEgress && !cfg.LLM.AcknowledgedDataEgress {
		changes = append(changes, config.RawChange{Path: "llm.acknowledged_data_egress", Value: true})
	}
	if len(changes) == 0 {
		jsonOK(q.w, map[string]any{"status": "unchanged", "hash": current})
		return
	}
	changed := make([]string, len(changes))
	for i, c := range changes {
		changed[i] = c.Path
	}
	edited, err := config.ApplyChanges(raw, changes)
	if err != nil {
		jsonError(q.w, 400, "invalid request")
		return
	}
	after, issues := config.CheckRaw(edited)
	if after == nil || config.HasErrors(issues) {
		out := []settingIssue{}
		for _, i := range issues {
			if i.Severity != "warning" {
				out = append(out, settingIssue{Path: i.Path, Line: i.Line, Message: i.Message})
			}
		}
		q.settingsIssues(400, "configuration is invalid", out)
		return
	}
	if !sameExcept(cfg, after, changed) {
		jsonError(q.w, 400, "this change would also change other settings through a YAML alias (&anchor/*alias) in the file; remove the alias first")
		return
	}
	// The private-endpoint exception opens the egress proxy: see llm_guard.go.
	// (The broken build of the end-to-end suite skips the guard.)
	if !sources.Broken("llm-noreauth") && !q.llmEgressChangeAllowed(cfg, after) {
		return
	}
	newHash, err := q.s.settings.writer.Save(edited, current)
	if err != nil && !config.Committed(err) {
		if auditErr := q.s.auditSettings(q.r.Context(), q, "settings.llm.update.failed", "llm", nil); auditErr != nil {
			q.s.logger.Warn("llm settings change failed and its failure could not be audited")
		}
		if errors.Is(err, config.ErrConflict) {
			jsonError(q.w, 409, "configuration changed; reloaded")
		} else {
			jsonError(q.w, 500, "could not save the configuration")
		}
		return
	}
	if err != nil {
		q.s.logger.Warn("llm settings saved; configuration maintenance or sync failed")
	}
	if err := q.s.auditSettings(q.r.Context(), q, "settings.llm.update", "llm", changed); err != nil {
		q.s.logger.Warn("llm settings saved; they could not be audited")
	}
	jsonOK(q.w, map[string]any{"status": "saved", "hash": newHash, "changed": changed})
}

// testLLM queues a provider test for the worker.
func (q *request) testLLM() {
	if !q.empty() {
		return
	}
	id := q.r.PathValue("id")
	if !slices.Contains(llm.Providers, id) {
		jsonError(q.w, 404, "no such provider")
		return
	}
	_, cfg, ok := q.settingsCfg()
	if !ok {
		return
	}
	if q.s.pool == nil {
		jsonError(q.w, 503, "tests are unavailable")
		return
	}
	if !llm.ProviderReady(cfg, id) {
		jsonError(q.w, 409, llm.Label(cfg, id)+" is off: turn it on first")
		return
	}
	llmTests.Lock()
	if llmTests.last[q.s] == nil {
		llmTests.last[q.s] = map[string]time.Time{}
	}
	wait := testGap - time.Since(llmTests.last[q.s][id])
	if wait <= 0 {
		llmTests.last[q.s][id] = time.Now()
	}
	llmTests.Unlock()
	if wait > 0 {
		q.w.Header().Set("Retry-After", strconv.Itoa(int(wait/time.Second)+1))
		jsonError(q.w, 429, "a test was just started; wait a few seconds")
		return
	}
	var baseline *time.Time
	if err := q.s.pool.QueryRow(q.r.Context(), "SELECT last_test_at FROM tt.llm_provider_state WHERE provider = $1", id).Scan(&baseline); err != nil {
		baseline = nil // no row yet
	}
	tag, err := q.s.pool.Exec(q.r.Context(), "INSERT INTO tt.llm_test_requests (provider) VALUES ($1) ON CONFLICT DO NOTHING", id)
	if err != nil {
		q.s.logger.Warn("could not queue an llm test", "provider", id, "err", err)
		jsonError(q.w, 503, "could not queue the test")
		return
	}
	if err := q.s.auditSource(q.r.Context(), q, "llm.test", id); err != nil {
		q.s.logger.Warn("llm test queued; it could not be audited", "provider", id)
	}
	status := "queued"
	if tag.RowsAffected() == 0 {
		status = "already_queued"
	}
	q.w.WriteHeader(http.StatusAccepted)
	jsonOK(q.w, map[string]any{"status": status, "baseline": baseline})
}

// widgetLLM answers the Ops widget: each provider that is on, or was used this
// month, with its use, spend estimate and whether it is paused.
func (q *request) widgetLLM(ctx context.Context, cfg *config.Config) (any, error) {
	all, err := q.llmProviders(ctx, cfg)
	if err != nil {
		return nil, err
	}
	type row struct {
		ID      string `json:"id"`
		Label   string `json:"label"`
		Enabled bool   `json:"enabled"`
		Budget  int64  `json:"monthly_token_budget"`
		llmUsageView
	}
	out := []row{}
	for _, p := range all {
		if p.Enabled || p.Usage.Calls > 0 {
			out = append(out, row{ID: p.ID, Label: p.Label, Enabled: p.Enabled, Budget: p.Budget, llmUsageView: p.Usage})
		}
	}
	return map[string]any{"providers": out}, nil
}
