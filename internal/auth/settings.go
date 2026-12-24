package auth

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// settingsAPI is what the generic settings endpoints need: the config file and
// the writer that saves it (the one the rest of web uses, so the watcher
// records a change as made in the UI and writes a config-versions row).
type settingsAPI struct {
	path   string
	writer *config.Writer
}

// EnableSettings turns on GET/PUT /api/settings/{section} for the sections that
// hold plain values (network, retention, grouping, watchlist, appearance) and
// the read-only GET /api/settings/audit and /api/settings/config (design §8.5,
// §9.2, §4.8). A save validates and writes through the config writer exactly as
// a hand edit would be checked. Call it before the server starts serving.
func (s *Service) EnableSettings(path string, writer *config.Writer) {
	s.settings = &settingsAPI{path: path, writer: writer}
}

// Kinds of a setting.
const (
	kindBool     = "bool"
	kindDuration = "duration"
	kindNumber   = "number"
	kindEnum     = "enum"
	kindList     = "list"
	kindInt      = "int"
)

// settingField is one value of a section: the key inside the section, the
// whole YAML path it is written to, and what a form needs to show and bound it.
// The bounds shown are the ones config validation enforces.
type settingField struct {
	Key      string   `json:"key"`
	Path     string   `json:"path"`
	Label    string   `json:"label"`
	Kind     string   `json:"kind"`
	Help     string   `json:"help,omitempty"`
	Min      string   `json:"min,omitempty"`
	Max      string   `json:"max,omitempty"`
	Options  []string `json:"options,omitempty"`
	MaxItems int      `json:"max_items,omitempty"`
	MaxLen   int      `json:"max_len,omitempty"`

	minNum, maxNum float64
	minDur, maxDur config.Duration
}

type settingSection struct {
	ID     string
	Fields []settingField
	// read returns the saved values by field key.
	read func(*config.Config) map[string]any
	// restart lists the keys that only apply after a restart (design §9.2).
	restart []string
	// check validates the section as a whole (cross-field rules), given the
	// values that would be saved, by field key.
	check func(map[string]any) []settingIssue
}

const (
	maxDomains   = 500
	maxDomainLen = 253
	maxTermLen   = 128
	maxTerms     = 500
)

var dayDur = config.Duration(24 * time.Hour)
var yearDur = 365 * dayDur

func durationField(section, key, label, help string, lo, hi config.Duration, minText, maxText string) settingField {
	return settingField{Key: key, Path: section + "." + key, Label: label, Kind: kindDuration, Help: help, Min: minText, Max: maxText, minDur: lo, maxDur: hi}
}

func listField(section, key, label, help string, maxItems, maxLen int) settingField {
	return settingField{Key: key, Path: section + "." + key, Label: label, Kind: kindList, Help: help, MaxItems: maxItems, MaxLen: maxLen}
}

var settingSections = func() map[string]*settingSection {
	hour := config.Duration(time.Hour)
	watch := func(key, label string) settingField {
		return listField("watchlist", key, label, "One entry per line.", maxTerms, maxTermLen)
	}
	return map[string]*settingSection{
		"network": {
			ID: "network",
			Fields: []settingField{
				{Key: "egress_allowlist.enabled", Path: "network.egress_allowlist.enabled", Label: "Only allow listed domains", Kind: kindBool,
					Help: "When on, the worker may reach only the domains below plus the API domains of the integrations that are turned on. Private, loopback, link-local and metadata addresses are always blocked."},
				listField("network", "egress_allowlist.domains", "Allowed domains", "One per line, like www.cisa.gov or *.example.org. Only used while the allowlist is on.", maxDomains, maxDomainLen),
			},
			read: func(c *config.Config) map[string]any {
				return map[string]any{"egress_allowlist.enabled": c.Network.EgressAllowlist.Enabled, "egress_allowlist.domains": nonNil(c.Network.EgressAllowlist.Domains)}
			},
		},
		"retention": {
			ID: "retention",
			Fields: []settingField{
				durationField("retention", "items", "Keep collected items for", "Older items are deleted by a nightly job.", 7*dayDur, 7*yearDur, "7d", "7y"),
				{Key: "keep_watchlist_hits", Path: "retention.keep_watchlist_hits", Label: "Keep watchlist hits past retention", Kind: kindBool},
				durationField("retention", "audit_log", "Keep the audit log for", "", 30*dayDur, 10*yearDur, "30d", "10y"),
			},
			read: func(c *config.Config) map[string]any {
				return map[string]any{"items": c.Retention.Items.String(), "keep_watchlist_hits": c.Retention.KeepWatchlistHits, "audit_log": c.Retention.AuditLog.String()}
			},
		},
		"grouping": {
			ID: "grouping",
			Fields: []settingField{
				{Key: "mode", Path: "grouping.mode", Label: "Group items by", Kind: kindEnum, Options: []string{"cve+title", "actor", "none"}},
				{Key: "title_similarity", Path: "grouping.title_similarity", Label: "Title similarity", Kind: kindNumber, Min: "0.3", Max: "0.95", minNum: 0.3, maxNum: 0.95,
					Help: "How alike two titles must be to group (used by the cve+title mode)."},
				durationField("grouping", "window", "Grouping window", "Items further apart than this are not grouped.", hour, 30*dayDur, "1h", "30d"),
			},
			read: func(c *config.Config) map[string]any {
				return map[string]any{"mode": c.Grouping.Mode, "title_similarity": c.Grouping.TitleSimilarity, "window": c.Grouping.Window.String()}
			},
		},
		"watchlist": {
			ID: "watchlist",
			Fields: []settingField{
				watch("keywords", "Keywords"), watch("vendors", "Vendors"), watch("products", "Products"), watch("cves", "CVEs"), watch("actors", "Actors"),
			},
			read: func(c *config.Config) map[string]any {
				w := c.Watchlist
				return map[string]any{"keywords": nonNil(w.Keywords), "vendors": nonNil(w.Vendors), "products": nonNil(w.Products), "cves": nonNil(w.CVEs), "actors": nonNil(w.Actors)}
			},
		},
		"appearance": {
			ID:     "appearance",
			Fields: []settingField{{Key: "theme", Path: "appearance.theme", Label: "Theme", Kind: kindEnum, Options: []string{"light", "dark", "auto"}}},
			read:   func(c *config.Config) map[string]any { return map[string]any{"theme": c.Appearance.Theme} },
		},
	}
}()

func nonNil(v []string) []string {
	if v == nil {
		return []string{}
	}
	return v
}

// refusedSections are sections the generic endpoints never touch: secrets, the
// sign-in policy and the listener have their own paths (or none), sources,
// integrations and dashboards have their own APIs, and the LLM and IOC Tracker
// settings arrive with their own cards.
var refusedSections = []string{"secrets", "auth", "server", "sources", "integrations", "llm", "ioc_tracker", "dashboards"}

// sectionOrRefuse finds the section of the request, or answers it (400 for a
// section that is not edited through this API, 404 for one that does not exist).
func (q *request) sectionOrRefuse() (*settingSection, bool) {
	name := q.r.PathValue("section")
	if sec, ok := settingSections[name]; ok {
		return sec, true
	}
	if slices.Contains(refusedSections, name) && !sources.Broken("set-refuse") {
		jsonError(q.w, 400, "the "+name+" settings are not changed through this endpoint")
		return nil, false
	}
	if slices.Contains(refusedSections, name) {
		// Fault for the end-to-end suite: the refusal is gone, so any section is
		// treated as one that holds plain values.
		return &settingSection{ID: name}, true
	}
	jsonError(q.w, 404, "no such settings section")
	return nil, false
}

func (q *request) settingsCfg() (raw []byte, cfg *config.Config, ok bool) {
	api := q.s.settings
	if api == nil {
		jsonError(q.w, 503, "settings are unavailable")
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

type settingsView struct {
	Section string         `json:"section"`
	Fields  []settingField `json:"fields"`
	Values  map[string]any `json:"values"`
	Hash    string         `json:"hash"`
	// Restart lists the keys of this section that only apply after a restart
	// (design §9.2): none of the sections served here.
	Restart []string `json:"restart_required"`
}

func (q *request) getSettings() {
	sec, ok := q.sectionOrRefuse()
	if !ok {
		return
	}
	q.getSection(sec)
}

// getSection answers GET for one section (shared with the dedicated auth
// policy route, which is not reachable through the generic one).
func (q *request) getSection(sec *settingSection) {
	if sec.read == nil {
		jsonError(q.w, 404, "no such settings section")
		return
	}
	raw, cfg, ok := q.settingsCfg()
	if !ok {
		return
	}
	restart := sec.restart
	if restart == nil {
		restart = []string{}
	}
	jsonOK(q.w, settingsView{Section: sec.ID, Fields: sec.Fields, Values: sec.read(cfg), Hash: config.Hash(raw), Restart: restart})
}

type settingsInput struct {
	Base   string                     `json:"base"`
	Values map[string]json.RawMessage `json:"values"`
}

type settingIssue struct {
	Path    string `json:"path"`
	Line    int    `json:"line,omitempty"`
	Message string `json:"message"`
}

func (q *request) settingsIssues(status int, message string, issues []settingIssue) {
	q.w.WriteHeader(status)
	jsonOK(q.w, map[string]any{"error": message, "issues": issues})
}

// domainRE is a host name as the egress proxy accepts it: dot-separated labels
// of letters, digits, '-' and '_', optionally behind "*.".
var domainLabelRE = regexp.MustCompile(`^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$`)

func validDomain(d string) bool {
	d = strings.TrimPrefix(d, "*.")
	d = strings.TrimSuffix(d, ".")
	if d == "" || len(d) > maxDomainLen {
		return false
	}
	for _, label := range strings.Split(d, ".") {
		if !domainLabelRE.MatchString(label) {
			return false
		}
	}
	return true
}

// parseSetting decodes one submitted value for field f and checks it against the
// field's bounds. The error text is safe to show (it never repeats the value).
func parseSetting(f settingField, raw json.RawMessage) (any, error) {
	strict := func(dst any) error {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		return d.Decode(dst)
	}
	switch f.Kind {
	case kindBool:
		var v bool
		if err := strict(&v); err != nil {
			return nil, errors.New("must be true or false")
		}
		return v, nil
	case kindDuration:
		var s string
		if err := strict(&s); err != nil {
			return nil, errors.New("must be text like 30d")
		}
		d, err := config.ParseDuration(strings.TrimSpace(s))
		if err != nil {
			return nil, errors.New("must be a number and one unit (s, m, h, d, w or y), like 30d")
		}
		if d < f.minDur || d > f.maxDur {
			return nil, fmt.Errorf("must be between %s and %s", f.Min, f.Max)
		}
		return d.String(), nil
	case kindNumber:
		var v float64
		if err := strict(&v); err != nil || math.IsNaN(v) || math.IsInf(v, 0) {
			return nil, errors.New("must be a number")
		}
		if v < f.minNum || v > f.maxNum {
			return nil, fmt.Errorf("must be between %s and %s", f.Min, f.Max)
		}
		return v, nil
	case kindInt:
		var v float64
		if err := strict(&v); err != nil || math.IsNaN(v) || math.IsInf(v, 0) || v != math.Trunc(v) {
			return nil, errors.New("must be a whole number")
		}
		if v < f.minNum || v > f.maxNum {
			return nil, fmt.Errorf("must be between %s and %s", f.Min, f.Max)
		}
		return int(v), nil
	case kindEnum:
		var s string
		if err := strict(&s); err != nil || !slices.Contains(f.Options, s) {
			return nil, fmt.Errorf("must be one of %s", strings.Join(f.Options, ", "))
		}
		return s, nil
	case kindList:
		var items []string
		if err := strict(&items); err != nil {
			return nil, errors.New("must be a list of text entries")
		}
		out := make([]string, 0, len(items))
		for _, it := range items {
			if it = strings.TrimSpace(it); it != "" {
				out = append(out, it)
			}
		}
		if len(out) > f.MaxItems {
			return nil, fmt.Errorf("at most %d entries, got %d", f.MaxItems, len(out))
		}
		for i, it := range out {
			if len(it) > f.MaxLen {
				return nil, fmt.Errorf("entry %d is longer than %d characters", i+1, f.MaxLen)
			}
			if f.Key == "egress_allowlist.domains" && !validDomain(strings.ToLower(it)) {
				return nil, fmt.Errorf("entry %d is not a domain name (letters, digits, '-', '_' and dots, optionally behind *.)", i+1)
			}
			if f.Key == "egress_allowlist.domains" {
				out[i] = strings.ToLower(it)
			}
		}
		return out, nil
	}
	return nil, errors.New("unsupported setting")
}

// sameSetting reports whether the saved value and the submitted one are equal.
func sameSetting(saved, next any) bool {
	switch n := next.(type) {
	case []string:
		s, _ := saved.([]string)
		return slices.Equal(s, n)
	default:
		return saved == next
	}
}

func (q *request) putSettings() {
	var in settingsInput
	if !q.decode(&in) {
		return
	}
	sec, ok := q.sectionOrRefuse()
	if !ok {
		return
	}
	q.putSection(sec, in)
}

// putSection saves submitted values of one section (shared with the dedicated
// auth policy route). Cross-field rules of the section run after each field is
// parsed, before anything is written.
func (q *request) putSection(sec *settingSection, in settingsInput) {
	raw, cfg, ok := q.settingsCfg()
	if !ok {
		return
	}
	current := config.Hash(raw)
	if in.Base == "" {
		jsonError(q.w, 400, "base is required")
		return
	}
	if in.Base != current && !sources.Broken("set-noconflict") {
		jsonError(q.w, 409, "configuration changed; reloaded")
		return
	}
	if len(in.Values) == 0 {
		jsonError(q.w, 400, "no values to save")
		return
	}
	secretPaths := map[string]bool{}
	for _, use := range config.Refs(cfg) {
		secretPaths[use.Path] = true
	}
	saved := map[string]any{}
	if sec.read != nil {
		saved = sec.read(cfg)
	}
	keys := make([]string, 0, len(in.Values))
	for k := range in.Values {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var changes []config.RawChange
	var changed []string
	var problems []settingIssue
	for _, key := range keys {
		var field *settingField
		for i := range sec.Fields {
			if sec.Fields[i].Key == key {
				field = &sec.Fields[i]
			}
		}
		full := sec.ID + "." + key
		switch {
		case sec.read == nil:
			// Only reached by the broken build: the key is written wherever it points.
			var v any
			if err := json.Unmarshal(in.Values[key], &v); err != nil {
				jsonError(q.w, 400, "invalid request")
				return
			}
			changes = append(changes, config.RawChange{Path: full, Value: v})
			changed = append(changed, full)
			continue
		case secretPaths[full] || secretPaths[key]:
			jsonError(q.w, 400, "a secret field is never set here: use the Secrets page")
			return
		case field == nil:
			jsonError(q.w, 400, "unknown setting "+strconv.Quote(safeKey(key)))
			return
		}
		v, err := parseSetting(*field, in.Values[key])
		if err != nil {
			problems = append(problems, settingIssue{Path: field.Path, Message: err.Error()})
			continue
		}
		if sameSetting(saved[key], v) {
			continue
		}
		changes = append(changes, config.RawChange{Path: field.Path, Value: v})
		changed = append(changed, field.Path)
	}
	if len(problems) == 0 && sec.check != nil {
		next := map[string]any{}
		for k, v := range saved {
			next[k] = v
		}
		for _, ch := range changes {
			next[strings.TrimPrefix(ch.Path, sec.ID+".")] = ch.Value
		}
		problems = append(problems, sec.check(next)...)
	}
	if len(problems) > 0 {
		q.settingsIssues(400, "invalid values", problems)
		return
	}
	if len(changes) == 0 {
		jsonOK(q.w, map[string]any{"status": "unchanged", "hash": current})
		return
	}
	edited, err := config.ApplyChanges(raw, changes)
	if err != nil {
		jsonError(q.w, 400, "invalid request")
		return
	}
	if after, issues := config.CheckRaw(edited); !config.HasErrors(issues) && after != nil && !sameExcept(cfg, after, changed) {
		jsonError(q.w, 400, "this change would also change other settings through a YAML alias (&anchor/*alias) in the file; remove the alias first")
		return
	}
	if _, issues := config.CheckRaw(edited); config.HasErrors(issues) {
		out := []settingIssue{}
		for _, i := range issues {
			if i.Severity != "warning" {
				out = append(out, settingIssue{Path: i.Path, Line: i.Line, Message: i.Message})
			}
		}
		q.settingsIssues(400, "configuration is invalid", out)
		return
	}
	newHash, err := q.s.settings.writer.Save(edited, current)
	target := sec.ID
	if err != nil && !config.Committed(err) {
		if auditErr := q.s.auditSettings(q.r.Context(), q, "settings."+target+".update.failed", target, nil); auditErr != nil {
			q.s.logger.Warn("settings change failed and its failure could not be audited", "section", target)
		}
		var invalid *config.InvalidError
		switch {
		case errors.Is(err, config.ErrConflict):
			jsonError(q.w, 409, "configuration changed; reloaded")
		case errors.As(err, &invalid):
			out := []settingIssue{}
			for _, i := range invalid.Issues {
				if i.Severity != "warning" {
					out = append(out, settingIssue{Path: i.Path, Line: i.Line, Message: i.Message})
				}
			}
			q.settingsIssues(400, "configuration is invalid", out)
		default:
			jsonError(q.w, 500, "could not save the configuration")
		}
		return
	}
	if err != nil {
		q.s.logger.Warn("settings change saved; configuration maintenance or sync failed", "section", target)
	}
	if err := q.s.auditSettings(q.r.Context(), q, "settings."+target+".update", target, changed); err != nil {
		q.s.logger.Warn("settings change saved; it could not be audited", "section", target)
	}
	jsonOK(q.w, map[string]any{"status": "saved", "hash": newHash, "changed": changed})
}

// safeKey bounds a submitted key before it is echoed back.
func safeKey(k string) string {
	if len(k) > 40 {
		return k[:40] + "…"
	}
	return k
}

// auditSettings writes the audit row of a settings change: the action, the
// section and the key paths that changed, never a value.
func (s *Service) auditSettings(ctx context.Context, q *request, action, target string, keys []string) error {
	var detail any
	if len(keys) > 0 {
		b, err := json.Marshal(map[string][]string{"keys": keys})
		if err != nil {
			return err
		}
		detail = b
	}
	_, err := s.pool.Exec(ctx, "INSERT INTO tt.audit_log(user_id,action,target,detail_json,ip) VALUES($1,$2,$3,$4,$5)", q.user.id, action, target, detail, clientIP(q.r))
	return err
}

// ── Audit log page ────────────────────────────────────────────────────────

// knownActions are the audit actions the filter offers. The list is a hint for
// the page; the filter itself accepts any action text.
var knownActions = []string{
	"auth.setup", "auth.setup.reset", "auth.setup.started", "auth.signin.success", "auth.signin.failure", "auth.lockout", "auth.signout",
	"auth.passkey.add", "auth.passkey.rename", "auth.passkey.remove", "auth.passkey.clone_warning", "auth.password.change", "auth.mode.change",
	"source.add", "source.update", "source.enable", "source.disable", "source.delete", "source.poll",
	"integration.update", "integration.test", "dashboards.update", "appearance.update",
	"secret.set.requested", "secret.set", "secret.set.failed",
	"settings.network.update", "settings.retention.update", "settings.grouping.update", "settings.watchlist.update", "settings.appearance.update",
	"settings.llm.update", "llm.test",
	"settings.config.download", "settings.secrets.update", "secrets.test", "setup.secrets.done",
}

// summaryKeys is the whole of what the audit page shows from detail_json, per
// action family: these keys and no others, and only when the value has the
// plain shape listed. Anything else in detail_json (and every other action's
// detail) never leaves the database.
//
//	auth.*      reason, stage (a short lower-case word), account_locked_bypassed (true)
//	settings.*  keys: the config paths that changed, each one a path this API can write
var tokenRE = regexp.MustCompile(`^[a-z0-9_]{1,40}$`)

func knownSettingPaths() map[string]bool {
	out := map[string]bool{}
	for _, sec := range settingSections {
		for _, f := range sec.Fields {
			out[f.Path] = true
		}
	}
	for _, f := range authPolicySection.Fields { // the session policy (its own route), not secret
		out[f.Path] = true
	}
	for _, f := range secretsProviderSection.Fields { // secrets.provider names a provider, never a secret
		out[f.Path] = true
	}
	for _, p := range llmSettingPaths() {
		out[p] = true
	}
	return out
}

var settingPaths = knownSettingPaths()

// auditSummary builds the fixed, allowlisted one-line summary of an entry.
func auditSummary(action string, detail []byte) string {
	if len(detail) == 0 {
		return ""
	}
	var m map[string]json.RawMessage
	if json.Unmarshal(detail, &m) != nil {
		return ""
	}
	var parts []string
	switch {
	case strings.HasPrefix(action, "auth."):
		for _, k := range []string{"reason", "stage"} {
			var s string
			if json.Unmarshal(m[k], &s) == nil && tokenRE.MatchString(s) {
				parts = append(parts, k+": "+s)
			}
		}
		var b bool
		if json.Unmarshal(m["account_locked_bypassed"], &b) == nil && b {
			parts = append(parts, "account lock bypassed")
		}
	case strings.HasPrefix(action, "settings.") && strings.HasSuffix(action, ".update"):
		var keys []string
		if json.Unmarshal(m["keys"], &keys) == nil {
			var shown []string
			for _, k := range keys {
				if settingPaths[k] {
					shown = append(shown, k)
				}
			}
			if len(shown) > 0 {
				parts = append(parts, "changed: "+strings.Join(shown, ", "))
			}
		}
	}
	return strings.Join(parts, "; ")
}

type auditEntry struct {
	ID      int64     `json:"id"`
	At      time.Time `json:"at"`
	Actor   string    `json:"actor"`
	Action  string    `json:"action"`
	Target  string    `json:"target"`
	Origin  string    `json:"origin"`
	Summary string    `json:"summary"`
	// Detail is only ever set by the broken test build (set-auditleak).
	Detail json.RawMessage `json:"detail,omitempty"`
}

const (
	auditPageDefault = 50
	auditPageMax     = 100
)

func (q *request) getAuditPage() {
	if q.s.pool == nil || q.s.settings == nil {
		jsonError(q.w, 503, "the audit log is unavailable")
		return
	}
	v := q.r.URL.Query()
	limit := auditPageDefault
	if s := v.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > auditPageMax {
			jsonError(q.w, 400, fmt.Sprintf("limit must be between 1 and %d", auditPageMax))
			return
		}
		limit = n
	}
	var before *int64
	if s := v.Get("before"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 {
			jsonError(q.w, 400, "invalid cursor")
			return
		}
		before = &n
	}
	var action *string
	if s := v.Get("action"); s != "" {
		if len(s) > 64 {
			jsonError(q.w, 400, "invalid action")
			return
		}
		action = &s
	}
	parseTime := func(name string) (*time.Time, bool) {
		s := v.Get(name)
		if s == "" {
			return nil, true
		}
		t, err := time.Parse(time.RFC3339, s)
		if err != nil {
			jsonError(q.w, 400, name+" must be a time like 2026-12-01T00:00:00Z")
			return nil, false
		}
		return &t, true
	}
	since, ok := parseTime("since")
	if !ok {
		return
	}
	until, ok := parseTime("until")
	if !ok {
		return
	}
	rows, err := q.s.pool.Query(q.r.Context(), `SELECT a.id, a.at, a.user_id, u.username, a.action, coalesce(a.target, ''), a.detail_json, coalesce(host(a.ip), '')
		FROM tt.audit_log a LEFT JOIN tt.users u ON u.id = a.user_id
		WHERE ($1::bigint IS NULL OR a.id < $1) AND ($2::text IS NULL OR a.action = $2)
		  AND ($3::timestamptz IS NULL OR a.at >= $3) AND ($4::timestamptz IS NULL OR a.at < $4)
		ORDER BY a.id DESC LIMIT $5`, before, action, since, until, limit+1)
	if err != nil {
		jsonError(q.w, 503, "the audit log is unavailable")
		return
	}
	defer rows.Close()
	entries := make([]auditEntry, 0, limit)
	for rows.Next() {
		var e auditEntry
		var uid *int64
		var name *string
		var detail []byte
		if err := rows.Scan(&e.ID, &e.At, &uid, &name, &e.Action, &e.Target, &detail, &e.Origin); err != nil {
			jsonError(q.w, 503, "the audit log is unavailable")
			return
		}
		switch {
		case name != nil:
			e.Actor = *name
		case uid != nil:
			e.Actor = "user #" + strconv.FormatInt(*uid, 10)
		default:
			e.Actor = "system"
		}
		if e.Origin == "" {
			e.Origin = "system"
		}
		if len(e.Target) > 128 {
			e.Target = e.Target[:128] + "…"
		}
		e.Summary = auditSummary(e.Action, detail)
		if sources.Broken("set-auditleak") {
			e.Detail = detail
		}
		entries = append(entries, e)
	}
	if rows.Err() != nil {
		jsonError(q.w, 503, "the audit log is unavailable")
		return
	}
	var next *int64
	if len(entries) > limit {
		entries = entries[:limit]
		last := entries[len(entries)-1].ID
		next = &last
	}
	jsonOK(q.w, map[string]any{"entries": entries, "next": next, "actions": knownActions})
}

// ── Config file page ──────────────────────────────────────────────────────

type configChange struct {
	At     time.Time `json:"at"`
	Origin string    `json:"origin"`
	Hash   string    `json:"hash"`
}

// getConfigFile describes the config file: where the app sees it, when and by
// whom it was last changed (from tt.config_versions, through the column grant
// of migration 00018: the stored diff stays unreadable), the result of
// validating it now, and its text as stored. A valid file holds only secret
// references and sealed values (every secret field is checked against the
// reference pattern), so its text is shown as it is. An invalid file may hold a
// pasted plain value in a secret field, so its text is withheld: the issues,
// which never repeat a secret, say where to look.
func (q *request) getConfigFile() {
	api := q.s.settings
	if api == nil {
		jsonError(q.w, 503, "settings are unavailable")
		return
	}
	raw, err := os.ReadFile(api.path) // #nosec G304 G703 -- the operator-named config file
	if err != nil {
		jsonError(q.w, 503, "configuration unavailable")
		return
	}
	st, err := os.Stat(api.path) // #nosec G304 G703 -- the operator-named config file
	if err != nil {
		jsonError(q.w, 503, "configuration unavailable")
		return
	}
	parsed, issues := config.CheckRaw(raw)
	valid := !config.HasErrors(issues) && parsed != nil
	if issues == nil {
		issues = []config.Issue{}
	}
	out := map[string]any{
		"path": api.path, "hash": config.Hash(raw), "size": len(raw), "modified_at": st.ModTime().UTC(),
		"validation": map[string]any{"ok": valid, "issues": issues},
		"yaml":       nil, "last_change": nil,
	}
	if valid {
		if masked, ok := maskedYAML(raw, parsed); ok {
			out["yaml"] = masked
		}
	}
	if q.s.pool != nil {
		var c configChange
		err := q.s.pool.QueryRow(q.r.Context(), "SELECT at, origin, file_hash FROM tt.config_versions ORDER BY id DESC LIMIT 1").Scan(&c.At, &c.Origin, &c.Hash)
		switch {
		case err == nil:
			out["last_change"] = c
		case errors.Is(err, pgx.ErrNoRows):
		default:
			q.s.logger.Warn("config change history unavailable")
		}
	}
	jsonOK(q.w, out)
}

// downloadConfigFile sends the file exactly as stored, when it is valid, and
// records the export in the audit log (design §4.8).
func (q *request) downloadConfigFile() {
	api := q.s.settings
	if api == nil {
		jsonError(q.w, 503, "settings are unavailable")
		return
	}
	// The download is the faithful file (secret references included), so like
	// storing a secret it needs a re-authentication in the last 5 minutes.
	if !q.fresh() {
		return
	}
	raw, _, ok := q.settingsCfg()
	if !ok {
		return
	}
	if err := q.s.auditSettings(q.r.Context(), q, "settings.config.download", "config", nil); err != nil {
		q.s.logger.Warn("config download could not be audited")
		jsonError(q.w, 503, "could not record the download")
		return
	}
	h := q.w.Header()
	h.Set("Content-Type", "application/yaml; charset=utf-8")
	h.Set("Content-Disposition", `attachment; filename="threattracker.yaml"`)
	h.Set("X-Content-Type-Options", "nosniff")
	_, _ = q.w.Write(raw) // #nosec G705 -- a plain-text download, not HTML; nosemgrep: no-direct-write-to-responsewriter -- the operator's own config file, a valid one (references only), sent as a download
}
