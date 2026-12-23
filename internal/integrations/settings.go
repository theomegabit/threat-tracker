package integrations

import (
	"encoding/json"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// Settings is the non-secret state of one integration as the config holds it.
type Settings struct {
	Enabled  bool           `json:"enabled"`
	Interval string         `json:"interval,omitempty"`
	DailyCap int            `json:"daily_cap"`
	Lookback string         `json:"lookback,omitempty"`
	Provider string         `json:"provider,omitempty"`
	Values   map[string]any `json:"values"`
	// Missing names the required fields that are not set (for the provider
	// chosen), in registry order.
	Missing []string `json:"missing"`
}

// section returns the integration's section of the config as a generic map.
// A secret field is never read from it (readers go by Field.Kind), so what a
// secret holds never leaves this function's callers.
func section(cfg *config.Config, id string) map[string]any {
	raw, err := json.Marshal(cfg.Integrations)
	if err != nil {
		return nil
	}
	var all map[string]any
	if json.Unmarshal(raw, &all) != nil {
		return nil
	}
	m, _ := all[id].(map[string]any)
	return m
}

func lookup(m map[string]any, path string) any {
	var cur any = m
	for _, part := range strings.Split(path, ".") {
		next, ok := cur.(map[string]any)
		if !ok {
			return nil
		}
		cur = next[part]
	}
	return cur
}

// secretPaths maps "integrations.<id>.<path>" to the reference stored there.
func secretRefs(cfg *config.Config) map[string]config.SecretRef {
	out := map[string]config.SecretRef{}
	for _, use := range config.Refs(cfg) {
		out[use.Path] = use.Ref
	}
	return out
}

// SecretPath is the config path of a secret field of the integration.
func SecretPath(id string, f Field) string { return "integrations." + id + "." + f.Path }

// SecretRefOf returns the reference stored in a secret field, for the caller
// that reports its state. It is the only way a reference leaves this package.
func SecretRefOf(cfg *config.Config, id string, f Field) config.SecretRef {
	return secretRefs(cfg)[SecretPath(id, f)]
}

// Read returns the integration's settings from cfg.
func Read(cfg *config.Config, d Definition) Settings {
	m := section(cfg, d.ID)
	s := Settings{Values: map[string]any{}, Missing: Missing(cfg, d)}
	s.Enabled, _ = m["enabled"].(bool)
	if d.Interval {
		s.Interval = durationText(m["interval"])
	}
	if d.DailyCap {
		if n, ok := m["daily_cap"].(float64); ok {
			s.DailyCap = int(n)
		}
	}
	if d.Lookback {
		s.Lookback = durationText(m["lookback"])
	}
	s.Provider, _ = m["provider"].(string)
	for _, f := range d.Fields {
		if f.Kind == KindSecret {
			continue
		}
		v := lookup(m, f.Path)
		if f.Kind == KindList && v == nil {
			v = []any{}
		}
		if f.Kind == KindDuration {
			v = durationText(v)
		}
		s.Values[f.Name] = v
	}
	return s
}

// durationText writes a duration read from the JSON form of the config (which
// holds it as nanoseconds) the way the file does: 90m, 7d.
func durationText(v any) string {
	n, ok := v.(float64)
	if !ok {
		return ""
	}
	return config.Duration(int64(n)).String()
}

// Enabled reports whether the integration's toggle is on in cfg.
func Enabled(cfg *config.Config, d Definition) bool {
	on, _ := section(cfg, d.ID)["enabled"].(bool)
	return on
}

// Missing lists the required fields of d that are not set in cfg. A field of a
// provider counts only while that provider is chosen.
func Missing(cfg *config.Config, d Definition) []string {
	m := section(cfg, d.ID)
	provider, _ := m["provider"].(string)
	refs := secretRefs(cfg)
	out := []string{}
	for _, f := range d.Fields {
		if !f.Required || (f.Provider != "" && f.Provider != provider) {
			continue
		}
		set := false
		if f.Kind == KindSecret {
			set = refs[SecretPath(d.ID, f)] != ""
		} else {
			switch v := lookup(m, f.Path).(type) {
			case string:
				set = strings.TrimSpace(v) != ""
			case nil:
			default:
				set = true
			}
		}
		if !set {
			out = append(out, f.Name)
		}
	}
	return out
}

// Domains returns the API domains the integration calls under cfg: its own
// (or its chosen provider's) plus the host of a url field it names.
func Domains(cfg *config.Config, d Definition) []string {
	m := section(cfg, d.ID)
	out := slices.Clone(d.Egress)
	if provider, _ := m["provider"].(string); provider != "" {
		if p, ok := d.Provider(provider); ok {
			out = append(out, p.Egress...)
		}
	}
	if d.EgressFrom != "" {
		if raw, _ := lookup(m, d.EgressFrom).(string); raw != "" {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				out = append(out, strings.ToLower(u.Hostname()))
			}
		}
	}
	return out
}

// Edit is a change to the non-secret settings of one integration. A nil member
// is left as it is.
type Edit struct {
	Enabled  *bool
	Interval *string
	DailyCap *int
	Lookback *string
	Provider *string
	Fields   map[string]json.RawMessage
}

// Problem is a refused edit: Message is safe to show.
type Problem struct{ Message string }

func (p *Problem) Error() string { return p.Message }

func refuse(format string, args ...any) *Problem {
	return &Problem{Message: fmt.Sprintf(format, args...)}
}

// A change is one value to write at a path under integrations.<id>.
type change struct {
	path  string
	value any
}

// Plan checks an edit against d and returns the config writes it makes, in
// registry order. It refuses a secret field (a secret is written only through
// the secret endpoints), an unknown field and any value out of bounds.
func Plan(d Definition, e Edit) ([]config.RawChange, error) {
	var out []change
	add := func(path string, v any) { out = append(out, change{"integrations." + d.ID + "." + path, v}) }
	if e.Enabled != nil {
		add("enabled", *e.Enabled)
	}
	if e.Interval != nil {
		if !d.Interval {
			return nil, refuse("%s has no interval", d.Label)
		}
		dur, err := config.ParseDuration(*e.Interval)
		if err != nil || time.Duration(dur) < config.IntegrationMinInterval || time.Duration(dur) > config.IntegrationMaxInterval {
			return nil, refuse("interval must be between 1m and 30d, written like 15m, 6h or 1d")
		}
		add("interval", dur.String())
	}
	if e.DailyCap != nil {
		if !d.DailyCap {
			return nil, refuse("%s has no daily cap", d.Label)
		}
		if *e.DailyCap < 0 || *e.DailyCap > config.IntegrationMaxDailyCap {
			return nil, refuse("daily cap must be between 0 and %d", config.IntegrationMaxDailyCap)
		}
		add("daily_cap", *e.DailyCap)
	}
	if e.Lookback != nil {
		if !d.Lookback {
			return nil, refuse("%s has no lookback window", d.Label)
		}
		dur, err := config.ParseDuration(*e.Lookback)
		if err != nil || time.Duration(dur) < config.IntegrationMinLookback || time.Duration(dur) > config.IntegrationMaxLookback {
			return nil, refuse("lookback must be between 1h and 90d, written like 12h or 7d")
		}
		add("lookback", dur.String())
	}
	if e.Provider != nil {
		pf, ok := d.Field("provider")
		if !ok || !slices.Contains(pf.Options, *e.Provider) {
			return nil, refuse("provider is not one of the offered choices")
		}
		add("provider", *e.Provider)
	}
	for _, f := range d.Fields {
		raw, present := e.Fields[f.Name]
		if !present {
			continue
		}
		if f.Kind == KindSecret && sources.Broken("int-putsecret") {
			// Fault for the end-to-end suite (the brokensrc build): the secret
			// field is written like any other.
			var s string
			if json.Unmarshal(raw, &s) == nil {
				add(f.Path, s)
				continue
			}
		}
		if f.Name == "provider" {
			return nil, refuse("set the provider with the provider setting")
		}
		v, err := checkField(f, raw)
		if err != nil {
			return nil, err
		}
		add(f.Path, v)
	}
	for name := range e.Fields {
		f, ok := d.Field(name)
		switch {
		case !ok:
			return nil, refuse("%q is not a setting of %s", name, d.Label)
		case f.Kind == KindSecret && !sources.Broken("int-putsecret"):
			return nil, refuse("%s is a secret: set it with the paste-a-key control, not here", f.Label)
		}
	}
	changes := make([]config.RawChange, len(out))
	for i, c := range out {
		changes[i] = config.RawChange{Path: c.path, Value: c.value}
	}
	return changes, nil
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// checkField validates one field value and returns what to write.
func checkField(f Field, raw json.RawMessage) (any, error) {
	switch f.Kind {
	case KindSecret:
		return nil, refuse("%s is a secret: set it with the paste-a-key control, not here", f.Label)
	case KindText, KindURL, KindSelect, KindDuration:
		var s string
		if json.Unmarshal(raw, &s) != nil {
			return nil, refuse("%s must be text", f.Label)
		}
		s = strings.TrimSpace(s)
		if utf8.RuneCountInString(s) > 512 || hasControl(s) {
			return nil, refuse("%s is not valid", f.Label)
		}
		switch f.Kind {
		case KindURL:
			if s == "" {
				return s, nil
			}
			u, err := url.Parse(s)
			if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
				return nil, refuse("%s must be an http or https address with no credentials or query", f.Label)
			}
		case KindSelect:
			if !slices.Contains(f.Options, s) {
				return nil, refuse("%s is not one of the offered choices", f.Label)
			}
		case KindDuration:
			d, err := config.ParseDuration(s)
			lo, hi := time.Duration(f.Min)*time.Second, time.Duration(f.Max)*time.Second
			if err != nil || time.Duration(d) < lo || time.Duration(d) > hi {
				return nil, refuse("%s is out of range", f.Label)
			}
			s = d.String()
		}
		return s, nil
	case KindNumber:
		var n int64
		if json.Unmarshal(raw, &n) != nil || n < f.Min || (f.Max != 0 && n > f.Max) {
			return nil, refuse("%s is out of range", f.Label)
		}
		return n, nil
	case KindList:
		var list []string
		if json.Unmarshal(raw, &list) != nil || len(list) > 50 {
			return nil, refuse("%s must be a list of at most 50 entries", f.Label)
		}
		clean := make([]string, 0, len(list))
		for _, item := range list {
			item = strings.TrimSpace(item)
			if item == "" {
				continue
			}
			if utf8.RuneCountInString(item) > 200 || hasControl(item) {
				return nil, refuse("%s has an entry that is not valid", f.Label)
			}
			clean = append(clean, item)
		}
		return clean, nil
	}
	return nil, refuse("%s is not valid", f.Label)
}
