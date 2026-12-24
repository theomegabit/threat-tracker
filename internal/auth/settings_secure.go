package auth

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// The two settings areas the generic settings API refuses: the session policy
// (auth.*) and the secrets status. They have their own routes so their rules
// are explicit: changing the session policy needs a fresh re-authentication,
// and the secrets status reports only whether each secret field is set and
// what kind of reference holds it (describeSecret), never a value or a
// reference string.

func intField(section, key, label, help string, lo, hi int, loText, hiText string) settingField {
	return settingField{Key: key, Path: section + "." + key, Label: label, Kind: kindInt, Help: help, Min: loText, Max: hiText, minNum: float64(lo), maxNum: float64(hi)}
}

// authPolicySection is auth.* (design §4.3). The config validator has no
// bounds for these keys, so the bounds live here: none of them can be set so
// loose that sessions never expire or guessing is unlimited. The auth service
// reads the policy when web starts, so every key needs a restart of web.
var authPolicySection = func() *settingSection {
	minute := config.Duration(time.Minute)
	hour := config.Duration(time.Hour)
	sec := &settingSection{
		ID: "auth",
		Fields: []settingField{
			{Key: "default_mode", Path: "auth.default_mode", Label: "Sign-in mode for new accounts", Kind: kindEnum, Options: []string{"password+passkey", "passkey-only"}},
			intField("auth", "password_min_length", "Minimum password length", "", 12, 128, "12", "128"),
			durationField("auth", "session_idle_timeout", "Sign out after this long without activity", "", 5*minute, 24*hour, "5m", "24h"),
			durationField("auth", "session_max_age", "Sign out after this long in any case", "Never shorter than the idle timeout.", hour, 30*dayDur, "1h", "30d"),
			intField("auth", "lockout.max_attempts", "Failed attempts before a lockout", "", 1, 20, "1", "20"),
			durationField("auth", "lockout.base_delay", "First lockout delay (doubles after each failure)", "", config.Duration(time.Second), hour, "1s", "1h"),
		},
		read: func(c *config.Config) map[string]any {
			a := c.Auth
			return map[string]any{
				"default_mode": a.DefaultMode, "password_min_length": a.PasswordMinLength,
				"session_idle_timeout": a.SessionIdleTimeout.String(), "session_max_age": a.SessionMaxAge.String(),
				"lockout.max_attempts": a.Lockout.MaxAttempts, "lockout.base_delay": a.Lockout.BaseDelay.String(),
			}
		},
		check: func(v map[string]any) []settingIssue {
			idle, err1 := config.ParseDuration(asString(v["session_idle_timeout"]))
			maxAge, err2 := config.ParseDuration(asString(v["session_max_age"]))
			if err1 == nil && err2 == nil && maxAge < idle {
				return []settingIssue{{Path: "auth.session_max_age", Message: "must not be shorter than the idle timeout"}}
			}
			return nil
		},
	}
	for _, f := range sec.Fields {
		sec.restart = append(sec.restart, f.Path)
	}
	return sec
}()

func asString(v any) string { s, _ := v.(string); return s }

func (q *request) getAuthPolicy() { q.getSection(authPolicySection) }

// putAuthPolicy changes the session policy. Weakening it is a privileged act,
// so like sealing a secret it needs a fresh re-authentication.
func (q *request) putAuthPolicy() {
	var in settingsInput
	if !q.decode(&in) || !q.fresh() {
		return
	}
	q.putSection(authPolicySection, in)
}

type secretFieldStatus struct {
	Path string `json:"path"`
	secretState
}

// getSecretsStatus answers the Secrets page: the provider (which needs a
// restart to change, design §9.2) and, for every secret field of the config,
// whether it is set and the kind of reference. Never a value or a reference.
func (q *request) getSecretsStatus() {
	raw, cfg, ok := q.settingsCfg()
	if !ok {
		return
	}
	fields := []secretFieldStatus{}
	for _, use := range config.Refs(cfg) {
		fields = append(fields, secretFieldStatus{Path: use.Path, secretState: describeSecret(use.Ref)})
	}
	jsonOK(q.w, map[string]any{
		"provider": cfg.Secrets.Provider, "provider_needs_restart": true,
		"fields": fields, "hash": config.Hash(raw),
	})
}

// onlyChanges reports whether saving edited would change the parsed
// configuration only under paths, and answers 400 itself when it would change
// more: a YAML anchor and alias in the file carry one edit to other keys, and a
// page without the guards of those keys (the re-authentication of
// llm_guard.go, the secret rules) must not change them that way. An edited file
// that does not parse is left to the writer, which validates every save.
func (q *request) onlyChanges(before *config.Config, edited []byte, paths []string) bool {
	after, issues := config.CheckRaw(edited)
	if after == nil || config.HasErrors(issues) || sameExcept(before, after, paths) {
		return true
	}
	jsonError(q.w, 400, "this change would also change other settings through a YAML alias (&anchor/*alias) in the file; remove the alias first")
	return false
}

// sameExcept reports whether two parsed configs are equal everywhere except
// under the given dotted paths (e.g. "retention.items", or "sources" for the
// whole list). A YAML anchor and alias make one edit change several keys: a
// save that changed anything else (say auth.session_max_age through an alias
// of retention.items) must be refused, or the generic settings API could change
// the session policy without its fresh re-authentication and bounds.
func sameExcept(before, after *config.Config, paths []string) bool {
	a, errA := json.Marshal(before)
	b, errB := json.Marshal(after)
	if errA != nil || errB != nil {
		return false
	}
	ma, okA := decodeExact(a)
	mb, okB := decodeExact(b)
	if !okA || !okB {
		return false
	}
	for _, p := range paths {
		dropPath(ma, p)
		dropPath(mb, p)
	}
	return reflect.DeepEqual(ma, mb)
}

// decodeExact decodes a JSON object keeping numbers exact (json.Number), so two
// configs that differ only in a large integer never compare equal.
func decodeExact(b []byte) (map[string]any, bool) {
	d := json.NewDecoder(bytes.NewReader(b))
	d.UseNumber()
	var m map[string]any
	if d.Decode(&m) != nil {
		return nil, false
	}
	return m, true
}

// dropPath deletes a dotted key path from a decoded JSON object (keys match the
// config's json tags, which match its YAML keys).
func dropPath(m map[string]any, path string) {
	parts := strings.Split(path, ".")
	cur := m
	for i, p := range parts {
		if i == len(parts)-1 {
			delete(cur, p)
			return
		}
		next, ok := cur[p].(map[string]any)
		if !ok {
			return
		}
		cur = next
	}
}

// maskedYAML is the config file with every secret field replaced by a note of
// whether it is set and its kind, for the Config file page: a reference names
// where a secret lives, so it is not shown (design §4.7). The faithful file is
// the download, which needs a fresh re-authentication.
func maskedYAML(raw []byte, cfg *config.Config) (string, bool) {
	out := raw
	for _, use := range config.Refs(cfg) {
		if use.Ref == "" {
			continue
		}
		st := describeSecret(use.Ref)
		edited, err := config.SetValue(out, use.Path, "<set: "+st.Kind+">")
		if err != nil {
			return "", false
		}
		out = edited
	}
	return string(out), true
}
