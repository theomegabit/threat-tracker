package auth

import (
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/secrets"
)

// secretState is all the web reports about a secret field: whether it is set,
// and what kind of reference holds it. Never the value, never the reference
// itself: a reference names where a secret lives (a Keychain item, a 1Password
// path, a file), which is information too.
type secretState struct {
	Set  bool   `json:"set"`
	Kind string `json:"kind,omitempty"`
}

// describeSecret classifies a secret field's stored reference. A value that is
// not one of the reference forms is reported as "invalid" (the config
// validator refuses plain secrets, so this only shows a file the validator
// would reject); its content is still not returned.
func describeSecret(v config.SecretRef) secretState {
	s := strings.TrimSpace(string(v))
	if s == "" {
		return secretState{}
	}
	kind := "invalid"
	switch {
	case strings.HasPrefix(s, secrets.SealedPrefix):
		kind = "sealed"
	case strings.HasPrefix(s, config.KeychainScheme):
		kind = "keychain"
	case strings.HasPrefix(s, "op://"):
		kind = "onepassword"
	case strings.HasPrefix(s, "file://"):
		kind = "file"
	}
	return secretState{Set: true, Kind: kind}
}
