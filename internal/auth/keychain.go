package auth

import (
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// keychainItemFor names the Keychain item for a secret field: the field's config
// path in lower case, with dots and list indexes turned into dashes
// (integrations.reddit.client_secret becomes integrations-reddit-client_secret).
// Each field has its own item, and the name is always a valid Keychain name.
func keychainItemFor(path string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(path) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '_', r == '-':
			b.WriteRune(r)
		case r == ']':
		default: // dot and '['
			b.WriteByte('-')
		}
	}
	return b.String()
}

// keychainAnswer is what both Keychain endpoints return. It holds names and a
// command with no value in it; the operator types the value into `security`
// itself, which prompts for it because -w comes last.
type keychainAnswer struct {
	Provider  string `json:"provider"`
	Service   string `json:"service"`
	Item      string `json:"item"`
	Reference string `json:"reference"`
	Command   string `json:"command"`
	Then      string `json:"then"`
	Fallback  string `json:"fallback"`
	// ValueFormat is set for a source's key: what to type at the prompt.
	ValueFormat string `json:"value_format,omitempty"`
	Status      string `json:"status,omitempty"`
}

// keychainFor builds the answer for a secret field. It answers the request
// itself (and returns false) when the provider is not the Keychain or the field
// is not a secret field.
func (q *request) keychainFor(path string) (answer keychainAnswer, raw []byte, ok bool) {
	sealer := q.s.sealer
	if sealer == nil {
		jsonError(q.w, 503, "secret storage is unavailable")
		return keychainAnswer{}, nil, false
	}
	if path == "" || len(path) > 256 {
		jsonError(q.w, 400, "invalid request")
		return keychainAnswer{}, nil, false
	}
	raw, cfg, found := q.secretConfig(sealer, path)
	if !found {
		return keychainAnswer{}, nil, false
	}
	if cfg.Secrets.Provider != "keychain" {
		jsonError(q.w, 409, "the secrets provider is not keychain")
		return keychainAnswer{}, nil, false
	}
	service := cfg.Secrets.Keychain.ServicePrefix
	item := keychainItemFor(path)
	if !config.ValidKeychainItem(item) || !config.ValidKeychainName(service) {
		jsonError(q.w, 400, "invalid request")
		return keychainAnswer{}, nil, false
	}
	// -w is last, so `security` asks for the value itself and it never appears on
	// a command line or in shell history.
	command := "security add-generic-password -U -s " + service + " -a " + item + " -w"
	answer = keychainAnswer{
		Provider:  "keychain",
		Service:   service,
		Item:      item,
		Reference: config.KeychainScheme + service + "/" + item,
		Command:   command,
		Then:      "make unlock",
		Fallback:  "POST /api/secrets/seal keeps the value encrypted in the config file instead",
	}
	if origin, isSource, err := sourceSecretOrigin(cfg, path); isSource {
		if err != nil {
			jsonError(q.w, 409, "set a valid url on the source before storing its key")
			return keychainAnswer{}, nil, false
		}
		answer.ValueFormat = origin + " <your key>"
	}
	return answer, raw, true
}

// keychainInstructions answers GET /api/secrets/keychain?path=...: the command
// that stores a value for a secret field in the Keychain. It changes nothing.
func (q *request) keychainInstructions() {
	path := q.r.URL.Query().Get("path")
	answer, _, ok := q.keychainFor(path)
	if !ok {
		return
	}
	jsonOK(q.w, answer)
}

// keychainReference answers POST /api/secrets/keychain: it writes the field's
// keychain:// reference into the config (a name, never a value) and returns the
// command to run. It needs a signed-in session, the CSRF header and a fresh
// re-authentication, like the seal endpoint, because it changes the config.
func (q *request) keychainReference() {
	var input struct {
		Path string `json:"path"`
	}
	if !q.decode(&input) || !q.fresh() {
		return
	}
	answer, raw, ok := q.keychainFor(input.Path)
	if !ok {
		return
	}
	edited, err := config.SetValueCreatingAny(raw, input.Path, answer.Reference) // known secret field (keychainFor); its parent may not be in the file yet
	if err != nil {
		jsonError(q.w, 400, "invalid request")
		return
	}
	if q.commitSecret(q.s.sealer, raw, edited, input.Path, "keychain-reference") {
		answer.Status = "referenced"
		jsonOK(q.w, answer)
	}
}
