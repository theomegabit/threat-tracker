package config

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"regexp"

	"github.com/invopop/jsonschema"
)

// SecretRef is a reference to a secret value, never the secret itself. It is
// either empty (not set) or uses one of the accepted prefixes:
//
//	op://Vault/Item/field
//	keychain://service/item
//	aws-sm://prefix/item#json_key
//	sealed:v1:BASE64…
//	file:///run/secrets/name
type SecretRef string

// secretRefPattern matches the accepted secret reference prefixes, or empty.
const secretRefPattern = `^(op://.*|keychain://.*|aws-sm://.*|sealed:v1:.*|file:///.*)?$` // #nosec G101 -- reference prefix pattern, not a credential

var secretRefRe = regexp.MustCompile(secretRefPattern)

// Valid reports whether the reference is empty or uses an accepted prefix.
func (s SecretRef) Valid() bool {
	return secretRefRe.MatchString(string(s))
}

// String returns the reference itself when it is a well-formed reference or
// empty, and "[REDACTED]" when it is a plain (non-reference) value, so a
// secret is never printed by accident.
func (s SecretRef) String() string {
	if s.Valid() {
		return string(s)
	}
	return "[REDACTED]"
}

// GoString returns the value in Go syntax, redacting a plain value.
func (s SecretRef) GoString() string {
	return fmt.Sprintf("%q", s.String())
}

// MarshalJSON redacts a plain value so it never appears in JSON output.
func (s SecretRef) MarshalJSON() ([]byte, error) {
	return json.Marshal(s.String())
}

// LogValue returns a slog value that redacts a plain secret.
func (s SecretRef) LogValue() slog.Value {
	return slog.StringValue(s.String())
}

// JSONSchema returns the JSON Schema for a secret reference.
func (SecretRef) JSONSchema() *jsonschema.Schema {
	return &jsonschema.Schema{
		Type:    "string",
		Pattern: secretRefPattern,
	}
}
