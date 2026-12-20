package sources

import (
	"net/url"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/egress"
)

// A source's auth.secret holds "<origin> <credential>": the one origin the
// credential may be sent to (https://host[:port]; http only if the operator
// writes it), one space, then the credential. The origin lives inside the
// secret, which the web process can neither read nor forge (it can only seal
// new values), so a changed source url, a new source reusing the reference or a
// reused integration reference cannot send the credential anywhere else.

// SplitBound parses such a value ("<origin> <credential>"). ok is false when the origin is missing or not
// a plain http(s) origin (no user, path, query or fragment) or the credential
// is empty. origin is the canonical form (egress.Origin).
func SplitBound(secret string) (origin, credential string, ok bool) {
	i := strings.IndexByte(secret, ' ')
	if i <= 0 || i == len(secret)-1 {
		return "", "", false
	}
	u, err := url.Parse(secret[:i])
	if err != nil || u.Host == "" || u.User != nil || u.Opaque != "" || u.RawQuery != "" ||
		u.ForceQuery || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", "", false
	}
	o, err := egress.Origin(u)
	if err != nil {
		return "", "", false
	}
	return o, secret[i+1:], true
}

// boundCredential returns the credential in secret if the origin written in it
// equals the origin of target (scheme, host and port after the client's own
// normalisation), and an auth_origin_mismatch error otherwise. Nothing about
// the secret or either origin is put in the error.
func boundCredential(secret, target string) (string, error) {
	origin, cred, ok := SplitBound(secret)
	if broken("authorigin") {
		// Broken build only: the embedded origin is stripped but not checked.
		if ok {
			return cred, nil
		}
		return secret, nil
	}
	if !ok {
		return "", &fetchError{category: catAuthOrigin}
	}
	u, err := url.Parse(target)
	if err != nil {
		return "", &fetchError{category: catAuthOrigin}
	}
	want, err := egress.Origin(u)
	if err != nil || want != origin {
		return "", &fetchError{category: catAuthOrigin}
	}
	return cred, nil
}

// looksSourceBound reports whether v could be a source secret, well formed or
// not: anything SplitBound accepts, and anything with whitespace or "://".
// Integration keys (NVD API keys, GitHub tokens) contain neither.
func looksSourceBound(v string) bool {
	if _, _, ok := SplitBound(v); ok {
		return true
	}
	return strings.ContainsAny(v, " \t\r\n\v\f") || strings.Contains(v, "://")
}
