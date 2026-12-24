package auth

import (
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// llmEgressChangeAllowed reports whether an LLM settings edit may be saved from
// this session. Setting or changing llm.providers.compatible.allow_private_endpoint
// opens the one exception to the egress proxy's private-range deny (design
// §11.2, approved 2026-12-06), so it needs a re-authentication in the last 5
// minutes; q.fresh answers 403 "re-authentication required" when there is none.
// Pointing the compatible provider at a different base_url while it has an API
// key set needs the same: the stored key would otherwise be sent to a new host
// on the strength of a session alone. Clearing the exception, or leaving both
// as they were, needs nothing more. old is
// the configuration before the edit (nil when the stored file is invalid, in
// which case any exception in next counts as new).
//
// Every handler that writes the llm section must call this before it commits,
// with the parsed configuration before and after the edit.
func (q *request) llmEgressChangeAllowed(old, next *config.Config) bool {
	nc := next.LLM.Providers.Compatible
	var oc config.LLMProviderCompatible
	if old != nil {
		oc = old.LLM.Providers.Compatible
	}
	n := strings.TrimSpace(nc.AllowPrivateEndpoint)
	newException := n != "" && !strings.EqualFold(strings.TrimSpace(oc.AllowPrivateEndpoint), n)
	keyMoves := strings.TrimSpace(string(nc.APIKey)) != "" && baseKey(nc.BaseURL) != baseKey(oc.BaseURL)
	if !newException && !keyMoves {
		return true
	}
	return q.fresh()
}

// baseKey compares base URLs as the client uses them: spaces and trailing
// slashes trimmed, scheme and host case-insensitive (the path is compared
// exactly, since it can route to a different service on the same host).
func baseKey(raw string) string {
	s := strings.TrimRight(strings.TrimSpace(raw), "/")
	if i := strings.Index(s, "://"); i >= 0 {
		rest := s[i+3:]
		host, path := rest, ""
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			host, path = rest[:j], rest[j:]
		}
		return strings.ToLower(s[:i]) + "://" + strings.ToLower(host) + path
	}
	return s
}
