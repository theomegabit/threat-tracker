package sources

import (
	"net/url"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/egress"
)

// Integration credentials (integrations.nvd, integrations.github) belong to one
// API each. They are attached to a request only when it goes to that API's
// official origin: https, the exact host and the default port. A source whose
// url points anywhere else (a mirror, GitHub Enterprise, a test server) gets no
// integration credential, whatever the configuration says; a source can still
// carry its own `auth` header for its own url. Otherwise anyone able to edit a
// source's url could make the worker send the key to a server of their choice.
const (
	nvdHost    = "services.nvd.nist.gov"
	githubHost = "api.github.com"
)

// official reports whether u is the official origin of the API at host.
func official(kind string, u *url.URL, host string) bool {
	if broken("bindcreds") {
		return true
	}
	if u == nil || u.User != nil {
		return false
	}
	if o, ok := e2eOfficial(kind); ok {
		return sameOriginURL(u, o)
	}
	// The same host form the client uses on the wire and for its origin check.
	return strings.EqualFold(u.Scheme, "https") && egress.Destination(u) == host+":443"
}

func sameOriginURL(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && egress.Destination(a) == egress.Destination(b)
}
