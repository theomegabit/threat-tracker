//go:build e2e

package integrations

// In the end-to-end build every discussion platform is a host of the suite's
// fixture (a wildcard DNS server on a public-range address, reached only
// through the egress proxy), and plain http. A real build never changes these.
func init() {
	redditTokenURL = "http://reddittoken.test/api/v1/access_token" // #nosec G101 -- an endpoint URL, not a credential
	redditAPIBase = "http://redditapi.test"
	blueskySessionURL = "http://bskyauth.test/xrpc/com.atproto.server.createSession"
	BlueskyAuthBase = "http://bskyauth.test"
	blueskyPublicBase = "http://bskypublic.test"
	hnBase = "http://hn.test"
	xBase = "http://x.test"
}
