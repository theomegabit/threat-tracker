//go:build !e2e

package integrations

// runners are the clients this build has. The real clients (X, Bluesky,
// Mastodon, Reddit, Hacker News, web search, GeoLite2) are later cards; each
// adds its entry here. A real build has no mock.
func runners() map[string]Runner { return map[string]Runner{} }
