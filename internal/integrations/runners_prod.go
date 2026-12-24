//go:build !e2e

package integrations

// runners are the clients this build has. The discussion clients are in
// discussionRunners (web search among them); GeoLite2 is a later card and adds
// its entry here. A real build has no mock.
func runners() map[string]Runner { return discussionRunners() }
