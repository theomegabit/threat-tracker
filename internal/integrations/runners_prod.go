//go:build !e2e

package integrations

// runners are the clients this build has. The discussion clients are in
// discussionRunners; the remaining ones (web search, GeoLite2) are later cards
// and add their entries here. A real build has no mock.
func runners() map[string]Runner { return discussionRunners() }
