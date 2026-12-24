package integrations

// discussionRunners are the discussion clients, by integration id.
func discussionRunners() map[string]Runner {
	return map[string]Runner{
		"hackernews": hackerNewsRunner(),
		"bluesky":    blueskyRunner(),
		"mastodon":   mastodonRunner(),
		"reddit":     redditRunner(),
		"x":          xRunner(),
	}
}
