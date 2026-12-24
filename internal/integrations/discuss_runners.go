package integrations

// discussionRunners are the discussion clients, by integration id.
func discussionRunners() map[string]Runner {
	return map[string]Runner{
		"hackernews": hackerNewsRunner(),
		"bluesky":    blueskyRunner(),
		"mastodon":   mastodonRunner(),
		"reddit":     redditRunner(),
		"x":          xRunner(),
		"websearch":  webRunner{},
	}
}

// discussionStore is a runner that stores posts in tt.discussions, under the
// platform name it gives.
type discussionStore interface{ platform() string }

func (r discussionRunner) platform() string { return r.id }
