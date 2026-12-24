package integrations

import (
	"context"
	"net/url"
	"strconv"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// Mastodon: full-text status search on the configured instance (it needs the
// access token and an instance with search enabled).
//
//	GET {instance_url}/api/v2/search?q=Q&type=statuses&limit=25&resolve=false
//
// A status becomes a post at its own URL; its HTML content, made plain text,
// is the title, the account the author, favourites the score.

func mastodonRunner() Runner {
	return discussionRunner{id: "mastodon", social: func(c *config.Config) []string { return c.Integrations.Mastodon.SocialQueries }, search: searchMastodon}
}

func searchMastodon(ctx context.Context, c *Call, get getFn, q string, since time.Time) ([]Post, error) {
	m := c.Cfg.Integrations.Mastodon
	base, err := baseURL(m.InstanceURL, "")
	if err != nil {
		return nil, err
	}
	headers, err := BearerHeaders(c, m.AccessToken)
	if err != nil {
		return nil, err
	}
	v := url.Values{"q": {q}, "type": {"statuses"}, "limit": {strconv.Itoa(discMaxPosts)}, "resolve": {"false"}}
	body, err := get(ctx, base+"/api/v2/search?"+v.Encode(), headers)
	if err != nil {
		return nil, err
	}
	var out struct {
		Statuses []struct {
			URL        string   `json:"url"`
			Content    string   `json:"content"`
			CreatedAt  string   `json:"created_at"`
			Favourites *float64 `json:"favourites_count"`
			Account    struct {
				Acct string `json:"acct"`
			} `json:"account"`
		} `json:"statuses"`
	}
	if err := decode(body, &out); err != nil {
		return nil, err
	}
	var posts []Post
	for _, s := range out.Statuses {
		at := parseTime(s.CreatedAt)
		if !since.IsZero() && !at.IsZero() && at.Before(since) {
			continue // the search has no date filter: a social feed keeps recent posts only
		}
		posts = append(posts, Post{Platform: "mastodon", URL: s.URL, Title: s.Content, Author: s.Account.Acct, Score: s.Favourites, PostedAt: at})
	}
	return capPosts(posts), nil
}
