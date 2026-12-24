package integrations

import (
	"context"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// X: recent search (the last seven days) with the bearer token.
//
//	GET {xBase}/2/tweets/search/recent?query=Q -is:retweet&max_results=25&tweet.fields=created_at,public_metrics
//	    &expansions=author_id&user.fields=username[&start_time=T]
//
// A post becomes https://x.com/<username>/status/<id>; its text is the title,
// the username the author, likes the score.

// xBase is a variable only so the e2e build can point it at its fixture.
var xBase = "https://api.x.com"

var (
	xIDRe   = regexp.MustCompile(`^[0-9]{1,25}$`)
	xUserRe = regexp.MustCompile(`^[A-Za-z0-9_]{1,15}$`)
)

func xRunner() Runner {
	return discussionRunner{id: "x", social: func(c *config.Config) []string { return c.Integrations.X.SocialQueries }, search: searchX}
}

func searchX(ctx context.Context, c *Call, get getFn, q string, since time.Time) ([]Post, error) {
	headers, err := BearerHeaders(c, c.Cfg.Integrations.X.BearerToken)
	if err != nil {
		return nil, err
	}
	q = strings.NewReplacer(`"`, " ", `\`, " ").Replace(q) + " -is:retweet"
	v := url.Values{
		"query": {q}, "max_results": {"25"}, "tweet.fields": {"created_at,public_metrics"},
		"expansions": {"author_id"}, "user.fields": {"username"},
	}
	// Recent search reaches back seven days at most; a start_time further back is refused.
	if !since.IsZero() {
		if oldest := time.Now().Add(-7*24*time.Hour + 5*time.Minute); since.Before(oldest) {
			since = oldest
		}
		v.Set("start_time", since.UTC().Format(time.RFC3339))
	}
	body, err := get(ctx, xBase+"/2/tweets/search/recent?"+v.Encode(), headers)
	if err != nil {
		return nil, err
	}
	var out struct {
		Data []struct {
			ID            string `json:"id"`
			Text          string `json:"text"`
			CreatedAt     string `json:"created_at"`
			AuthorID      string `json:"author_id"`
			PublicMetrics struct {
				Likes *float64 `json:"like_count"`
			} `json:"public_metrics"`
		} `json:"data"`
		Includes struct {
			Users []struct {
				ID       string `json:"id"`
				Username string `json:"username"`
			} `json:"users"`
		} `json:"includes"`
	}
	if err := decode(body, &out); err != nil {
		return nil, err
	}
	names := map[string]string{}
	for _, u := range out.Includes.Users {
		if xUserRe.MatchString(u.Username) {
			names[u.ID] = u.Username
		}
	}
	var posts []Post
	for _, t := range out.Data {
		if !xIDRe.MatchString(t.ID) {
			continue
		}
		user, link := names[t.AuthorID], "https://x.com/i/web/status/"+t.ID
		if user != "" {
			link = "https://x.com/" + user + "/status/" + t.ID
		}
		posts = append(posts, Post{Platform: "x", URL: link, Title: t.Text, Author: user, Score: t.PublicMetrics.Likes, PostedAt: parseTime(t.CreatedAt)})
	}
	return capPosts(posts), nil
}
