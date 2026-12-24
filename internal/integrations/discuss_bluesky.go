package integrations

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// Bluesky: app.bsky.feed.searchPosts. Without a handle and app password the
// search goes to the public host with no credentials; with both it goes to the
// signed-in session's host with the session token (see BlueskyHeaders).
//
//	GET {base}/xrpc/app.bsky.feed.searchPosts?q=Q&limit=25&sort=latest[&since=T]
//
// A post becomes https://bsky.app/profile/<handle>/post/<rkey>; its text is
// the title, the handle the author, likes the score.

// blueskyPublicBase is a variable only so the e2e build can point it at its
// fixture.
var blueskyPublicBase = "https://api.bsky.app"

var (
	handleRe = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9.-]{0,251}[A-Za-z0-9])?$`)
	rkeyRe   = regexp.MustCompile(`^[A-Za-z0-9._~:-]{1,512}$`)
)

func blueskyRunner() Runner {
	return discussionRunner{id: "bluesky", social: func(c *config.Config) []string { return c.Integrations.Bluesky.SocialQueries }, search: searchBluesky}
}

func searchBluesky(ctx context.Context, c *Call, get getFn, q string, since time.Time) ([]Post, error) {
	headers, signedIn, err := BlueskyHeaders(ctx, c)
	if err != nil {
		return nil, err
	}
	base := blueskyPublicBase
	if signedIn {
		base = BlueskyAuthBase
	}
	v := url.Values{"q": {q}, "limit": {strconv.Itoa(discMaxPosts)}, "sort": {"latest"}}
	if !since.IsZero() {
		v.Set("since", since.UTC().Format(time.RFC3339))
	}
	body, err := get(ctx, base+"/xrpc/app.bsky.feed.searchPosts?"+v.Encode(), headers)
	if err != nil {
		return nil, err
	}
	var out struct {
		Posts []struct {
			URI    string `json:"uri"`
			Author struct {
				Handle string `json:"handle"`
			} `json:"author"`
			Record struct {
				Text      string `json:"text"`
				CreatedAt string `json:"createdAt"`
			} `json:"record"`
			LikeCount *float64 `json:"likeCount"`
		} `json:"posts"`
	}
	if err := decode(body, &out); err != nil {
		return nil, err
	}
	var posts []Post
	for _, p := range out.Posts {
		i := strings.LastIndex(p.URI, "/")
		if !strings.HasPrefix(p.URI, "at://") || i < 0 || !handleRe.MatchString(p.Author.Handle) || !rkeyRe.MatchString(p.URI[i+1:]) {
			continue
		}
		posts = append(posts, Post{
			Platform: "bluesky", URL: "https://bsky.app/profile/" + p.Author.Handle + "/post/" + p.URI[i+1:],
			Title: p.Record.Text, Author: p.Author.Handle, Score: p.LikeCount, PostedAt: parseTime(p.Record.CreatedAt),
		})
	}
	return capPosts(posts), nil
}
