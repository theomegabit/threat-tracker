package integrations

import (
	"context"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// Reddit through oauth.reddit.com with an application-only token (see
// RedditHeaders): one site-wide search per query, plus one per configured
// subreddit.
//
//	GET {redditAPIBase}/search?q=Q&sort=new&type=link&limit=25&raw_json=1
//	GET {redditAPIBase}/r/<sub>/search?q=Q&restrict_sr=1&sort=new&limit=25&raw_json=1
//
// A listing child becomes a post at https://www.reddit.com + its permalink;
// title, author, score and created_utc as they are.

// redditAPIBase is a variable only so the e2e build can point it at its fixture.
var redditAPIBase = "https://oauth.reddit.com"

const redditSite = "https://www.reddit.com"

var (
	subredditRe  = regexp.MustCompile(`^[A-Za-z0-9_]{2,21}$`)
	permalinkRe  = regexp.MustCompile(`^/r/[A-Za-z0-9_]{2,21}/comments/[A-Za-z0-9_/%.-]{1,300}$`)
	redditNoUser = "[deleted]"
)

func redditRunner() Runner {
	return discussionRunner{id: "reddit", search: searchReddit}
}

func redditHeaders(ctx context.Context, c *Call) (map[string]string, error) {
	if sources.Broken("disc-notokencache") { // fault for the end-to-end suite: the token is not reused
		ForgetToken("reddit")
	}
	return RedditHeaders(ctx, c)
}

func searchReddit(ctx context.Context, c *Call, get getFn, q string, _ time.Time) ([]Post, error) {
	paths := []string{"/search?" + url.Values{"q": {q}, "sort": {"new"}, "type": {"link"}, "limit": {strconv.Itoa(discMaxPosts)}, "raw_json": {"1"}}.Encode()}
	n := 0
	for _, s := range c.Cfg.Integrations.Reddit.Subreddits {
		s = strings.TrimPrefix(strings.TrimSpace(s), "r/")
		if !subredditRe.MatchString(s) {
			continue
		}
		if n++; n > discMaxSubs {
			break
		}
		paths = append(paths, "/r/"+s+"/search?"+url.Values{"q": {q}, "restrict_sr": {"1"}, "sort": {"new"}, "limit": {strconv.Itoa(discMaxPosts)}, "raw_json": {"1"}}.Encode())
	}
	var posts []Post
	for _, p := range paths {
		headers, err := redditHeaders(ctx, c)
		if err != nil {
			return posts, err
		}
		body, err := get(ctx, redditAPIBase+p, headers)
		if err != nil {
			return posts, err
		}
		var out struct {
			Data struct {
				Children []struct {
					Data struct {
						Permalink  string   `json:"permalink"`
						Title      string   `json:"title"`
						Author     string   `json:"author"`
						Score      *float64 `json:"score"`
						CreatedUTC float64  `json:"created_utc"`
					} `json:"data"`
				} `json:"children"`
			} `json:"data"`
		}
		if err := decode(body, &out); err != nil {
			return posts, err
		}
		for _, ch := range out.Data.Children {
			d := ch.Data
			if !permalinkRe.MatchString(d.Permalink) {
				continue
			}
			post := Post{Platform: "reddit", URL: redditSite + d.Permalink, Title: d.Title, Author: d.Author, Score: d.Score}
			if post.Author == redditNoUser {
				post.Author = ""
			}
			if d.CreatedUTC > 0 {
				post.PostedAt = time.Unix(int64(d.CreatedUTC), 0)
			}
			posts = append(posts, post)
		}
	}
	return capPosts(posts), nil
}
