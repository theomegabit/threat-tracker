package integrations

import (
	"context"
	"net/url"
	"strconv"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// Hacker News through the Algolia search API (no key). One request per query:
//
//	GET {hnBase}/api/v1/search_by_date?query=Q&tags=story&hitsPerPage=25
//
// A hit becomes a post at its discussion page on news.ycombinator.com: title,
// author, points as the score, creation time as the posted time.

// hnBase is a variable only so the e2e build can point it at its fixture.
var hnBase = "https://hn.algolia.com"

const hnItemURL = "https://news.ycombinator.com/item?id="

func hackerNewsRunner() Runner {
	return discussionRunner{id: "hackernews", social: func(*config.Config) []string { return nil }, search: searchHackerNews}
}

func searchHackerNews(ctx context.Context, _ *Call, get getFn, q string, since time.Time) ([]Post, error) {
	v := url.Values{"query": {q}, "tags": {"story"}, "hitsPerPage": {strconv.Itoa(discMaxPosts)}}
	if !since.IsZero() {
		v.Set("numericFilters", "created_at_i>"+strconv.FormatInt(since.Unix(), 10))
	}
	body, err := get(ctx, hnBase+"/api/v1/search_by_date?"+v.Encode(), nil)
	if err != nil {
		return nil, err
	}
	var out struct {
		Hits []struct {
			ObjectID  string   `json:"objectID"`
			Title     string   `json:"title"`
			Author    string   `json:"author"`
			Points    *float64 `json:"points"`
			CreatedAt int64    `json:"created_at_i"`
		} `json:"hits"`
	}
	if err := decode(body, &out); err != nil {
		return nil, err
	}
	var posts []Post
	for _, h := range out.Hits {
		if n, err := strconv.ParseUint(h.ObjectID, 10, 63); err != nil || n == 0 {
			continue
		}
		p := Post{Platform: "hackernews", URL: hnItemURL + h.ObjectID, Title: h.Title, Author: h.Author, Score: h.Points}
		if h.CreatedAt > 0 {
			p.PostedAt = time.Unix(h.CreatedAt, 0)
		}
		posts = append(posts, p)
	}
	return capPosts(posts), nil
}
