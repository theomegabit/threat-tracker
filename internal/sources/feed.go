package sources

import (
	"bytes"
	"context"

	"github.com/mmcdole/gofeed"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
)

// feedConnector reads RSS 0.9x/1.0/2.0, Atom and JSON Feed with gofeed. gofeed
// only parses the bytes it is given; it fetches nothing, so the egress client
// stays the one way out.
type feedConnector struct{}

var feedTypes = []string{
	"application/rss+xml", "application/atom+xml", "application/rdf+xml", "application/xml", "text/xml",
	"application/feed+json", "application/json", "text/plain", "application/octet-stream",
}

func (feedConnector) Fetch(ctx context.Context, env Env, src config.Source, st State) (*Result, error) {
	headers, err := authHeaders(env, src, src.URL)
	if err != nil {
		return nil, err
	}
	resp, err := env.HTTP.Do(ctx, egress.Request{
		URL: src.URL, Accept: feedTypes, Headers: headers, ETag: st.ETag, LastModified: st.LastModified,
	})
	if err != nil {
		return nil, err
	}
	res := &Result{HTTPStatus: resp.Status, ETag: resp.ETag, LastModified: resp.LastModified}
	if resp.Status == 304 {
		res.NotModified = true
		return res, nil
	}
	feed, err := gofeed.NewParser().Parse(bytes.NewReader(resp.Body))
	if err != nil {
		return nil, parseErr("the response is not a feed the parser can read")
	}
	for _, e := range feed.Items {
		if e == nil {
			continue
		}
		it := Item{GUID: e.GUID, URL: e.Link, Title: e.Title}
		switch {
		case e.Author != nil:
			it.Author = e.Author.Name
		case len(e.Authors) > 0 && e.Authors[0] != nil:
			it.Author = e.Authors[0].Name
		}
		it.Summary = e.Description
		if len(e.Content) > len(e.Description) {
			it.Summary = e.Content
		}
		switch {
		case e.PublishedParsed != nil:
			it.Published = *e.PublishedParsed
		case e.UpdatedParsed != nil:
			it.Published = *e.UpdatedParsed
		}
		res.Items = append(res.Items, it)
	}
	res.Items = newestFirst(res.Items)
	return res, nil
}
