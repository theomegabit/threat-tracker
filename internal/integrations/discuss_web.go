package integrations

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// Web search (design §10): the configured provider only, one request per query.
// Where a request goes and what carries its key comes from WebSearchEndpoint
// (websearch_auth.go); this file adds the search parameters and reads the
// answer:
//
//	Brave    GET  q, count                          web.results[]
//	Tavily   POST query, search_depth, max_results  results[]
//	Exa      POST query, numResults                 results[]
//	SerpAPI  GET  engine=google, q, num             organic_results[]
//
// Results are stored in tt.discussions with platform "web". Their score is the
// position the provider gave them (the first is the highest): it orders the
// item page's list and is not shown.

const (
	webPlatform = "web"
	webResults  = 10 // results asked for and kept from one search
)

// webRunner is the Runner of web search: a discussionRunner for whichever
// provider is configured when the pass or test starts.
type webRunner struct{}

func (webRunner) platform() string { return webPlatform }

func (webRunner) inner(c *Call) discussionRunner {
	provider := c.Cfg.Integrations.WebSearch.Provider
	return discussionRunner{
		// The provider is part of the id, so one provider's pause does not
		// hold up another after a switch.
		id: "websearch:" + provider, search: searchWeb(provider), scrub: scrubSearch, forbidden403: true,
	}
}

func (w webRunner) Run(ctx context.Context, c *Call) error  { return w.inner(c).Run(ctx, c) }
func (w webRunner) Test(ctx context.Context, c *Call) error { return w.inner(c).Test(ctx, c) }

// rawSearchError is a request error with the URL left in it. Only the broken
// build of the end-to-end suite (web-rawerr) makes one, to show that its check
// for the key in stored errors can fail.
type rawSearchError struct{ msg string }

func (e rawSearchError) Error() string { return e.msg }

func scrubSearch(rawURL string, err error) error {
	if sources.Broken("web-rawerr") {
		return rawSearchError{fmt.Sprintf("Get %q: %v", rawURL, err)}
	}
	return WebSearchErr(err)
}

// webResult is one result as a provider gave it, before cleaning.
type webResult struct {
	title, url, snippet string
	published           time.Time
}

func searchWeb(provider string) searchFn {
	return func(ctx context.Context, c *Call, get getFn, q string, _ time.Time) ([]Post, error) {
		ep, err := WebSearchEndpoint(c, provider)
		if err != nil {
			return nil, err
		}
		n := strconv.Itoa(webResults)
		var results []webResult
		switch provider {
		case "brave":
			results, err = searchBrave(ctx, get, ep, url.Values{"q": {q}, "count": {n}})
		case "tavily":
			depth := c.Cfg.Integrations.WebSearch.Tavily.SearchDepth
			if depth == "" {
				depth = "basic"
			}
			results, err = searchTavily(ctx, get, ep, map[string]any{"query": q, "search_depth": depth, "max_results": webResults})
		case "exa":
			results, err = searchExa(ctx, get, ep, map[string]any{"query": q, "numResults": webResults})
		case "serpapi":
			results, err = searchSerpAPI(ctx, get, ep, url.Values{"engine": {"google"}, "q": {q}, "num": {n}})
		}
		if err != nil {
			return nil, err
		}
		var posts []Post
		for _, r := range results {
			if len(posts) == webResults {
				break
			}
			// Checked here as well as by Store, so the score counts usable
			// results only.
			if _, ok := webURL(r.url); !ok {
				continue
			}
			score := float64(webResults - len(posts))
			posts = append(posts, Post{Platform: webPlatform, URL: r.url, Title: r.title, Snippet: r.snippet, PostedAt: r.published, Score: &score})
		}
		return posts, nil
	}
}

// getSearch sends a GET: the endpoint's query values (a copy) and the search
// parameters in the query string.
func getSearch(ctx context.Context, get getFn, ep SearchEndpoint, params url.Values, out any) error {
	v := url.Values{}
	for k, vals := range ep.Query {
		v[k] = append([]string(nil), vals...)
	}
	for k, vals := range params {
		v[k] = vals
	}
	body, err := get(ctx, ep.URL+"?"+v.Encode(), ep.Headers)
	if err != nil {
		return err
	}
	return decode(body, out)
}

func postSearch(ctx context.Context, get getFn, ep SearchEndpoint, params map[string]any, out any) error {
	in, err := json.Marshal(params)
	if err != nil {
		return errParse
	}
	body, err := get(ctx, ep.URL, ep.Headers, in)
	if err != nil {
		return err
	}
	return decode(body, out)
}

// unmark removes the tags Brave puts around the words that matched. They go
// first: cleanText turns a tag into a space, which would split "word</strong>.".
var unmark = strings.NewReplacer("<strong>", "", "</strong>", "")

func searchBrave(ctx context.Context, get getFn, ep SearchEndpoint, params url.Values) ([]webResult, error) {
	var out struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
				PageAge     string `json:"page_age"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := getSearch(ctx, get, ep, params, &out); err != nil {
		return nil, err
	}
	var res []webResult
	for _, r := range out.Web.Results {
		res = append(res, webResult{unmark.Replace(r.Title), r.URL, unmark.Replace(r.Description), searchTime(r.PageAge)})
	}
	return res, nil
}

func searchTavily(ctx context.Context, get getFn, ep SearchEndpoint, params map[string]any) ([]webResult, error) {
	var out struct {
		Results []struct {
			Title     string `json:"title"`
			URL       string `json:"url"`
			Content   string `json:"content"`
			Published string `json:"published_date"`
		} `json:"results"`
	}
	if err := postSearch(ctx, get, ep, params, &out); err != nil {
		return nil, err
	}
	var res []webResult
	for _, r := range out.Results {
		res = append(res, webResult{r.Title, r.URL, r.Content, searchTime(r.Published)})
	}
	return res, nil
}

// searchExa reads text and highlights when an answer has them; the request asks
// for no page contents, so there is usually no snippet.
func searchExa(ctx context.Context, get getFn, ep SearchEndpoint, params map[string]any) ([]webResult, error) {
	var out struct {
		Results []struct {
			Title      string   `json:"title"`
			URL        string   `json:"url"`
			Text       string   `json:"text"`
			Highlights []string `json:"highlights"`
			Published  string   `json:"publishedDate"`
		} `json:"results"`
	}
	if err := postSearch(ctx, get, ep, params, &out); err != nil {
		return nil, err
	}
	var res []webResult
	for _, r := range out.Results {
		snippet := strings.Join(r.Highlights, " ")
		if snippet == "" {
			snippet = r.Text
		}
		res = append(res, webResult{r.Title, r.URL, snippet, searchTime(r.Published)})
	}
	return res, nil
}

func searchSerpAPI(ctx context.Context, get getFn, ep SearchEndpoint, params url.Values) ([]webResult, error) {
	var out struct {
		Results []struct {
			Title   string `json:"title"`
			Link    string `json:"link"`
			Snippet string `json:"snippet"`
			Date    string `json:"date"`
		} `json:"organic_results"`
	}
	if err := getSearch(ctx, get, ep, params, &out); err != nil {
		return nil, err
	}
	var res []webResult
	for _, r := range out.Results {
		res = append(res, webResult{r.Title, r.Link, r.Snippet, searchTime(r.Date)})
	}
	return res, nil
}

// searchTime reads the date forms the providers use; anything else is unknown.
// The range is checked when the result is stored.
func searchTime(s string) time.Time {
	s = strings.TrimSpace(s)
	for _, layout := range []string{time.RFC3339Nano, "2006-01-02T15:04:05", "2006-01-02", time.RFC1123, time.RFC1123Z, "Jan 2, 2006"} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.UTC()
		}
	}
	// Google's "3 days ago".
	f := strings.Fields(s)
	if len(f) == 3 && f[2] == "ago" {
		n, err := strconv.ParseUint(f[0], 10, 16)
		unit, ok := map[string]time.Duration{"minute": time.Minute, "hour": time.Hour, "day": 24 * time.Hour, "week": 7 * 24 * time.Hour}[strings.TrimSuffix(f[1], "s")]
		if err == nil && ok {
			return time.Now().UTC().Add(-time.Duration(n) * unit)
		}
	}
	return time.Time{}
}
