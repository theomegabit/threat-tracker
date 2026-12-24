package integrations

import (
	"errors"
	"net/url"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
)

// This file is the only place the web search client puts its API key into a
// request. The client asks WebSearchEndpoint for the URL, headers and query
// values that carry the key, adds its own search parameters, and never builds
// a credential itself. The key is resolved through Call.Secret for each pass,
// never logged and never put in an error: SerpAPI takes it in the query string,
// so an error from a request to it may hold the URL, and WebSearchErr must
// replace every request error before it is logged, stored or shown.

// The search endpoints. They are variables only so the e2e build can point
// them at its fixture; a real build never changes them.
var (
	braveSearchURL   = "https://api.search.brave.com/res/v1/web/search"
	tavilySearchURL  = "https://api.tavily.com/search"
	exaSearchURL     = "https://api.exa.ai/search"
	serpAPISearchURL = "https://serpapi.com/search.json"
)

var (
	// ErrUnknownSearchProvider is a provider id that is not one of brave,
	// tavily, exa or serpapi.
	ErrUnknownSearchProvider = errors.New("unknown web search provider")
	// ErrSearchFailed is any request error from a search, with no detail that
	// could carry the key.
	ErrSearchFailed = errors.New("the web search request failed")
)

// SearchEndpoint is where one search request goes and what carries its key.
// Method is GET (parameters in the query string) or POST (a JSON body).
type SearchEndpoint struct {
	URL     string
	Method  string
	Headers map[string]string
	// Query holds the key for a provider that takes it in the query string
	// (SerpAPI); the client adds its own parameters to a copy and builds the
	// URL from it.
	Query url.Values
}

// WebSearchEndpoint returns the endpoint and key placement for the configured
// provider: Brave X-Subscription-Token (GET), Tavily Authorization Bearer
// (POST), Exa x-api-key (POST), SerpAPI api_key query value (GET).
func WebSearchEndpoint(c *Call, provider string) (SearchEndpoint, error) {
	if c == nil || c.Cfg == nil {
		return SearchEndpoint{}, ErrNoCredential
	}
	ws := c.Cfg.Integrations.WebSearch
	var ref config.SecretRef
	switch provider {
	case "brave":
		ref = ws.Brave.APIKey
	case "tavily":
		ref = ws.Tavily.APIKey
	case "exa":
		ref = ws.Exa.APIKey
	case "serpapi":
		ref = ws.SerpAPI.APIKey
	default:
		return SearchEndpoint{}, ErrUnknownSearchProvider
	}
	key, ok := resolve(c, ref)
	if !ok || !printableASCII(key) {
		return SearchEndpoint{}, ErrNoCredential
	}
	switch provider {
	case "brave":
		return SearchEndpoint{URL: braveSearchURL, Method: "GET", Headers: map[string]string{"X-Subscription-Token": key}}, nil
	case "tavily":
		return SearchEndpoint{URL: tavilySearchURL, Method: "POST", Headers: map[string]string{"Authorization": "Bearer " + key}}, nil
	case "exa":
		return SearchEndpoint{URL: exaSearchURL, Method: "POST", Headers: map[string]string{"x-api-key": key}}, nil
	default: // serpapi
		return SearchEndpoint{URL: serpAPISearchURL, Method: "GET", Query: url.Values{"api_key": {key}}}, nil
	}
}

// WebSearchErr replaces a request error with one that carries no URL or
// message from the request: a status error keeps only its code (so 401, 429
// and 503 can still be told apart), anything else becomes ErrSearchFailed.
func WebSearchErr(err error) error {
	if err == nil {
		return nil
	}
	var se *egress.StatusError
	if errors.As(err, &se) {
		return &egress.StatusError{Code: se.Code, RetryAfter: se.RetryAfter}
	}
	return ErrSearchFailed
}

// printableASCII is a key that can go in a header or a query value as is.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return s != ""
}
