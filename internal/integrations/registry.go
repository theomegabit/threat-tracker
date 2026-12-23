// Package integrations is the framework for the non-LLM integrations (design
// §10): one registry that says what every integration is, what it costs and
// what it needs; the validation and editing of its settings (used by web); and
// the worker's scheduler, daily-cap accounting and test runner. The clients
// themselves (X, Bluesky, Reddit, ...) are later cards: each registers a Runner
// for its id and gets scheduling, caps, status and the Test button for free.
//
// web never holds a secret and never calls out. Everything here that web
// reaches handles settings only; secret values are written through the secret
// endpoints and read by the worker alone.
package integrations

// CheckedDate is when the cost figures in this file were checked against the
// providers' own pages (design §12). The UI shows it beside every figure.
const CheckedDate = "2026-12-06"

// Kind is how a field is entered and checked.
type Kind string

// The field kinds.
const (
	KindText     Kind = "text"
	KindURL      Kind = "url"
	KindSelect   Kind = "select"
	KindSecret   Kind = "secret"
	KindNumber   Kind = "number"
	KindDuration Kind = "duration"
	KindList     Kind = "list"
)

// Cost is the badge on a card (design §12).
type Cost string

// The cost badges.
const (
	CostFree        Cost = "free"
	CostLimited     Cost = "limited"
	CostLimitedPaid Cost = "limited_then_paid"
	CostPaid        Cost = "paid"
)

// Claim is one statement about cost or limits, with whether it was confirmed
// against the source (design §12: ✅ confirmed, ⚠️ from secondary sources).
type Claim struct {
	Text     string `json:"text"`
	Verified bool   `json:"verified"`
}

// Offer is what an integration, or one web-search provider, costs.
type Offer struct {
	Cost         Cost    `json:"cost"`
	CostVerified bool    `json:"cost_verified"`
	Allowance    []Claim `json:"allowance"`
	Rate         []Claim `json:"rate"`
	PricingURL   string  `json:"pricing_url"`
	Checked      string  `json:"checked"`
}

// Field is one setting of an integration. Name is its key in the API; Path is
// where it sits under integrations.<id> in the config file. A field with a
// Provider is used (and required) only while that provider is chosen.
type Field struct {
	Name     string   `json:"name"`
	Path     string   `json:"path"`
	Label    string   `json:"label"`
	Kind     Kind     `json:"kind"`
	Required bool     `json:"required"`
	Help     string   `json:"help,omitempty"`
	Options  []string `json:"options,omitempty"`
	Provider string   `json:"provider,omitempty"`
	// Min and Max bound a number, or a duration in seconds (0 = the default bounds).
	Min int64 `json:"min,omitempty"`
	Max int64 `json:"max,omitempty"`
}

// Provider is one choice of a provider selector (web search).
type Provider struct {
	ID     string   `json:"id"`
	Label  string   `json:"label"`
	Offer  Offer    `json:"offer"`
	Egress []string `json:"egress"`
}

// Definition describes one integration.
type Definition struct {
	ID      string `json:"id"`
	Label   string `json:"label"`
	Purpose string `json:"purpose"`
	// Offer is the integration's own cost; for one with providers, each
	// provider's Offer is used instead (this one then only carries the link
	// to the general page).
	Offer     Offer      `json:"offer"`
	Providers []Provider `json:"providers,omitempty"`
	Fields    []Field    `json:"fields"`
	// Schedule says which of the shared controls the integration has.
	Interval bool `json:"has_interval"`
	DailyCap bool `json:"has_daily_cap"`
	Lookback bool `json:"has_lookback"`
	// Egress is the API domains the integration calls (design §4.6). A field
	// named in EgressFrom (a url) adds that url's host.
	Egress     []string `json:"egress"`
	EgressFrom string   `json:"-"`
	// StateID is the integration's row in tt.integration_state.
	StateID string `json:"-"`
	// Test explains what the Test button does.
	Test string `json:"test"`
}

func claims(verified bool, texts ...string) []Claim {
	out := make([]Claim, 0, len(texts))
	for _, t := range texts {
		out = append(out, Claim{Text: t, Verified: verified})
	}
	return out
}

func offer(cost Cost, costOK bool, allowance, rate []Claim, url string) Offer {
	if allowance == nil {
		allowance = []Claim{}
	}
	if rate == nil {
		rate = []Claim{}
	}
	return Offer{Cost: cost, CostVerified: costOK, Allowance: allowance, Rate: rate, PricingURL: url, Checked: CheckedDate}
}

func join(a, b []Claim) []Claim { return append(append([]Claim{}, a...), b...) }

var keyHelp = "Paste the key on this page; it is encrypted for the worker and never shown again. Or choose a reference (1Password, keychain, file) in the config file."

// definitions is the registry, in the order of design §10. The cost and limit
// text is design §12.2 (checked 2026-12-06); Verified is its ✅ (true) or ⚠️.
func definitions() []Definition {
	social := Field{Name: "social_queries", Path: "social_queries", Label: "Search queries", Kind: KindList, Help: "One search per query for the social feed, for example #threatintel."}
	return []Definition{
		{
			ID: "x", Label: "X", Purpose: "Discussion and social feed",
			Offer: offer(CostPaid, true,
				claims(true, "$20 of credits after adding a card and making a first purchase"),
				claims(true, "$0.005 per post read; capped at 3M post reads a month"),
				"https://docs.x.com/x-api/getting-started/pricing"),
			Fields: []Field{
				{Name: "bearer_token", Path: "bearer_token", Label: "Bearer token", Kind: KindSecret, Required: true, Help: keyHelp},
				social,
			},
			Interval: true, DailyCap: true, Lookback: true,
			Egress: []string{"api.x.com"}, StateID: "x",
			Test: "Makes one search request with the token.",
		},
		{
			ID: "bluesky", Label: "Bluesky", Purpose: "Discussion and social feed",
			Offer: offer(CostFree, true,
				join(claims(true, "No auth for search on api.bsky.app; live 200"), claims(false, "Limits not published")),
				nil, "https://docs.bsky.app"),
			Fields: []Field{
				{Name: "handle", Path: "handle", Label: "Handle", Kind: KindText, Help: "Optional. Search needs no sign-in."},
				{Name: "app_password", Path: "app_password", Label: "App password", Kind: KindSecret, Help: "Optional. " + keyHelp},
				social,
			},
			Interval: true, DailyCap: true, Lookback: true,
			Egress: []string{"api.bsky.app", "bsky.social"}, StateID: "bluesky",
			Test: "Makes one search request.",
		},
		{
			ID: "mastodon", Label: "Mastodon", Purpose: "Discussion and social feed",
			Offer: offer(CostFree, true,
				claims(false, "Set by each instance. Full-text search needs a token and an instance with search enabled"),
				nil, "https://docs.joinmastodon.org/methods/search/"),
			Fields: []Field{
				{Name: "instance_url", Path: "instance_url", Label: "Instance URL", Kind: KindURL, Required: true, Help: "For example https://infosec.exchange"},
				{Name: "access_token", Path: "access_token", Label: "Access token", Kind: KindSecret, Required: true, Help: keyHelp},
				social,
			},
			Interval: true, DailyCap: true, Lookback: true,
			EgressFrom: "instance_url", StateID: "mastodon",
			Test: "Makes one search request to the instance.",
		},
		{
			ID: "reddit", Label: "Reddit", Purpose: "Discussion",
			Offer: offer(CostLimited, false,
				claims(false, "About 100 requests/min per OAuth client", "New API keys may need Reddit's approval"),
				claims(false, "Commercial rates not published"),
				"https://www.reddit.com/wiki/api"),
			Fields: []Field{
				{Name: "client_id", Path: "client_id", Label: "Client ID", Kind: KindSecret, Required: true, Help: keyHelp},
				{Name: "client_secret", Path: "client_secret", Label: "Client secret", Kind: KindSecret, Required: true, Help: keyHelp},
				{Name: "user_agent", Path: "user_agent", Label: "User agent", Kind: KindText, Required: true, Help: "Reddit asks for a descriptive user agent."},
				{Name: "subreddits", Path: "subreddits", Label: "Subreddits", Kind: KindList, Help: "Without the r/ prefix."},
			},
			Interval: true, DailyCap: true, Lookback: true,
			Egress: []string{"www.reddit.com", "oauth.reddit.com"}, StateID: "reddit",
			Test: "Signs in and makes one search request.",
		},
		{
			ID: "hackernews", Label: "Hacker News", Purpose: "Discussion",
			Offer: offer(CostFree, true,
				join(claims(true, "No key; live 200"), claims(false, "Rate limit not published")),
				nil, "https://hn.algolia.com/api"),
			Fields:   []Field{},
			Interval: true, DailyCap: true, Lookback: true,
			Egress: []string{"hn.algolia.com"}, StateID: "hackernews",
			Test: "Makes one search request.",
		},
		{
			ID: "websearch", Label: "Web search", Purpose: "Discussion (the web section)",
			Offer: offer(CostPaid, false, nil, nil, "https://api-dashboard.search.brave.com/documentation/pricing"),
			Providers: []Provider{
				{ID: "brave", Label: "Brave", Egress: []string{"api.search.brave.com"}, Offer: offer(CostPaid, false,
					claims(false, "$5 of credit a month"), claims(false, "$5 per 1,000 searches"),
					"https://api-dashboard.search.brave.com/documentation/pricing")},
				{ID: "tavily", Label: "Tavily", Egress: []string{"api.tavily.com"}, Offer: offer(CostLimitedPaid, true,
					claims(true, "1,000 credits a month"),
					join(claims(true, "$0.008 per credit, pay as you go"), claims(false, "basic search = 1 credit")),
					"https://docs.tavily.com/documentation/api-credits")},
				{ID: "exa", Label: "Exa", Egress: []string{"api.exa.ai"}, Offer: offer(CostLimitedPaid, true,
					claims(true, "$10 of credits a month"), claims(true, "$7 per 1,000 searches (auto/fast)"),
					"https://exa.ai/pricing")},
				{ID: "serpapi", Label: "SerpAPI", Egress: []string{"serpapi.com"}, Offer: offer(CostLimitedPaid, false,
					claims(false, "250 searches a month"), claims(true, "From $25 a month for 1,000 searches"),
					"https://serpapi.com/pricing")},
			},
			Fields: []Field{
				{Name: "provider", Path: "provider", Label: "Provider", Kind: KindSelect, Required: true, Options: []string{"brave", "tavily", "exa", "serpapi"}, Help: "Only the chosen provider's fields are shown. Keys saved for the others are kept."},
				{Name: "brave_api_key", Path: "brave.api_key", Label: "Brave API key", Kind: KindSecret, Required: true, Provider: "brave", Help: keyHelp},
				{Name: "tavily_api_key", Path: "tavily.api_key", Label: "Tavily API key", Kind: KindSecret, Required: true, Provider: "tavily", Help: keyHelp},
				{Name: "tavily_search_depth", Path: "tavily.search_depth", Label: "Search depth", Kind: KindSelect, Provider: "tavily", Options: []string{"basic", "advanced"}, Help: "basic is 1 credit a search, advanced is 2."},
				{Name: "exa_api_key", Path: "exa.api_key", Label: "Exa API key", Kind: KindSecret, Required: true, Provider: "exa", Help: keyHelp},
				{Name: "serpapi_api_key", Path: "serpapi.api_key", Label: "SerpAPI API key", Kind: KindSecret, Required: true, Provider: "serpapi", Help: keyHelp},
			},
			Interval: true, DailyCap: true, Lookback: true, StateID: "websearch",
			Test: "Makes one search request to the chosen provider.",
		},
		{
			ID: "geolite2", Label: "GeoLite2", Purpose: "IP geolocation",
			Offer: offer(CostLimited, false,
				claims(false, "Free MaxMind account and license key"), nil,
				"https://dev.maxmind.com/geoip/geolite2-free-geolocation-data"),
			Fields: []Field{
				{Name: "account_id", Path: "account_id", Label: "Account ID", Kind: KindText, Required: true},
				{Name: "license_key", Path: "license_key", Label: "License key", Kind: KindSecret, Required: true, Help: keyHelp},
				{Name: "refresh", Path: "refresh", Label: "Refresh the database every", Kind: KindDuration, Min: 86400, Max: 90 * 86400, Help: "From 1d to 90d."},
			},
			Egress: []string{"download.maxmind.com"}, StateID: "geolite2",
			Test: "Checks the account with one request.",
		},
		{
			ID: "nvd", Label: "NVD API key", Purpose: "Higher NVD rate limit for the NVD source and CVE lookups",
			Offer: offer(CostLimited, false,
				claims(false, "5 requests per 30 s without a key, 50 with a free key"), nil,
				"https://nvd.nist.gov/developers/start-here"),
			Fields:   []Field{{Name: "api_key", Path: "api_key", Label: "API key", Kind: KindSecret, Required: true, Help: keyHelp}},
			Egress:   []string{"services.nvd.nist.gov"},
			StateID:  "enrichment-nvd",
			Test:     "Makes one request with the key.",
			Interval: false,
		},
		{
			ID: "github", Label: "GitHub token", Purpose: "Higher GitHub limit for the advisories source",
			Offer: offer(CostLimited, true,
				join(claims(true, "60 requests/hour without a token"), claims(false, "5,000/hour with a token")), nil,
				"https://docs.github.com/en/rest/using-the-rest-api/rate-limits-for-the-rest-api"),
			Fields:  []Field{{Name: "token", Path: "token", Label: "Token", Kind: KindSecret, Required: true, Help: "Read-only, no scopes needed. " + keyHelp}},
			Egress:  []string{"api.github.com"},
			StateID: "github",
			Test:    "Makes one request with the token.",
		},
	}
}

// All returns the definitions of every integration this build has, in order.
func All() []Definition {
	out := definitions()
	out = append(out, extraDefinitions()...)
	return out
}

// ByID returns the definition with the id.
func ByID(id string) (Definition, bool) {
	for _, d := range All() {
		if d.ID == id {
			return d, true
		}
	}
	return Definition{}, false
}

// Provider returns the definition's provider with the id.
func (d Definition) Provider(id string) (Provider, bool) {
	for _, p := range d.Providers {
		if p.ID == id {
			return p, true
		}
	}
	return Provider{}, false
}

// Field returns the field with the name.
func (d Definition) Field(name string) (Field, bool) {
	for _, f := range d.Fields {
		if f.Name == name {
			return f, true
		}
	}
	return Field{}, false
}
