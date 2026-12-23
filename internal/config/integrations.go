package config

// Integrations holds every non-LLM integration. Each is a placeholder and
// disabled by default; turning one on prompts for its fields.
type Integrations struct {
	Defaults   IntegrationDefaults   `yaml:"defaults" json:"defaults"`
	X          IntegrationX          `yaml:"x" json:"x"`
	Bluesky    IntegrationBluesky    `yaml:"bluesky" json:"bluesky"`
	Mastodon   IntegrationMastodon   `yaml:"mastodon" json:"mastodon"`
	Reddit     IntegrationReddit     `yaml:"reddit" json:"reddit"`
	HackerNews IntegrationHackerNews `yaml:"hackernews" json:"hackernews"`
	WebSearch  IntegrationWebSearch  `yaml:"websearch" json:"websearch"`
	GeoLite2   IntegrationGeoLite2   `yaml:"geolite2" json:"geolite2"`
	NVD        IntegrationNVD        `yaml:"nvd" json:"nvd"`
	GitHub     IntegrationGitHub     `yaml:"github" json:"github"`

	// integrationsExtra holds integrations that exist only in test builds
	// (extra_e2e.go); it is empty in a real build, where an unknown
	// integrations key is refused like any other unknown key.
	integrationsExtra `yaml:",inline"` //nolint:unused // empty in a real build; the e2e build adds the mock (integrations_extra_e2e.go)
}

// IntegrationDefaults holds the interval, daily cap and lookback window shared
// by the discussion integrations.
type IntegrationDefaults struct {
	Interval Duration `yaml:"interval" json:"interval"`
	DailyCap int      `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	Lookback Duration `yaml:"lookback" json:"lookback"`
}

// IntegrationX is the X (formerly Twitter) discussion integration.
type IntegrationX struct {
	Enabled       bool      `yaml:"enabled" json:"enabled"`
	BearerToken   SecretRef `yaml:"bearer_token" json:"bearer_token"`
	Interval      Duration  `yaml:"interval" json:"interval"`
	DailyCap      int       `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	Lookback      Duration  `yaml:"lookback" json:"lookback"`
	SocialQueries []string  `yaml:"social_queries" json:"social_queries"`
}

// IntegrationBluesky is the Bluesky discussion integration.
type IntegrationBluesky struct {
	Enabled       bool      `yaml:"enabled" json:"enabled"`
	Handle        string    `yaml:"handle" json:"handle"`
	AppPassword   SecretRef `yaml:"app_password" json:"app_password"`
	Interval      Duration  `yaml:"interval" json:"interval"`
	DailyCap      int       `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	Lookback      Duration  `yaml:"lookback" json:"lookback"`
	SocialQueries []string  `yaml:"social_queries" json:"social_queries"`
}

// IntegrationMastodon is the Mastodon discussion integration.
type IntegrationMastodon struct {
	Enabled       bool      `yaml:"enabled" json:"enabled"`
	InstanceURL   string    `yaml:"instance_url" json:"instance_url"`
	AccessToken   SecretRef `yaml:"access_token" json:"access_token"`
	Interval      Duration  `yaml:"interval" json:"interval"`
	DailyCap      int       `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	Lookback      Duration  `yaml:"lookback" json:"lookback"`
	SocialQueries []string  `yaml:"social_queries" json:"social_queries"`
}

// IntegrationReddit is the Reddit discussion integration.
type IntegrationReddit struct {
	Enabled      bool      `yaml:"enabled" json:"enabled"`
	ClientID     SecretRef `yaml:"client_id" json:"client_id"`
	ClientSecret SecretRef `yaml:"client_secret" json:"client_secret"`
	UserAgent    string    `yaml:"user_agent" json:"user_agent"`
	Subreddits   []string  `yaml:"subreddits" json:"subreddits"`
	Interval     Duration  `yaml:"interval" json:"interval"`
	DailyCap     int       `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	Lookback     Duration  `yaml:"lookback" json:"lookback"`
}

// IntegrationHackerNews is the Hacker News (Algolia) discussion integration.
type IntegrationHackerNews struct {
	Enabled  bool     `yaml:"enabled" json:"enabled"`
	Interval Duration `yaml:"interval" json:"interval"`
	DailyCap int      `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	Lookback Duration `yaml:"lookback" json:"lookback"`
}

// IntegrationWebSearch is the web-search integration. Exactly one of the
// sub-providers is used, chosen by Provider.
type IntegrationWebSearch struct {
	Enabled  bool             `yaml:"enabled" json:"enabled"`
	Provider string           `yaml:"provider" json:"provider" jsonschema:"enum=brave,enum=tavily,enum=exa,enum=serpapi"`
	Interval Duration         `yaml:"interval" json:"interval"`
	DailyCap int              `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	Lookback Duration         `yaml:"lookback" json:"lookback"`
	Brave    WebSearchBrave   `yaml:"brave" json:"brave"`
	Tavily   WebSearchTavily  `yaml:"tavily" json:"tavily"`
	Exa      WebSearchExa     `yaml:"exa" json:"exa"`
	SerpAPI  WebSearchSerpAPI `yaml:"serpapi" json:"serpapi"`
}

// WebSearchBrave holds the Brave search credentials.
type WebSearchBrave struct {
	APIKey SecretRef `yaml:"api_key" json:"api_key"`
}

// WebSearchTavily holds the Tavily search credentials.
type WebSearchTavily struct {
	APIKey      SecretRef `yaml:"api_key" json:"api_key"`
	SearchDepth string    `yaml:"search_depth" json:"search_depth" jsonschema:"enum=basic,enum=advanced"`
}

// WebSearchExa holds the Exa search credentials.
type WebSearchExa struct {
	APIKey SecretRef `yaml:"api_key" json:"api_key"`
}

// WebSearchSerpAPI holds the SerpAPI search credentials.
type WebSearchSerpAPI struct {
	APIKey SecretRef `yaml:"api_key" json:"api_key"`
}

// IntegrationGeoLite2 is the MaxMind GeoLite2 IP geolocation integration.
type IntegrationGeoLite2 struct {
	Enabled    bool      `yaml:"enabled" json:"enabled"`
	AccountID  string    `yaml:"account_id" json:"account_id"`
	LicenseKey SecretRef `yaml:"license_key" json:"license_key"`
	Refresh    Duration  `yaml:"refresh" json:"refresh"`
}

// IntegrationNVD holds an optional NVD API key for a higher rate limit.
type IntegrationNVD struct {
	Enabled bool      `yaml:"enabled" json:"enabled"`
	APIKey  SecretRef `yaml:"api_key" json:"api_key"`
}

// IntegrationGitHub holds an optional read-only GitHub token for a higher rate
// limit on the advisories source.
type IntegrationGitHub struct {
	Enabled bool      `yaml:"enabled" json:"enabled"`
	Token   SecretRef `yaml:"token" json:"token"`
}
