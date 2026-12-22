package config

// Retention controls how long collected data is kept before a nightly job
// deletes it.
type Retention struct {
	Items             Duration `yaml:"items" json:"items" jsonschema:"description=How long collected data is kept,default=1y"`
	KeepWatchlistHits bool     `yaml:"keep_watchlist_hits" json:"keep_watchlist_hits" jsonschema:"description=Keep watchlist hits past retention,default=true"`
	AuditLog          Duration `yaml:"audit_log" json:"audit_log" jsonschema:"description=How long the audit log is kept,default=2y"`
}

// Grouping controls how items are grouped in the list views.
type Grouping struct {
	Mode            string   `yaml:"mode" json:"mode" jsonschema:"enum=cve+title,enum=actor,enum=none"`
	TitleSimilarity float64  `yaml:"title_similarity" json:"title_similarity" jsonschema:"minimum=0.3,maximum=0.95"`
	Window          Duration `yaml:"window" json:"window"`
}

// Appearance is the UI theme.
type Appearance struct {
	Theme string `yaml:"theme" json:"theme" jsonschema:"enum=light,enum=dark,enum=auto"`
}

// Watchlist lists the keywords, vendors, products, CVEs and actors the user
// wants flagged.
type Watchlist struct {
	Keywords []string `yaml:"keywords" json:"keywords"`
	Vendors  []string `yaml:"vendors" json:"vendors"`
	Products []string `yaml:"products" json:"products"`
	CVEs     []string `yaml:"cves" json:"cves"`
	Actors   []string `yaml:"actors" json:"actors"`
}

// Extraction configures what is pulled out of items (design §6).
type Extraction struct {
	BenignDomains []string `yaml:"benign_domains" json:"benign_domains" jsonschema:"description=Extra domains (and their subdomains) that are never extracted as indicators"`
}

// Enrichment configures the vulnerability lookups the worker makes for the CVEs
// it has extracted (design §6.1). Every lookup is off by default: nothing calls
// out until it is turned on. The optional NVD API key lives in
// integrations.nvd.api_key and is sent only to the official NVD host.
type Enrichment struct {
	NVD  EnrichmentNVD  `yaml:"nvd" json:"nvd" jsonschema:"description=CVSS/CWE/vendor/product from the NVD per CVE (cached)"`
	EPSS EnrichmentFeed `yaml:"epss" json:"epss" jsonschema:"description=EPSS score and percentile from FIRST (batched)"`
	KEV  EnrichmentFeed `yaml:"kev" json:"kev" jsonschema:"description=Known Exploited Vulnerabilities flag from the CISA catalog"`
}

// EnrichmentNVD is the per-CVE NVD lookup. The request rate follows the NVD
// limits (5 per 30 s without an API key, 50 with one); DailyCap bounds the
// calls in a day on top of that.
type EnrichmentNVD struct {
	Enabled  bool     `yaml:"enabled" json:"enabled"`
	DailyCap int      `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=1,maximum=20000,description=Most NVD requests in one UTC day"`
	TTL      Duration `yaml:"ttl" json:"ttl" jsonschema:"description=How long a looked-up CVE is kept before it is asked about again (1h to 365d)"`
}

// EnrichmentFeed is a whole-feed refresh (EPSS or the KEV catalog).
type EnrichmentFeed struct {
	Enabled  bool     `yaml:"enabled" json:"enabled"`
	Interval Duration `yaml:"interval" json:"interval" jsonschema:"description=How often the feed is fetched (1h to 30d)"`
}
