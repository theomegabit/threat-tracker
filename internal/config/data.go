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
