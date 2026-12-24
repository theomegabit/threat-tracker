package config

// IOCTracker holds the settings of the IOC Tracker, the second main view. The
// tracked IOCs themselves live in the database, not here.
type IOCTracker struct {
	Enabled        bool         `yaml:"enabled" json:"enabled"`
	DefaultRecheck Duration     `yaml:"default_recheck" json:"default_recheck"`
	DefaultShare   bool         `yaml:"default_share" json:"default_share"`
	MaxTracked     int          `yaml:"max_tracked" json:"max_tracked" jsonschema:"minimum=0"`
	DNSOverHTTPS   DNSOverHTTPS `yaml:"dns_over_https" json:"dns_over_https"`
	Providers      IOCProviders `yaml:"providers" json:"providers"`
}

// DNSOverHTTPS configures the optional DNS-over-HTTPS resolver for passive DNS
// lookups.
type DNSOverHTTPS struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Resolver string `yaml:"resolver" json:"resolver"`
}

// IOCProviders holds the IOC lookup providers. Each is a placeholder and
// disabled by default.
type IOCProviders struct {
	ThreatFox        IOCProvider `yaml:"threatfox" json:"threatfox"`
	URLHaus          IOCProvider `yaml:"urlhaus" json:"urlhaus"`
	MalwareBazaar    IOCProvider `yaml:"malwarebazaar" json:"malwarebazaar"`
	OTX              IOCProvider `yaml:"otx" json:"otx"`
	GreyNoise        IOCProvider `yaml:"greynoise" json:"greynoise"`
	AbuseIPDB        IOCProvider `yaml:"abuseipdb" json:"abuseipdb"`
	ShodanInternetDB IOCProvider `yaml:"shodan_internetdb" json:"shodan_internetdb"`
	Shodan           IOCProvider `yaml:"shodan" json:"shodan"`
	VirusTotal       IOCProvider `yaml:"virustotal" json:"virustotal"`
	URLScan          IOCProvider `yaml:"urlscan" json:"urlscan"`
	CrtSh            IOCProvider `yaml:"crtsh" json:"crtsh"`
	RDAP             IOCProvider `yaml:"rdap" json:"rdap"`
	HIBP             IOCProvider `yaml:"hibp" json:"hibp"`
	Pulsedive        IOCProvider `yaml:"pulsedive" json:"pulsedive"`
	HybridAnalysis   IOCProvider `yaml:"hybrid_analysis" json:"hybrid_analysis"`

	// iocProvidersExtra holds providers that exist only in test builds
	// (ioc_extra_e2e.go); it is empty in a real build, where an unknown
	// provider key is refused like any other unknown key.
	iocProvidersExtra `yaml:",inline"` //nolint:unused // empty in a real build; the e2e build adds the mock (ioc_extra_e2e.go)
}

// IOCProvider is the shared shape of every IOC lookup provider. A provider
// uses only the fields that apply to it: abuse.ch providers set AuthKey, most
// others set APIKey, and a few set PerMinute.
type IOCProvider struct {
	Enabled   bool      `yaml:"enabled" json:"enabled"`
	AuthKey   SecretRef `yaml:"auth_key" json:"auth_key"`
	APIKey    SecretRef `yaml:"api_key" json:"api_key"`
	DailyCap  int       `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	PerMinute int       `yaml:"per_minute" json:"per_minute" jsonschema:"minimum=0"`
}
