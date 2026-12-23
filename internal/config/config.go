// Package config defines the ThreatTracker configuration file: its types,
// parsing, defaults, validation and JSON Schema generation.
package config

import (
	"bytes"
	"errors"
	"io"

	"gopkg.in/yaml.v3"
)

// Config is the root of the ThreatTracker configuration file. Every field maps
// to a key in config/threattracker.yaml; see Appendix A of the design.
type Config struct {
	Version      int          `yaml:"version" json:"version" jsonschema:"description=Configuration file version,default=1"`
	Server       Server       `yaml:"server" json:"server" jsonschema:"description=HTTPS listener address port hostname and TLS"`
	Auth         Auth         `yaml:"auth" json:"auth" jsonschema:"description=Sign-in policy (accounts live in the database)"`
	Secrets      Secrets      `yaml:"secrets" json:"secrets" jsonschema:"description=Where secret values live and how they are sealed"`
	Network      Network      `yaml:"network" json:"network" jsonschema:"description=Egress allowlist"`
	Retention    Retention    `yaml:"retention" json:"retention" jsonschema:"description=How long collected data is kept"`
	Extraction   Extraction   `yaml:"extraction" json:"extraction" jsonschema:"description=Extraction of CVEs techniques actors and IOCs"`
	Enrichment   Enrichment   `yaml:"enrichment" json:"enrichment" jsonschema:"description=CVE enrichment from NVD EPSS and CISA KEV (each disabled by default)"`
	Grouping     Grouping     `yaml:"grouping" json:"grouping" jsonschema:"description=How items are grouped in the list views"`
	Appearance   Appearance   `yaml:"appearance" json:"appearance" jsonschema:"description=UI theme"`
	Watchlist    Watchlist    `yaml:"watchlist" json:"watchlist" jsonschema:"description=Keywords vendors products CVEs and actors to flag"`
	Sources      []Source     `yaml:"sources" json:"sources" jsonschema:"description=Feeds and APIs the worker polls"`
	Integrations Integrations `yaml:"integrations" json:"integrations" jsonschema:"description=Non-LLM integrations (each disabled by default)"`
	IOCTracker   IOCTracker   `yaml:"ioc_tracker" json:"ioc_tracker" jsonschema:"description=IOC Tracker settings (tracked IOCs live in the database)"`
	LLM          LLM          `yaml:"llm" json:"llm" jsonschema:"description=AI/LLM providers and features"`
	Dashboards   []Dashboard  `yaml:"dashboards" json:"dashboards" jsonschema:"description=Dashboard tabs and widgets"`
}

// currentVersion is the only accepted configuration file version.
const currentVersion = 1

// Default returns a Config with every default from Appendix A. Secret
// references start empty, and the example lists in Appendix A (sources,
// dashboards, the egress allowlist domains, watchlist entries, social queries
// and subreddits) start empty too: those are examples, not defaults.
func Default() *Config {
	return &Config{
		Version: currentVersion,
		Server: Server{
			BindAddr: "127.0.0.1",
			Port:     8443,
			Hostname: "localhost",
			TLS: TLS{
				Mode:     "self-signed",
				CertFile: "/certs/tls.crt",
				KeyFile:  "/certs/tls.key",
			},
			LogLevel: "info",
		},
		Auth: Auth{
			DefaultMode:        "password+passkey",
			PasswordMinLength:  12,
			SessionIdleTimeout: 30 * minute,
			SessionMaxAge:      12 * hour,
			Lockout: Lockout{
				MaxAttempts: 5,
				BaseDelay:   30 * second,
			},
		},
		Secrets: Secrets{
			Provider: "keychain",
			OnePassword: OnePassword{
				Vault: "ThreatTracker",
			},
			Keychain: Keychain{
				ServicePrefix: "threattracker",
			},
			CacheTTL: 5 * minute,
		},
		Network: Network{},
		Retention: Retention{
			Items:             1 * year,
			KeepWatchlistHits: true,
			AuditLog:          2 * year,
		},
		Enrichment: Enrichment{
			NVD:  EnrichmentNVD{DailyCap: 500, TTL: 7 * day},
			EPSS: EnrichmentFeed{Interval: 1 * day},
			KEV:  EnrichmentFeed{Interval: 1 * day},
		},
		Grouping: Grouping{
			Mode:            "cve+title",
			TitleSimilarity: 0.6,
			Window:          72 * hour,
		},
		Appearance: Appearance{Theme: "auto"},
		Integrations: Integrations{
			Defaults: IntegrationDefaults{
				Interval: 1 * hour,
				DailyCap: 500,
				Lookback: 7 * day,
			},
			X: IntegrationX{
				Interval: 1 * hour,
				DailyCap: 300,
				Lookback: 7 * day,
			},
			Bluesky: IntegrationBluesky{
				Interval: 30 * minute,
				DailyCap: 1000,
				Lookback: 7 * day,
			},
			Mastodon: IntegrationMastodon{
				InstanceURL: "https://infosec.exchange",
				Interval:    30 * minute,
				DailyCap:    1000,
				Lookback:    7 * day,
			},
			Reddit: IntegrationReddit{
				UserAgent: "threattracker/1.0 (personal use)",
				Interval:  1 * hour,
				DailyCap:  1000,
				Lookback:  7 * day,
			},
			HackerNews: IntegrationHackerNews{
				Interval: 1 * hour,
				DailyCap: 1000,
				Lookback: 7 * day,
			},
			WebSearch: IntegrationWebSearch{
				Provider: "brave",
				Interval: 6 * hour,
				DailyCap: 100,
				Lookback: 7 * day,
				Tavily:   WebSearchTavily{SearchDepth: "basic"},
			},
			GeoLite2: IntegrationGeoLite2{
				Refresh: 7 * day,
			},
		},
		IOCTracker: IOCTracker{
			Enabled:        true,
			DefaultRecheck: 24 * hour,
			DefaultShare:   false,
			MaxTracked:     5000,
			DNSOverHTTPS: DNSOverHTTPS{
				Resolver: "https://cloudflare-dns.com/dns-query",
			},
			Providers: IOCProviders{
				ThreatFox:        IOCProvider{DailyCap: 500},
				URLHaus:          IOCProvider{DailyCap: 500},
				MalwareBazaar:    IOCProvider{DailyCap: 500},
				OTX:              IOCProvider{DailyCap: 500},
				GreyNoise:        IOCProvider{DailyCap: 7},
				AbuseIPDB:        IOCProvider{DailyCap: 900},
				ShodanInternetDB: IOCProvider{DailyCap: 500},
				Shodan:           IOCProvider{DailyCap: 50},
				VirusTotal:       IOCProvider{DailyCap: 450, PerMinute: 4},
				URLScan:          IOCProvider{DailyCap: 200},
				CrtSh:            IOCProvider{DailyCap: 200},
				RDAP:             IOCProvider{DailyCap: 500},
				HIBP:             IOCProvider{DailyCap: 500, PerMinute: 10},
				Pulsedive:        IOCProvider{DailyCap: 200},
				HybridAnalysis:   IOCProvider{DailyCap: 100},
			},
		},
		LLM: LLM{
			Providers: LLMProviders{
				Anthropic: LLMProvider{
					Model:              "claude-haiku-5-5",
					MaxOutputTokens:    1024,
					Timeout:            60 * second,
					MonthlyTokenBudget: 20000000,
					PricePerMTok:       PricePerMTok{Input: 0.10, Output: 0.50},
				},
				OpenAI: LLMProviderOpenAI{
					Model:              "gpt-5-nano",
					MaxOutputTokens:    1024,
					Timeout:            60 * second,
					MonthlyTokenBudget: 20000000,
					PricePerMTok:       PricePerMTok{Input: 0.05, Output: 0.40},
				},
				XAI: LLMProvider{
					Model:              "grok-4.3",
					MaxOutputTokens:    1024,
					Timeout:            60 * second,
					MonthlyTokenBudget: 20000000,
					PricePerMTok:       PricePerMTok{Input: 1.25, Output: 2.50},
				},
				Gemini: LLMProvider{
					Model:              "gemini-2.5-flash-lite",
					MaxOutputTokens:    1024,
					Timeout:            60 * second,
					MonthlyTokenBudget: 20000000,
					PricePerMTok:       PricePerMTok{Input: 0.10, Output: 0.40},
				},
				Compatible: LLMProviderCompatible{
					DisplayName:        "Local Ollama",
					BaseURL:            "http://host.docker.internal:11434/v1",
					Model:              "llama3.1:8b",
					MaxOutputTokens:    1024,
					Timeout:            120 * second,
					MonthlyTokenBudget: 0,
					PricePerMTok:       PricePerMTok{Input: 0, Output: 0},
				},
			},
			Features: LLMFeatures{
				Summaries: LLMFeatureSummaries{
					Provider:   "anthropic",
					Groups:     "min-sources",
					MinSources: 2,
					DailyCap:   200,
				},
				ExtractionReview: LLMFeature{
					Provider: "anthropic",
					DailyCap: 200,
				},
				Tagging: LLMFeature{
					Provider: "anthropic",
					DailyCap: 200,
				},
			},
		},
	}
}

// Parse decodes a configuration file. It rejects unknown keys so a typo can
// never silently drop a setting, then fills in defaults for anything left
// unset. An empty or comment-only file parses as the full default.
func Parse(data []byte) (*Config, error) {
	cfg := Default()
	dec := yaml.NewDecoder(bytes.NewReader(data))
	dec.KnownFields(true)
	if err := dec.Decode(cfg); err != nil {
		if err == io.EOF {
			return cfg, nil
		}
		return nil, err
	}
	if err := noSecondDocument(dec); err != nil {
		return nil, err
	}
	return cfg, nil
}

// errMultiDoc refuses a file with more than one YAML document. Only the first
// is decoded, validated and masked, and an edit re-encodes only the first, so a
// second one (after ---) would hold text nothing checks, or be dropped silently.
var errMultiDoc = errors.New("the file must hold a single YAML document: remove everything from the second --- on")

func noSecondDocument(dec *yaml.Decoder) error {
	var extra yaml.Node
	if err := dec.Decode(&extra); err != io.EOF {
		if err != nil {
			return err
		}
		return errMultiDoc
	}
	return nil
}

// unmarshalOne is yaml.Unmarshal into a node tree for the file editors, but it
// refuses a second document (errMultiDoc) instead of ignoring it.
func unmarshalOne(raw []byte, doc *yaml.Node) error {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	if err := dec.Decode(doc); err != nil {
		if err == io.EOF {
			return nil
		}
		return err
	}
	return noSecondDocument(dec)
}

// RestartRequired returns the YAML paths of settings whose change needs a
// restart: server.* and secrets.provider. Everything else applies live.
func RestartRequired(prev, next *Config) []string {
	var paths []string
	if prev.Server.BindAddr != next.Server.BindAddr {
		paths = append(paths, "server.bind_addr")
	}
	if prev.Server.Port != next.Server.Port {
		paths = append(paths, "server.port")
	}
	if prev.Server.Hostname != next.Server.Hostname {
		paths = append(paths, "server.hostname")
	}
	if prev.Server.TLS.Mode != next.Server.TLS.Mode {
		paths = append(paths, "server.tls.mode")
	}
	if prev.Server.TLS.CertFile != next.Server.TLS.CertFile {
		paths = append(paths, "server.tls.cert_file")
	}
	if prev.Server.TLS.KeyFile != next.Server.TLS.KeyFile {
		paths = append(paths, "server.tls.key_file")
	}
	if prev.Server.LogLevel != next.Server.LogLevel {
		paths = append(paths, "server.log_level")
	}
	if prev.Secrets.Provider != next.Secrets.Provider {
		paths = append(paths, "secrets.provider")
	}
	return paths
}
