package ioctrack

import (
	"encoding/json"
	"maps"
	"net/url"
	"slices"
	"strings"
	"sync"

	"github.com/theomegabit/threat-tracker/internal/extract"
)

// Info is what a provider's settings card shows (design §10.1, §12.4).
type Info struct {
	ID    string `json:"id"`
	Label string `json:"label"`
	Gives string `json:"gives"`
	// Cost is "free", "limited", "limited_then_paid" or "paid".
	Cost    string `json:"cost"`
	Pricing string `json:"pricing_url"`
	Terms   string `json:"terms"`
	// Hosts are where the lookups go (what an egress allowlist needs).
	Hosts []string `json:"hosts"`
	// KeyField is "auth_key", "api_key" or "" (no key); KeyRequired is false for
	// an optional key.
	KeyField    string `json:"key_field"`
	KeyRequired bool   `json:"key_required"`
	// PerMinute says the provider has a per-minute limit setting.
	PerMinute bool `json:"has_per_minute"`
}

const abuseTerms = "abuse.ch fair use; one Auth-Key covers ThreatFox, URLhaus and MalwareBazaar. Commercial use may need a paid plan."

func hostOf(base string) string {
	u, err := url.Parse(base)
	if err != nil {
		return ""
	}
	return u.Hostname()
}

// rdapHosts is every host the embedded IANA bootstrap files send an https
// lookup to (what an egress allowlist needs), sorted.
var rdapHosts = sync.OnceValue(func() []string {
	hosts := map[string]bool{}
	for _, name := range []string{"dns.json", "ipv4.json", "ipv6.json", "asn.json"} {
		raw, err := rdapFiles.ReadFile("rdapdata/" + name)
		var b bootstrap
		if err != nil || json.Unmarshal(raw, &b) != nil {
			continue
		}
		for _, s := range b.Services {
			for _, u := range s[1] {
				if strings.HasPrefix(u, "https://") && hostOf(u) != "" {
					hosts[hostOf(u)] = true
				}
			}
		}
	}
	return slices.Sorted(maps.Keys(hosts))
})

// Infos describes the lookup providers in design order.
func Infos() []Info {
	mk := func(id, label, gives, cost, pricing, terms, base, key string) Info {
		return Info{ID: id, Label: label, Gives: gives, Cost: cost, Pricing: pricing, Terms: terms,
			Hosts: []string{hostOf(base)}, KeyField: key, KeyRequired: KeyRequired(id),
			PerMinute: id == "virustotal" || id == "hibp"}
	}
	out := []Info{
		mk("threatfox", "abuse.ch ThreatFox", "Malware family, tags, first and last seen", "limited", "https://auth.abuse.ch/", abuseTerms, threatFoxBase, "auth_key"),
		mk("urlhaus", "abuse.ch URLhaus", "Malware-distribution URLs and their status", "limited", "https://auth.abuse.ch/", abuseTerms, urlhausBase, "auth_key"),
		mk("malwarebazaar", "abuse.ch MalwareBazaar", "Sample metadata, signature, tags (no downloads)", "limited", "https://auth.abuse.ch/", abuseTerms, malwareBazaarBase, "auth_key"),
		mk("otx", "AlienVault OTX", "Pulses and related indicators", "limited", "https://otx.alienvault.com/api", "The key is optional; without one the limits are lower.", otxBase, "api_key"),
		mk("greynoise", "GreyNoise Community", "Scanner noise and benign-service classification (IPv4)", "limited", "https://www.greynoise.io/pricing", "About 50 searches a week on the free tier.", greyNoiseBase, "api_key"),
		mk("abuseipdb", "AbuseIPDB", "Abuse confidence score, reports, ISP, usage type", "limited_then_paid", "https://www.abuseipdb.com/pricing", "1,000 checks a day free.", abuseIPDBBase, "api_key"),
		mk("shodan_internetdb", "Shodan InternetDB", "Open ports, hostnames, CPEs, tags, known CVEs", "free", "https://internetdb.shodan.io/", "Non-commercial use only.", shodanInternetDBBase, ""),
		mk("shodan", "Shodan API", "Host information and DNS records", "limited_then_paid", "https://account.shodan.io/billing", "A domain lookup uses a query credit.", shodanBase, "api_key"),
		mk("virustotal", "VirusTotal", "Engine verdict counts (existing reports only)", "limited", "https://docs.virustotal.com/reference/public-vs-premium-api", "Public API: non-commercial use only; 500 a day, 4 a minute. VirusTotal adds queried indicators to its dataset.", virusTotalBase, "api_key"),
		mk("urlscan", "urlscan.io", "Search of existing scans and verdicts (never submits)", "limited_then_paid", "https://urlscan.io/pricing/", "The key is optional; search only.", urlscanBase, "api_key"),
		mk("crtsh", "crt.sh", "Certificates and subdomains from CT logs", "free", "https://crt.sh/", "No published limits; be gentle.", crtshBase, ""),
		{ID: "rdap", Label: "RDAP", Gives: "Registrar, dates, network owner", Cost: "limited", Pricing: "https://about.rdap.org/", Terms: "Registries rate-limit queries.", Hosts: rdapHosts()},
		mk("hibp", "Have I Been Pwned", "Breaches an email address appears in", "paid", "https://haveibeenpwned.com/Subscription", "Core plan: 10 requests a minute.", hibpBase, "api_key"),
		mk("pulsedive", "Pulsedive", "Risk, threats, feeds", "limited_then_paid", "https://pulsedive.com/pricing", "The key is optional.", pulsediveBase, "api_key"),
		mk("hybrid_analysis", "Hybrid Analysis", "Sandbox reports already on file (no submission)", "limited", "https://www.hybrid-analysis.com/docs/api/v2", "Free accounts get a restricted key until vetted.", hybridAnalysisBase, "api_key"),
	}
	return out
}

func realProviders() []LookupProvider {
	return []LookupProvider{threatFox, urlHaus, malwareBazaar, otx, greyNoise, abuseIPDB, shodanInternetDB, shodan,
		virusTotal, urlScan, crtSh, rdap, hibp, pulsedive, hybridAnalysis}
}

// testIndicator is the fixed public indicator the Test button looks up: the
// same one every time, so a test never tells a provider anything about the
// user's indicators.
func testIndicator(id string) IOC {
	switch id {
	case "malwarebazaar", "hybrid_analysis":
		// The SHA-256 of the EICAR anti-malware test file.
		return IOC{Type: extract.TypeSHA256, Value: "275a021bbfb6489e54d471899f7db9d1" + "663fc695ec2fe2a2c4538aabf651fd0f"}
	case "hibp":
		// The address HIBP publishes for integration tests.
		return IOC{Type: extract.TypeEmail, Value: "account-exists@hibp-integration-tests.com"}
	case "crtsh", "rdap", "urlhaus", "urlscan":
		return IOC{Type: extract.TypeDomain, Value: "example.com"}
	}
	return IOC{Type: extract.TypeIPv4, Value: "8.8.8.8"}
}
