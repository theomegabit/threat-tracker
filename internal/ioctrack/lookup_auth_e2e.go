//go:build e2e

package ioctrack

import (
	"os"
	"strings"
)

// In the end-to-end build every lookup provider is a host of the suite's
// fixture (reached only through the egress proxy, plain http). A real build
// never changes these.
func init() {
	threatFoxBase = "http://threatfox.test/api/v1/"
	urlhausBase = "http://urlhaus.test/v1/"
	malwareBazaarBase = "http://bazaar.test/api/v1/"
	otxBase = "http://otx.test/api/v1/"
	greyNoiseBase = "http://greynoise.test/v3/community/"
	abuseIPDBBase = "http://abuseipdb.test/api/v2/"
	shodanInternetDBBase = "http://internetdb.test/"
	shodanBase = "http://shodan.test/"
	virusTotalBase = "http://virustotal.test/api/v3/"
	urlscanBase = "http://urlscan.test/api/v1/"
	crtshBase = "http://crtsh.test/"
	hibpBase = "http://hibp.test/api/v3/"
	pulsediveBase = "http://pulsedive.test/api/"
	hybridAnalysisBase = "http://hybrid.test/api/v2/"

	// RDAP keeps its https-only server selection; the fixture stands in for
	// the chosen servers over plain http. TT_E2E_RDAP_BOOTSTRAP names the
	// fixture's bootstrap entries: "rdap.test" serves .com, addresses and AS
	// numbers, and .net is listed with an http server only.
	rdapData = func(name string) ([]byte, error) {
		if os.Getenv("TT_E2E_RDAP_BOOTSTRAP") == "real" {
			return rdapFiles.ReadFile("rdapdata/" + name)
		}
		entry := map[string]string{"dns.json": `"com"`, "ipv4.json": `"0.0.0.0/0"`, "ipv6.json": `"::/0"`,
			"asn.json": `"1-4294967295"`}[name]
		out := `{"services":[[[` + entry + `],["https://rdap.test/"]]`
		if name == "dns.json" {
			out += `,[["net"],["http://plain.test/"]]`
		}
		return []byte(out + `]}`), nil
	}
	rdapWire = func(u string) string { return strings.Replace(u, "https://rdap.test/", "http://rdap.test/", 1) }
}
