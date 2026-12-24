package ioctrack

import (
	"context"
	"net/url"
	"strconv"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/extract"
)

// ── GreyNoise Community ───────────────────────────────────────────────────

// GreyNoise: classification malicious is malicious; classification benign or a
// RIOT (known benign service) address is benign; other internet noise is
// suspicious. Its Community endpoint takes IPv4 only.
var greyNoise = provider{
	id:    "greynoise",
	types: []string{extract.TypeIPv4},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		link := page("viz.greynoise.io", "ip", ioc.Value)
		body, found, err := get(ctx, c, a, nil, ioc.Value)
		if err != nil || !found {
			return result(link, nil), err
		}
		var out struct {
			IP             string `json:"ip"`
			Noise          *bool  `json:"noise"`
			RIOT           *bool  `json:"riot"`
			Classification string `json:"classification"`
			Name           string `json:"name"`
			Link           string `json:"link"`
			LastSeen       string `json:"last_seen"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		if out.Noise == nil || out.RIOT == nil {
			return Result{}, errAnswer
		}
		r := result(pageLink(out.Link, "viz.greynoise.io", link), body)
		switch {
		case out.Classification == "malicious":
			r.Verdict = VerdictMalicious
		case out.Classification == "benign" || *out.RIOT:
			r.Verdict = VerdictBenign
		case *out.Noise:
			r.Verdict = VerdictSuspicious
		}
		if *out.Noise {
			r.Tags = append(r.Tags, "noise")
		}
		if *out.RIOT {
			r.Tags = append(r.Tags, "riot")
		}
		if out.Name != "unknown" {
			r.Tags = append(r.Tags, out.Name)
		}
		r.LastSeen = date(out.LastSeen)
		return r, nil
	},
}

// ── AbuseIPDB ─────────────────────────────────────────────────────────────

// AbuseIPDB, reports of the last 90 days: a whitelisted address is benign; a
// confidence score of 75 or more is malicious and 25 or more suspicious. The
// score is the confidence score.
var abuseIPDB = provider{
	id:    "abuseipdb",
	types: []string{extract.TypeIPv4, extract.TypeIPv6},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		link := page("www.abuseipdb.com", "check", ioc.Value)
		body, found, err := get(ctx, c, a, url.Values{"ipAddress": {ioc.Value}, "maxAgeInDays": {"90"}}, "check")
		if err != nil || !found {
			return result(link, nil), err
		}
		var out struct {
			Data *struct {
				Score       *int     `json:"abuseConfidenceScore"`
				Reports     int      `json:"totalReports"`
				Whitelisted bool     `json:"isWhitelisted"`
				Tor         bool     `json:"isTor"`
				Usage       string   `json:"usageType"`
				ISP         string   `json:"isp"`
				Domain      string   `json:"domain"`
				Hostnames   []string `json:"hostnames"`
				Last        string   `json:"lastReportedAt"`
			} `json:"data"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		d := out.Data
		if d == nil || d.Score == nil {
			return Result{}, errAnswer
		}
		r := result(link, body)
		switch {
		case d.Whitelisted:
			r.Verdict = VerdictBenign
		case *d.Score >= 75:
			r.Verdict = VerdictMalicious
		case *d.Score >= 25:
			r.Verdict = VerdictSuspicious
		}
		r.Score = num(float64(*d.Score))
		r.Tags = []string{d.Usage, d.ISP, "reports:" + strconv.Itoa(d.Reports)}
		if d.Tor {
			r.Tags = append(r.Tags, "tor")
		}
		r.Related = append([]string{d.Domain}, first(d.Hostnames, 50)...)
		r.LastSeen = date(d.Last)
		return r, nil
	},
}

// ── Shodan InternetDB and Shodan ──────────────────────────────────────────

// exposure is the verdict of a Shodan answer: its tags that say a host is
// malicious make it suspicious. Open ports and known CVEs describe exposure and
// are not a verdict.
func exposure(tags []string) string {
	for _, t := range tags {
		switch strings.ToLower(t) {
		case "compromised", "malware", "c2", "honeypot-attacker", "doublepulsar":
			return VerdictSuspicious
		}
	}
	return VerdictUnknown
}

func ports(in []int) []string {
	out := []string{}
	for _, p := range first(in, 20) {
		out = append(out, "port:"+strconv.Itoa(p))
	}
	return out
}

var shodanInternetDB = provider{
	id:    "shodan_internetdb",
	types: []string{extract.TypeIPv4, extract.TypeIPv6},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		link := page("www.shodan.io", "host", ioc.Value)
		body, found, err := get(ctx, c, a, nil, ioc.Value)
		if err != nil || !found {
			return result(link, nil), err
		}
		var out struct {
			IP        string   `json:"ip"`
			Ports     []int    `json:"ports"`
			Hostnames []string `json:"hostnames"`
			Tags      []string `json:"tags"`
			Vulns     []string `json:"vulns"`
			CPEs      []string `json:"cpes"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		if out.IP == "" {
			return Result{}, errAnswer
		}
		r := result(link, body)
		r.Verdict = exposure(out.Tags)
		r.Tags = append(append(append(r.Tags, out.Tags...), ports(out.Ports)...), first(out.Vulns, 20)...)
		r.Related = out.Hostnames
		return r, nil
	},
}

// Shodan: host information (minified) for an address, DNS records for a domain
// (the latter uses a query credit).
var shodan = provider{
	id:    "shodan",
	types: []string{extract.TypeIPv4, extract.TypeIPv6, extract.TypeDomain},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		if ioc.Type == extract.TypeDomain {
			link := page("www.shodan.io", "domain", ioc.Value)
			body, found, err := get(ctx, c, a, nil, "dns", "domain", ioc.Value)
			if err != nil || !found {
				return result(link, nil), err
			}
			var out struct {
				Domain string   `json:"domain"`
				Tags   []string `json:"tags"`
				Data   []struct {
					Sub   string `json:"subdomain"`
					Type  string `json:"type"`
					Value string `json:"value"`
					Last  string `json:"last_seen"`
				} `json:"data"`
			}
			if err := decode(body, &out); err != nil {
				return Result{}, err
			}
			if out.Domain == "" {
				return Result{}, errAnswer
			}
			r := result(link, body)
			r.Verdict, r.Tags = exposure(out.Tags), out.Tags
			for _, d := range first(out.Data, 200) {
				if d.Sub != "" && d.Sub != "*" {
					r.Related = append(r.Related, d.Sub+"."+out.Domain)
				}
				if d.Type == "A" || d.Type == "AAAA" {
					r.Related = append(r.Related, d.Value)
				}
				seen(&r.FirstSeen, &r.LastSeen, date(d.Last))
			}
			r.FirstSeen = nil // Shodan gives no first sighting, only the last
			return r, nil
		}
		link := page("www.shodan.io", "host", ioc.Value)
		body, found, err := get(ctx, c, a, url.Values{"minify": {"true"}}, "shodan", "host", ioc.Value)
		if err != nil || !found {
			return result(link, nil), err
		}
		var out struct {
			IP        *string  `json:"ip_str"`
			Ports     []int    `json:"ports"`
			Hostnames []string `json:"hostnames"`
			Domains   []string `json:"domains"`
			Tags      []string `json:"tags"`
			Vulns     []string `json:"vulns"`
			Org       string   `json:"org"`
			Updated   string   `json:"last_update"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		if out.IP == nil {
			return Result{}, errAnswer
		}
		r := result(link, body)
		r.Verdict = exposure(out.Tags)
		r.Tags = append(append(append(append(r.Tags, out.Org), out.Tags...), ports(out.Ports)...), first(out.Vulns, 20)...)
		r.Related = append(append(r.Related, out.Hostnames...), out.Domains...)
		r.LastSeen = date(out.Updated)
		return r, nil
	},
}
