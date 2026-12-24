package ioctrack

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/url"
	"strconv"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/extract"
)

var hashTypes = []string{extract.TypeMD5, extract.TypeSHA1, extract.TypeSHA256}

// ── AlienVault OTX ────────────────────────────────────────────────────────

type pulse struct {
	Name     string   `json:"name"`
	Tags     []string `json:"tags"`
	Created  string   `json:"created"`
	Modified string   `json:"modified"`
}

// OTX: an indicator it validates as whitelisted is benign; one that is in a
// pulse is suspicious (a pulse is a community report, not a verdict). OTX has
// no indicator endpoint for email addresses, so an address is searched for in
// pulse texts and stays unknown. The score is the number of pulses.
var otx = provider{
	id: "otx",
	types: []string{extract.TypeIPv4, extract.TypeIPv6, extract.TypeDomain, extract.TypeURL, extract.TypeMD5,
		extract.TypeSHA1, extract.TypeSHA256, extract.TypeSHA512, extract.TypeEmail},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		if ioc.Type == extract.TypeEmail {
			link := "https://otx.alienvault.com/browse/global/pulses?q=" + url.QueryEscape(ioc.Value)
			body, found, err := get(ctx, c, a, url.Values{"q": {ioc.Value}, "limit": {"10"}}, "search", "pulses")
			if err != nil || !found {
				return result(link, nil), err
			}
			var out struct {
				Count   *int    `json:"count"`
				Results []pulse `json:"results"`
			}
			if err := decode(body, &out); err != nil {
				return Result{}, err
			}
			if out.Count == nil {
				return Result{}, errAnswer
			}
			r := result(link, body)
			r.Score = num(float64(*out.Count))
			for _, p := range first(out.Results, 10) {
				r.Related = append(r.Related, p.Name)
				r.Tags = append(r.Tags, p.Tags...)
				seen(&r.FirstSeen, &r.LastSeen, date(p.Created), date(p.Modified))
			}
			return r, nil
		}
		section, linkType := "file", "file"
		switch ioc.Type {
		case extract.TypeIPv4:
			section, linkType = "IPv4", "ip"
		case extract.TypeIPv6:
			section, linkType = "IPv6", "ip"
		case extract.TypeDomain:
			section, linkType = "domain", "domain"
		case extract.TypeURL:
			section, linkType = "url", "url"
		}
		link := page("otx.alienvault.com", "indicator", linkType, ioc.Value)
		body, found, err := get(ctx, c, a, nil, "indicators", section, ioc.Value, "general")
		if err != nil || !found {
			return result(link, nil), err
		}
		var out struct {
			PulseInfo *struct {
				Count  int     `json:"count"`
				Pulses []pulse `json:"pulses"`
			} `json:"pulse_info"`
			Validation []struct {
				Source string `json:"source"`
			} `json:"validation"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		if out.PulseInfo == nil {
			return Result{}, errAnswer
		}
		r := result(link, body)
		switch {
		case len(out.Validation) > 0:
			r.Verdict = VerdictBenign
		case out.PulseInfo.Count > 0:
			r.Verdict = VerdictSuspicious
		}
		r.Score = num(float64(out.PulseInfo.Count))
		for _, p := range first(out.PulseInfo.Pulses, 20) {
			r.Related = append(r.Related, p.Name)
			r.Tags = append(r.Tags, p.Tags...)
			seen(&r.FirstSeen, &r.LastSeen, date(p.Created), date(p.Modified))
		}
		return r, nil
	},
}

// ── VirusTotal ────────────────────────────────────────────────────────────

// VirusTotal, existing reports only (nothing is submitted): 3 or more engines
// calling it malicious is malicious; 1 or 2, or any engine calling it
// suspicious, is suspicious; otherwise harmless votes make it benign and no
// vote leaves it unknown. The score is the number of malicious engines. A URL
// is named by its unpadded base64url.
var virusTotal = provider{
	id: "virustotal",
	types: append([]string{extract.TypeIPv4, extract.TypeIPv6, extract.TypeDomain, extract.TypeURL},
		hashTypes...),
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		collection, gui, id := "files", "file", ioc.Value
		switch ioc.Type {
		case extract.TypeIPv4, extract.TypeIPv6:
			collection, gui = "ip_addresses", "ip-address"
		case extract.TypeDomain:
			collection, gui = "domains", "domain"
		case extract.TypeURL:
			collection, gui, id = "urls", "url", base64.RawURLEncoding.EncodeToString([]byte(ioc.Value))
		}
		link := page("www.virustotal.com", "gui", gui, id)
		body, found, err := get(ctx, c, a, nil, collection, id)
		if err != nil || !found {
			return result(link, nil), err
		}
		var out struct {
			Data *struct {
				ID         string `json:"id"`
				Attributes struct {
					Stats *struct {
						Malicious  int `json:"malicious"`
						Suspicious int `json:"suspicious"`
						Harmless   int `json:"harmless"`
						Undetected int `json:"undetected"`
					} `json:"last_analysis_stats"`
					Tags   []string `json:"tags"`
					Threat *struct {
						Label string `json:"suggested_threat_label"`
					} `json:"popular_threat_classification"`
					DNS []struct {
						Type  string `json:"type"`
						Value string `json:"value"`
					} `json:"last_dns_records"`
					First int64 `json:"first_submission_date"`
					Last  int64 `json:"last_analysis_date"`
				} `json:"attributes"`
			} `json:"data"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		if out.Data == nil || out.Data.Attributes.Stats == nil {
			return Result{}, errAnswer
		}
		at, st := out.Data.Attributes, out.Data.Attributes.Stats
		if ioc.Type == extract.TypeURL && isHex(out.Data.ID, 64) {
			link = page("www.virustotal.com", "gui", "url", out.Data.ID)
		}
		r := result(link, body)
		switch {
		case st.Malicious >= 3:
			r.Verdict = VerdictMalicious
		case st.Malicious > 0 || st.Suspicious > 0:
			r.Verdict = VerdictSuspicious
		case st.Harmless > 0:
			r.Verdict = VerdictBenign
		}
		r.Score = num(float64(st.Malicious))
		r.Tags = append(r.Tags, at.Tags...)
		if at.Threat != nil {
			r.Tags = append(r.Tags, at.Threat.Label)
		}
		for _, d := range first(at.DNS, 50) {
			if d.Type == "A" || d.Type == "AAAA" {
				r.Related = append(r.Related, d.Value)
			}
		}
		r.FirstSeen, r.LastSeen = unix(at.First), unix(at.Last)
		return r, nil
	},
}

// ── urlscan.io ────────────────────────────────────────────────────────────

// quoted is s as a quoted term of an urlscan (Elasticsearch query string)
// search: only the quote and the backslash need escaping inside quotes.
func quoted(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// urlscan.io, search of existing scans only (nothing is ever submitted):
// malicious when a returned scan carries a malicious verdict, otherwise unknown
// (a search result is not a clean bill). The score is the number of scans
// found. A hash search matches SHA-256 only.
var urlScan = provider{
	id: "urlscan",
	types: []string{extract.TypeDomain, extract.TypeURL, extract.TypeIPv4, extract.TypeIPv6,
		extract.TypeSHA256},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		var q string
		switch ioc.Type {
		case extract.TypeDomain:
			q = "page.domain:" + quoted(ioc.Value)
		case extract.TypeURL:
			q = "page.url.keyword:" + quoted(ioc.Value) + " OR task.url.keyword:" + quoted(ioc.Value)
		case extract.TypeSHA256:
			q = "hash:" + quoted(ioc.Value)
		default:
			q = "ip:" + quoted(ioc.Value)
		}
		link := "https://urlscan.io/search/#" + url.PathEscape(q)
		// The documented path has no trailing slash.
		body, found, err := get(ctx, c, a, url.Values{"q": {q}, "size": {"20"}}, "search")
		if err != nil || !found {
			return result(link, nil), err
		}
		var out struct {
			Total   *int `json:"total"`
			Results []struct {
				ID   string `json:"_id"`
				Task struct {
					Time string   `json:"time"`
					Tags []string `json:"tags"`
				} `json:"task"`
				Page struct {
					Domain string `json:"domain"`
					IP     string `json:"ip"`
				} `json:"page"`
				Verdicts struct {
					Malicious bool `json:"malicious"`
					Overall   struct {
						Malicious bool `json:"malicious"`
					} `json:"overall"`
				} `json:"verdicts"`
			} `json:"results"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		if out.Total == nil {
			return Result{}, errAnswer
		}
		r := result(link, body)
		r.Score = num(float64(*out.Total))
		for _, x := range first(out.Results, 20) {
			if x.Verdicts.Malicious || x.Verdicts.Overall.Malicious {
				r.Verdict = VerdictMalicious
			}
			r.Tags = append(r.Tags, x.Task.Tags...)
			for _, rel := range []string{x.Page.Domain, x.Page.IP} {
				if rel != ioc.Value {
					r.Related = append(r.Related, rel)
				}
			}
			seen(&r.FirstSeen, &r.LastSeen, date(x.Task.Time))
		}
		return r, nil
	},
}

// ── crt.sh ────────────────────────────────────────────────────────────────

// crt.sh, certificate transparency: always unknown (a certificate is not a
// verdict). Related are the names on the certificates, the score the number of
// certificates.
var crtSh = provider{
	id:    "crtsh",
	types: []string{extract.TypeDomain},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		link := "https://crt.sh/?q=" + url.QueryEscape(ioc.Value)
		body, found, err := get(ctx, c, a, url.Values{"q": {ioc.Value}, "output": {"json"}, "deduplicate": {"Y"}})
		if err != nil || !found {
			return result(link, nil), err
		}
		var rows []struct {
			Common string `json:"common_name"`
			Names  string `json:"name_value"`
			Before string `json:"not_before"`
			Logged string `json:"entry_timestamp"`
		}
		if err := decode(body, &rows); err != nil {
			return Result{}, err
		}
		r := result(link, body)
		r.Score = num(float64(len(rows)))
		names := map[string]bool{}
		for _, row := range rows {
			seen(&r.FirstSeen, &r.LastSeen, date(row.Before), date(row.Logged))
			for _, n := range append(strings.Split(row.Names, "\n"), row.Common) {
				n = strings.TrimSpace(n)
				if n != "" && n != ioc.Value && !names[n] && len(names) < 50 {
					names[n] = true
					r.Related = append(r.Related, n)
				}
			}
		}
		return r, nil
	},
}

// ── Have I Been Pwned ─────────────────────────────────────────────────────

// HIBP: the breaches an address is in. Being in a breach is exposure, not a
// threat verdict, so the verdict stays unknown; the score is the number of
// breaches and the tags name them. 404 is "in none".
var hibp = provider{
	id:    "hibp",
	types: []string{extract.TypeEmail},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		link := page("haveibeenpwned.com", "account", ioc.Value)
		body, found, err := get(ctx, c, a, url.Values{"truncateResponse": {"false"}}, "breachedaccount", ioc.Value)
		if err != nil {
			return Result{}, err
		}
		if !found {
			r := result(link, nil)
			r.Score = num(0)
			return r, nil
		}
		var rows []struct {
			Name    string   `json:"Name"`
			Domain  string   `json:"Domain"`
			Date    string   `json:"BreachDate"`
			Classes []string `json:"DataClasses"`
		}
		if err := decode(body, &rows); err != nil {
			return Result{}, err
		}
		r := result(link, body)
		r.Score = num(float64(len(rows)))
		for _, row := range first(rows, 50) {
			if row.Name == "" {
				return Result{}, errAnswer
			}
			r.Tags = append(r.Tags, row.Name)
			r.Related = append(r.Related, row.Domain)
			seen(&r.FirstSeen, &r.LastSeen, date(row.Date))
		}
		return r, nil
	},
}

// ── Pulsedive ─────────────────────────────────────────────────────────────

// names reads a list of {"name": ...} objects.
type named []struct {
	Name string `json:"name"`
}

// Pulsedive: risk high or critical is malicious, medium suspicious; low, very
// low and unknown stay unknown.
var pulsedive = provider{
	id:    "pulsedive",
	types: []string{extract.TypeIPv4, extract.TypeIPv6, extract.TypeDomain, extract.TypeURL},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		const home = "https://pulsedive.com/explore/"
		body, found, err := get(ctx, c, a, url.Values{"indicator": {ioc.Value}}, "info.php")
		if err != nil || !found {
			return result(home, nil), err
		}
		var out struct {
			Error   string `json:"error"`
			IID     int64  `json:"iid"`
			Risk    string `json:"risk"`
			Threats named  `json:"threats"`
			Feeds   named  `json:"feeds"`
			Factors []struct {
				Description string `json:"description"`
			} `json:"riskfactors"`
			Added string `json:"stamp_added"`
			Seen  string `json:"stamp_seen"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		r := result(home, body)
		switch {
		case out.Error == "Indicator not found.":
			return r, nil
		case out.Error != "":
			return Result{}, errRefused
		case out.Risk == "" || out.IID <= 0:
			return Result{}, errAnswer
		}
		r.Link = "https://pulsedive.com/indicator/?iid=" + strconv.FormatInt(out.IID, 10)
		switch out.Risk {
		case "critical", "high":
			r.Verdict = VerdictMalicious
		case "medium":
			r.Verdict = VerdictSuspicious
		}
		r.Tags = append(r.Tags, "risk:"+out.Risk)
		for _, t := range first(out.Threats, 20) {
			r.Tags = append(r.Tags, t.Name)
		}
		for _, f := range first(out.Feeds, 20) {
			r.Related = append(r.Related, f.Name)
		}
		for _, f := range first(out.Factors, 10) {
			r.Tags = append(r.Tags, f.Description)
		}
		seen(&r.FirstSeen, &r.LastSeen, date(out.Added), date(out.Seen))
		return r, nil
	},
}

// ── Hybrid Analysis ───────────────────────────────────────────────────────

// Hybrid Analysis, hash search only (nothing is submitted): any report calling
// the file malicious makes it malicious, else any "suspicious" makes it
// suspicious, else "whitelisted" makes it benign. The score is the number of
// reports.
var hybridAnalysis = provider{
	id: "hybrid_analysis",
	types: []string{extract.TypeMD5, extract.TypeSHA1, extract.TypeSHA256,
		extract.TypeSHA512},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		const home = "https://hybrid-analysis.com/"
		body, found, err := get(ctx, c, a, url.Values{"hash": {ioc.Value}}, "search", "hash")
		if err != nil || !found {
			return result(home, nil), err
		}
		var out struct {
			SHA256s json.RawMessage `json:"sha256s"`
			Reports []struct {
				Verdict string `json:"verdict"`
				Env     string `json:"environment_description"`
			} `json:"reports"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		var hashes []string
		if out.SHA256s == nil || json.Unmarshal(out.SHA256s, &hashes) != nil {
			return Result{}, errAnswer
		}
		r := result(home, body)
		if len(hashes) > 0 && isHex(hashes[0], 64) {
			r.Link = page("hybrid-analysis.com", "sample", hashes[0])
		}
		votes := map[string]bool{}
		for _, rep := range first(out.Reports, 100) {
			votes[rep.Verdict] = true
			r.Tags = append(r.Tags, rep.Env)
		}
		switch {
		case votes["malicious"]:
			r.Verdict = VerdictMalicious
		case votes["suspicious"]:
			r.Verdict = VerdictSuspicious
		case votes["whitelisted"]:
			r.Verdict = VerdictBenign
		}
		r.Score = num(float64(len(out.Reports)))
		return r, nil
	},
}
