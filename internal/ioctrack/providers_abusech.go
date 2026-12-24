package ioctrack

import (
	"context"
	"encoding/json"
	"net/url"
	"strconv"

	"github.com/theomegabit/threat-tracker/internal/egress"
	"github.com/theomegabit/threat-tracker/internal/extract"
)

// The three abuse.ch services (one Auth-Key). Their APIs are POSTs; "nothing
// known" is a query_status, not an HTTP error.

func postJSON(ctx context.Context, c *Call, a Auth, v any, segments ...string) ([]byte, bool, error) {
	u, err := a.URL(nil, segments...)
	if err != nil {
		return nil, false, err
	}
	b, err := json.Marshal(v)
	if err != nil {
		return nil, false, errAnswer
	}
	return ask(ctx, c, a, u, &egress.Post{ContentType: "application/json", Body: b})
}

func postForm(ctx context.Context, c *Call, a Auth, v url.Values, segments ...string) ([]byte, bool, error) {
	u, err := a.URL(nil, segments...)
	if err != nil {
		return nil, false, err
	}
	return ask(ctx, c, a, u, &egress.Post{ContentType: "application/x-www-form-urlencoded", Body: []byte(v.Encode())})
}

// ── ThreatFox ─────────────────────────────────────────────────────────────

// ThreatFox: a listed indicator is malicious, or suspicious when no entry has a
// confidence of 50 or more; the score is the highest confidence.
var threatFox = provider{
	id: "threatfox",
	types: []string{extract.TypeIPv4, extract.TypeIPv6, extract.TypeDomain, extract.TypeURL,
		extract.TypeMD5, extract.TypeSHA256},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		var q map[string]any
		if ioc.Type == extract.TypeMD5 || ioc.Type == extract.TypeSHA256 {
			q = map[string]any{"query": "search_hash", "hash": ioc.Value}
		} else {
			q = map[string]any{"query": "search_ioc", "search_term": ioc.Value, "exact_match": true}
		}
		body, found, err := postJSON(ctx, c, a, q)
		if err != nil || !found {
			return result("https://threatfox.abuse.ch/browse/", nil), err
		}
		var out struct {
			Status string          `json:"query_status"`
			Data   json.RawMessage `json:"data"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		r := result("https://threatfox.abuse.ch/browse/", body)
		switch out.Status {
		case "no_result":
			return r, nil
		case "ok":
		case "":
			return Result{}, errAnswer
		default:
			return Result{}, errRefused
		}
		var rows []struct {
			ID         string   `json:"id"`
			IOC        string   `json:"ioc"`
			Threat     string   `json:"threat_type"`
			Malware    string   `json:"malware_printable"`
			Confidence int      `json:"confidence_level"`
			First      string   `json:"first_seen"`
			Last       string   `json:"last_seen"`
			Tags       []string `json:"tags"`
		}
		if err := decode(out.Data, &rows); err != nil || len(rows) == 0 {
			return Result{}, errAnswer
		}
		best := 0
		for _, row := range first(rows, 100) {
			best = max(best, row.Confidence)
			r.Tags = append(append(r.Tags, row.Malware, row.Threat), row.Tags...)
			if row.IOC != ioc.Value {
				r.Related = append(r.Related, row.IOC)
			}
			seen(&r.FirstSeen, &r.LastSeen, date(row.First), date(row.Last))
		}
		r.Verdict = VerdictSuspicious
		if best >= 50 {
			r.Verdict = VerdictMalicious
		}
		r.Score = num(float64(best))
		if _, err := strconv.ParseUint(rows[0].ID, 10, 63); err == nil {
			r.Link = page("threatfox.abuse.ch", "ioc", rows[0].ID) + "/"
		}
		return r, nil
	},
}

// ── URLhaus ───────────────────────────────────────────────────────────────

// URLhaus: a listed URL is malicious; a listed host is malicious while one of
// its URLs is online and suspicious when all are offline. A URL is asked about
// at /url/, a domain or address at /host/.
var urlHaus = provider{
	id:    "urlhaus",
	types: []string{extract.TypeURL, extract.TypeDomain, extract.TypeIPv4},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		const home = "https://urlhaus.abuse.ch/browse/"
		key, segment := "host", "host"
		if ioc.Type == extract.TypeURL {
			key, segment = "url", "url"
		}
		// The documented paths end in a slash.
		body, found, err := postFormSlash(ctx, c, a, url.Values{key: {ioc.Value}}, segment)
		if err != nil || !found {
			return result(home, nil), err
		}
		type payload struct {
			Signature string `json:"signature"`
			SHA256    string `json:"response_sha256"`
		}
		var out struct {
			Status     string    `json:"query_status"`
			Reference  string    `json:"urlhaus_reference"`
			URLStatus  string    `json:"url_status"`
			Threat     string    `json:"threat"`
			Added      string    `json:"date_added"`
			LastOnline string    `json:"last_online"`
			Tags       []string  `json:"tags"`
			Payloads   []payload `json:"payloads"`
			FirstSeen  string    `json:"firstseen"`
			URLs       []struct {
				URL    string   `json:"url"`
				Status string   `json:"url_status"`
				Threat string   `json:"threat"`
				Added  string   `json:"date_added"`
				Tags   []string `json:"tags"`
			} `json:"urls"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		r := result(home, body)
		switch out.Status {
		case "no_results":
			return r, nil
		case "ok":
		case "":
			return Result{}, errAnswer
		default:
			return Result{}, errRefused
		}
		r.Link = pageLink(out.Reference, "urlhaus.abuse.ch", home)
		if ioc.Type == extract.TypeURL {
			r.Verdict = VerdictMalicious
			r.Tags = append(append(r.Tags, out.Threat, out.URLStatus), out.Tags...)
			for _, p := range first(out.Payloads, 50) {
				r.Tags = append(r.Tags, p.Signature)
				r.Related = append(r.Related, p.SHA256)
			}
			seen(&r.FirstSeen, &r.LastSeen, date(out.Added), date(out.LastOnline))
			return r, nil
		}
		r.Verdict = VerdictSuspicious
		for _, u := range first(out.URLs, 200) {
			if u.Status == "online" {
				r.Verdict = VerdictMalicious
			}
			r.Tags = append(append(r.Tags, u.Threat), u.Tags...)
			r.Related = append(r.Related, u.URL)
			seen(&r.FirstSeen, &r.LastSeen, date(u.Added))
		}
		seen(&r.FirstSeen, &r.LastSeen, date(out.FirstSeen))
		r.Score = num(float64(len(out.URLs)))
		return r, nil
	},
}

// postFormSlash is postForm to a path that ends in a slash.
func postFormSlash(ctx context.Context, c *Call, a Auth, v url.Values, segment string) ([]byte, bool, error) {
	u, err := a.URL(nil, segment)
	if err != nil {
		return nil, false, err
	}
	return ask(ctx, c, a, u+"/", &egress.Post{ContentType: "application/x-www-form-urlencoded", Body: []byte(v.Encode())})
}

// ── MalwareBazaar ─────────────────────────────────────────────────────────

// MalwareBazaar: a sample it holds is malicious. get_info only; no sample is
// ever downloaded.
var malwareBazaar = provider{
	id:    "malwarebazaar",
	types: []string{extract.TypeMD5, extract.TypeSHA1, extract.TypeSHA256},
	lookup: func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error) {
		const home = "https://bazaar.abuse.ch/browse/"
		body, found, err := postForm(ctx, c, a, url.Values{"query": {"get_info"}, "hash": {ioc.Value}})
		if err != nil || !found {
			return result(home, nil), err
		}
		var out struct {
			Status string          `json:"query_status"`
			Data   json.RawMessage `json:"data"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		r := result(home, body)
		switch out.Status {
		case "hash_not_found":
			return r, nil
		case "ok":
		case "":
			return Result{}, errAnswer
		default:
			return Result{}, errRefused
		}
		var rows []struct {
			SHA256    string   `json:"sha256_hash"`
			Signature string   `json:"signature"`
			FileType  string   `json:"file_type"`
			Tags      []string `json:"tags"`
			First     string   `json:"first_seen"`
			Last      string   `json:"last_seen"`
		}
		if err := decode(out.Data, &rows); err != nil || len(rows) == 0 {
			return Result{}, errAnswer
		}
		row := rows[0]
		r.Verdict = VerdictMalicious
		r.Tags = append([]string{row.Signature, row.FileType}, row.Tags...)
		seen(&r.FirstSeen, &r.LastSeen, date(row.First), date(row.Last))
		if isHex(row.SHA256, 64) {
			r.Link = page("bazaar.abuse.ch", "sample", row.SHA256) + "/"
		}
		return r, nil
	},
}
