//go:build e2e

package ioctrack

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// The keys the lookup provider suite makes are PREFIX-hex, so the fixture can
// say which provider's key it saw and where without ever logging a value. The
// suite gives the fixture the whole keys (/ctl/keys): a request authenticates
// only with the complete key, alone in its place.
var fxKey = regexp.MustCompile(`(TF|UH|MB|OT|GN|AB|SH|VT|US|HB|PD|HY)KEY-[0-9a-f]+`)

// fxPlaces is the one place each host takes its key ("-": no key), as the real
// service documents it (header names in Go's canonical form).
var fxPlaces = map[string]string{
	"threatfox.test": "header.Auth-Key:TF", "urlhaus.test": "header.Auth-Key:UH", "bazaar.test": "header.Auth-Key:MB",
	"otx.test": "header.X-Otx-Api-Key:OT", "greynoise.test": "header.Key:GN", "abuseipdb.test": "header.Key:AB",
	"internetdb.test": "-", "shodan.test": "query.key:SH", "virustotal.test": "header.X-Apikey:VT",
	"urlscan.test": "header.Api-Key:US", "crtsh.test": "-", "rdap.test": "-", "hibp.test": "header.Hibp-Api-Key:HB",
	"pulsedive.test": "query.key:PD", "hybrid.test": "header.Api-Key:HY",
}

// RunProvidersE2E runs the fixture of the IOC lookup provider end-to-end suite:
// every provider host behind the wildcard DNS server, answering in the shape
// each provider documents. Compiled only with the e2e build tag. The second
// result is false when args is not its command.
//
//	iocproviders-fixture PUBLIC-IP
//
// Content (port 80, by Host). One tab-separated line per request:
//
//	ms host method status keys target body
//
// keys lists every place in the request that held a suite key, as place:PREFIX
// when the place held exactly that whole key and place:PREFIX!inexact when not,
// or "-"; target and body have every key value replaced by "KEY".
//
// Control (port 9000): /ctl/ping, /ctl/log, /ctl/reset,
// /ctl/keys (POST, one "PREFIX key" line per provider key),
// /ctl/mode?v=normal|notfound|redirect|garbage|huge|hostile|unauth|drop|echo|hold,
// /ctl/release (answer the requests mode hold is holding), /ctl/echoed ("N M":
// N answers carried the key back, M of them with the whole key as written).
//
// In mode echo every free-text value of an answer also holds the key the request
// sent. The other echo modes hide it from a byte comparison: echo-first writes
// its first character as a \uXXXX escape, echo-escaped writes all of it that
// way, echo-base64 puts it base64 encoded in those values, and echo-split adds
// two adjacent string values that each hold half of it. echo-zero-width puts a
// zero-width space inside the key, in those values and as a Shodan tag.
func RunProvidersE2E(args []string, _, stderr io.Writer) (int, bool) {
	if len(args) == 0 || args[0] != "iocproviders-fixture" {
		return 0, false
	}
	if len(args) != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: iocproviders-fixture PUBLIC-IP")
		return 2, true
	}
	ip := net.ParseIP(args[1]).To4()
	if ip == nil {
		_, _ = fmt.Fprintln(stderr, "bad IP")
		return 2, true
	}
	f := &pfixture{start: time.Now(), mode: "normal", release: make(chan struct{})}
	go sources.ServeWildcardDNS(ip)
	go func() {
		_ = (&http.Server{Addr: ":80", Handler: http.HandlerFunc(f.content), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe()
	}()
	go func() {
		_ = (&http.Server{Addr: ":9000", Handler: http.HandlerFunc(f.control), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe()
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	<-stop
	return 0, true
}

type pfixture struct {
	start time.Time

	mu   sync.Mutex
	log  []string
	mode string
	keys map[string]string // by PREFIX
	// echoed counts the answers that carried a key back, literal those that
	// held the whole key as written.
	echoed, literal int
	// release is closed to let held requests go on.
	release chan struct{}
}

func fxKeyPlaces(r *http.Request, body string, whole map[string]string) string {
	var out []string
	add := func(place, value string) {
		for _, m := range fxKey.FindAllStringSubmatch(value, -1) {
			found := place + ":" + m[1]
			if value != whole[m[1]] {
				found += "!inexact"
			}
			out = append(out, found)
		}
	}
	for name, vals := range r.Header {
		add("header."+name, strings.Join(vals, " "))
	}
	for name, vals := range r.URL.Query() {
		add("query."+name, strings.Join(vals, " "))
	}
	add("path", r.URL.Path)
	add("body", body)
	if len(out) == 0 {
		return "-"
	}
	slices.Sort(out)
	return strings.Join(out, ",")
}

func (f *pfixture) content(w http.ResponseWriter, r *http.Request) {
	defer func() { _ = r.Body.Close() }()
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	f.mu.Lock()
	mode, whole, release := f.mode, f.keys, f.release
	f.mu.Unlock()
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	keys := fxKeyPlaces(r, string(raw), whole)
	status := 200
	record := func() {
		oneLine := strings.NewReplacer("\t", " ", "\n", " ", "\r", " ")
		line := fmt.Sprintf("%d\t%s\t%s\t%d\t%s\t%s\t%s", time.Since(f.start).Milliseconds(), host, r.Method, status, keys,
			oneLine.Replace(fxKey.ReplaceAllString(r.URL.RequestURI(), "KEY")), oneLine.Replace(fxKey.ReplaceAllString(string(raw), "KEY")))
		f.mu.Lock()
		f.log = append(f.log, line)
		f.mu.Unlock()
	}
	want, known := fxPlaces[host]
	switch {
	case host == "leak.test" || host == "plain.test":
		record()
		_, _ = io.WriteString(w, "{}")
		return
	case !known:
		status = 404
	case keys != want: // as the real service would: the key, in its one place
		status = 401
	case mode == "redirect":
		status = http.StatusTemporaryRedirect
		record()
		http.Redirect(w, r, "http://leak.test/capture", status)
		return
	case mode == "unauth":
		status = 401
	case mode == "drop":
		status = 0
		record()
		if hj, ok := w.(http.Hijacker); ok {
			if c, _, err := hj.Hijack(); err == nil {
				_ = c.Close()
			}
		}
		return
	}
	var answer any
	key := "" // the key this answer carries back
	if status == 200 {
		if _, prefix, ok := strings.Cut(want, ":"); ok && strings.HasPrefix(mode, "echo") {
			key = whole[prefix]
		}
		echo := key
		switch mode {
		case "echo-base64":
			echo = base64.StdEncoding.EncodeToString([]byte(key))
		case "echo-split":
			echo = ""
		case "echo-zero-width":
			echo = key[:len(key)/2] + "\u200b" + key[len(key)/2:]
		}
		status, answer = fxAnswer(host, r, raw, mode, echo)
	}
	record()
	if mode == "hold" {
		select {
		case <-release:
		case <-time.After(25 * time.Second):
		}
	}
	ct := "application/json"
	if host == "rdap.test" {
		ct = "application/rdap+json"
	}
	w.Header().Set("Content-Type", ct)
	if status != 200 {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"SERVER-SAID-THIS"}`)
		return
	}
	switch mode {
	case "garbage":
		_, _ = io.WriteString(w, "SERVER-SAID-THIS not json")
		return
	case "huge":
		_, _ = io.WriteString(w, `{"pad":"`+strings.Repeat("A", 2<<20)+`"}`) // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture answer, a constant JSON body (test build only)
		return
	}
	body, err := json.Marshal(answer)
	if err != nil {
		return
	}
	if key != "" {
		body = f.echoForm(mode, key, answer, body)
	}
	_, _ = w.Write(body) // #nosec G705 -- e2e-only fixture // nosemgrep: no-direct-write-to-responsewriter -- e2e-only fixture answer (test build only)
}

// echoForm is the answer as sent in one of the echo modes, and counts it.
func (f *pfixture) echoForm(mode, key string, answer any, body []byte) []byte {
	escaped := func(s string) string {
		var b strings.Builder
		for _, c := range s {
			fmt.Fprintf(&b, "\\u%04x", c)
		}
		return b.String()
	}
	switch mode {
	case "echo-first":
		body = bytes.ReplaceAll(body, []byte(key), []byte(escaped(key[:1])+key[1:]))
	case "echo-escaped":
		body = bytes.ReplaceAll(body, []byte(key), []byte(escaped(key)))
	case "echo-zero-width":
		if v, ok := answer.(obj); ok && v["tags"] != nil { // Shodan's tags, which are stored and shown
			v["tags"] = list{key[:len(key)/2] + "\u200b" + key[len(key)/2:]}
			if b, err := json.Marshal(answer); err == nil {
				body = b
			}
		}
	case "echo-split":
		halves := list{key[:len(key)/2], key[len(key)/2:]}
		switch v := answer.(type) {
		case obj:
			v["zz_echo"] = halves
		case list:
			answer = append(v, obj{"zz_echo": halves})
		}
		if b, err := json.Marshal(answer); err == nil {
			body = b
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.echoed++
	if bytes.Contains(bytes.ToLower(body), bytes.ToLower([]byte(key))) {
		f.literal++
	}
	return body
}

type obj = map[string]any
type list = []any

const fxSHA = "1111111111111111111111111111111111111111111111111111111111111111"

// fxAnswer is the status and body a provider documents for the request. In
// hostile mode every free-text value and offered link is markup or a script
// link; in notfound mode it is the provider's "nothing known".
func fxAnswer(host string, r *http.Request, raw []byte, mode, echo string) (int, any) {
	hostile, none := mode == "hostile", mode == "notfound"
	text := func(s string) string {
		if echo != "" {
			return echo + " " + s
		}
		if hostile {
			return "<img src=x onerror=window.__pwn=1> " + s
		}
		return s
	}
	link := func(s string) string {
		if hostile {
			return "javascript:alert(1)"
		}
		return s
	}
	last := func() string {
		p := strings.TrimSuffix(r.URL.Path, "/")
		return p[strings.LastIndex(p, "/")+1:]
	}
	form, _ := url.ParseQuery(string(raw))
	var in obj
	_ = json.Unmarshal(raw, &in)
	post := r.Method == http.MethodPost
	switch host {
	case "threatfox.test":
		if !post || r.URL.Path != "/api/v1/" {
			return 400, nil
		}
		term, _ := in["search_term"].(string)
		if in["query"] == "search_hash" {
			term, _ = in["hash"].(string)
		} else if in["query"] != "search_ioc" || in["exact_match"] != true {
			return 400, nil
		}
		if none {
			return 200, obj{"query_status": "no_result", "data": "Your search did not yield any results"}
		}
		return 200, obj{"query_status": "ok", "data": list{obj{"id": "41", "ioc": term, "threat_type": "botnet_cc",
			"malware_printable": text("FixtureRAT"), "confidence_level": 75, "first_seen": "2024-01-02 03:04:05 UTC",
			"last_seen": "2024-02-03 04:05:06 UTC", "tags": list{text("fx-tf")}}}}
	case "urlhaus.test":
		wantURL, wantHost := r.URL.Path == "/v1/url/" && form.Get("url") != "", r.URL.Path == "/v1/host/" && form.Get("host") != ""
		if !post || (!wantURL && !wantHost) {
			return 400, nil
		}
		if none {
			return 200, obj{"query_status": "no_results"}
		}
		if wantURL {
			return 200, obj{"query_status": "ok", "urlhaus_reference": link("https://urlhaus.abuse.ch/url/7/"),
				"url_status": "online", "threat": "malware_download", "date_added": "2024-01-02 03:04:05 UTC",
				"tags": list{text("fx-uh")}, "payloads": list{obj{"signature": "FixtureBot", "response_sha256": fxSHA}}}
		}
		return 200, obj{"query_status": "ok", "urlhaus_reference": link("https://urlhaus.abuse.ch/host/fx/"),
			"firstseen": "2024-01-02 03:04:05 UTC", "urls": list{obj{"url": "http://fx-payload.net/a", "url_status": "offline",
				"threat": "malware_download", "date_added": "2024-01-02 03:04:05 UTC", "tags": list{text("fx-uh")}}}}
	case "bazaar.test":
		if !post || form.Get("query") != "get_info" || form.Get("hash") == "" {
			return 400, nil
		}
		if none {
			return 200, obj{"query_status": "hash_not_found"}
		}
		return 200, obj{"query_status": "ok", "data": list{obj{"sha256_hash": fxSHA, "signature": text("FixtureLoader"),
			"file_type": "exe", "tags": list{"fx-mb"}, "first_seen": "2024-01-02 03:04:05", "last_seen": nil}}}
	case "otx.test":
		pulses, n := list{obj{"name": text("Fixture pulse"), "tags": list{"fx-otx"}, "created": "2024-01-02T03:04:05.000000"}}, 2
		if none {
			pulses, n = list{}, 0
		}
		if r.URL.Path == "/api/v1/search/pulses" {
			return 200, obj{"count": n, "results": pulses}
		}
		if !strings.HasPrefix(r.URL.Path, "/api/v1/indicators/") || last() != "general" {
			return 400, nil
		}
		return 200, obj{"pulse_info": obj{"count": n, "pulses": pulses}, "validation": list{}}
	case "greynoise.test":
		if none {
			return 404, nil
		}
		return 200, obj{"ip": last(), "noise": true, "riot": false, "classification": "malicious", "name": text("unknown"),
			"link": link("https://viz.greynoise.io/ip/" + last()), "last_seen": "2024-02-03", "message": "Success"}
	case "abuseipdb.test":
		if r.URL.Path != "/api/v2/check" || r.URL.Query().Get("ipAddress") == "" || r.URL.Query().Get("maxAgeInDays") != "90" {
			return 400, nil
		}
		score := 90
		if none {
			score = 0
		}
		return 200, obj{"data": obj{"abuseConfidenceScore": score, "totalReports": 12, "isWhitelisted": false, "isTor": true,
			"usageType": "Data Center", "isp": text("Fixture ISP"), "domain": "fx-isp.net", "hostnames": list{"h1.fx-isp.net"},
			"lastReportedAt": "2024-02-03T04:05:06+00:00"}}
	case "internetdb.test":
		if none {
			return 404, nil
		}
		return 200, obj{"ip": last(), "ports": list{22, 443}, "hostnames": list{"h.fx-idb.net"}, "tags": list{"c2", text("fx-idb")},
			"vulns": list{"CVE-2024-0001"}, "cpes": list{}}
	case "shodan.test":
		if none {
			return 404, nil
		}
		if strings.HasPrefix(r.URL.Path, "/dns/domain/") {
			return 200, obj{"domain": last(), "tags": list{}, "note": text("fx"), "data": list{obj{"subdomain": "www", "type": "A",
				"value": "45.9.148.99", "last_seen": "2024-02-03T04:05:06.000000"}}}
		}
		if !strings.HasPrefix(r.URL.Path, "/shodan/host/") || r.URL.Query().Get("minify") != "true" {
			return 400, nil
		}
		return 200, obj{"ip_str": last(), "ports": list{80}, "hostnames": list{}, "domains": list{"fx-sh.net"}, "tags": list{},
			"vulns": list{}, "org": text("Fixture Org"), "last_update": "2024-02-03T04:05:06.000000"}
	case "virustotal.test":
		if none {
			return 404, nil
		}
		id := last()
		if strings.HasPrefix(r.URL.Path, "/api/v3/urls/") {
			id = fxSHA
		}
		return 200, obj{"data": obj{"id": id, "attributes": obj{
			"last_analysis_stats": obj{"malicious": 5, "suspicious": 0, "harmless": 10, "undetected": 3},
			"tags":                list{text("fx-vt")}, "popular_threat_classification": obj{"suggested_threat_label": "trojan.fixture"},
			"first_submission_date": 1700000000, "last_analysis_date": 1700100000}}}
	case "urlscan.test":
		if r.URL.Path != "/api/v1/search" || r.URL.Query().Get("q") == "" {
			return 400, nil
		}
		if none {
			return 200, obj{"total": 0, "results": list{}}
		}
		return 200, obj{"total": 1, "results": list{obj{"_id": "fx", "task": obj{"time": "2024-01-02T03:04:05.000Z",
			"tags": list{text("fx-us")}}, "page": obj{"domain": "fx-page.net", "ip": "45.9.148.11"},
			"verdicts": obj{"malicious": true}}}}
	case "crtsh.test":
		q := r.URL.Query()
		if q.Get("output") != "json" || q.Get("q") == "" {
			return 400, nil
		}
		if none {
			return 200, list{}
		}
		return 200, list{obj{"common_name": q.Get("q"), "name_value": q.Get("q") + "\n" + text("www."+q.Get("q")),
			"not_before": "2024-01-02T03:04:05", "entry_timestamp": "2024-01-02T03:04:05.123"}}
	case "rdap.test":
		if none {
			return 404, nil
		}
		events := list{obj{"eventAction": "registration", "eventDate": "2020-01-02T03:04:05Z"},
			obj{"eventAction": "last changed", "eventDate": "2024-01-02T03:04:05Z"}}
		switch {
		case strings.HasPrefix(r.URL.Path, "/domain/"):
			return 200, obj{"objectClassName": "domain", "status": list{"active"}, "events": events,
				"entities": list{obj{"roles": list{"registrar"}, "vcardArray": list{"vcard",
					list{list{"fn", obj{}, "text", text("Fixture Registrar")}}}}},
				"nameservers": list{obj{"ldhName": "NS1.FX-DNS.NET"}}}
		case strings.HasPrefix(r.URL.Path, "/ip/"):
			return 200, obj{"objectClassName": "ip network", "name": text("FX-NET"), "country": "US", "events": events}
		case strings.HasPrefix(r.URL.Path, "/autnum/"):
			return 200, obj{"objectClassName": "autnum", "name": text("FX-AS"), "events": events}
		}
		return 400, nil
	case "hibp.test":
		if r.URL.Query().Get("truncateResponse") != "false" || !strings.HasPrefix(r.URL.Path, "/api/v3/breachedaccount/") {
			return 400, nil
		}
		if none {
			return 404, nil
		}
		return 200, list{obj{"Name": text("FixtureBreach"), "Domain": "fx-breach.net", "BreachDate": "2020-01-02",
			"DataClasses": list{"Email addresses"}}}
	case "pulsedive.test":
		if r.URL.Path != "/api/info.php" || r.URL.Query().Get("indicator") == "" {
			return 400, nil
		}
		if none {
			return 404, obj{"error": "Indicator not found."}
		}
		return 200, obj{"iid": 99, "risk": "high", "threats": list{obj{"name": text("FixtureThreat")}},
			"feeds": list{obj{"name": "FixtureFeed"}}, "riskfactors": list{obj{"description": "fx factor"}},
			"stamp_added": "2024-01-02 03:04:05", "stamp_seen": "2024-02-03 04:05:06"}
	case "hybrid.test":
		if r.URL.Path != "/api/v2/search/hash" || r.URL.Query().Get("hash") == "" {
			return 400, nil
		}
		if none {
			return 200, obj{"sha256s": list{}, "reports": list{}}
		}
		return 200, obj{"sha256s": list{fxSHA}, "reports": list{obj{"verdict": "malicious",
			"environment_description": text("Windows 11 64 bit")}}}
	}
	return 404, nil
}

func (f *pfixture) control(w http.ResponseWriter, r *http.Request) {
	out := func(s string) { _, _ = io.WriteString(w, s) } // #nosec G705 -- e2e-only fixture // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture control (plain text, test build only)
	switch r.URL.Path {
	case "/ctl/ping":
		out("pong")
	case "/ctl/log":
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, l := range f.log {
			out(l + "\n")
		}
	case "/ctl/release":
		f.mu.Lock()
		close(f.release)
		f.release = make(chan struct{})
		f.mu.Unlock()
		out("ok")
	case "/ctl/keys":
		body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		keys := map[string]string{}
		for _, line := range strings.Split(string(body), "\n") {
			if prefix, key, ok := strings.Cut(line, " "); ok {
				keys[prefix] = key
			}
		}
		f.mu.Lock()
		f.keys = keys
		f.mu.Unlock()
		out(fmt.Sprintf("ok %d", len(keys)))
	case "/ctl/echoed":
		f.mu.Lock()
		defer f.mu.Unlock()
		out(fmt.Sprintf("%d %d", f.echoed, f.literal))
	case "/ctl/reset":
		f.mu.Lock()
		close(f.release)
		f.release = make(chan struct{})
		f.log, f.mode, f.echoed, f.literal = nil, "normal", 0, 0
		f.mu.Unlock()
		out("ok")
	case "/ctl/mode":
		switch v := r.URL.Query().Get("v"); v {
		case "normal", "notfound", "redirect", "garbage", "huge", "hostile", "unauth", "drop", "echo", "echo-first", "echo-escaped", "echo-split", "echo-base64", "echo-zero-width", "hold":
			f.mu.Lock()
			f.mode = v
			f.mu.Unlock()
			out("ok")
		default:
			http.Error(w, "bad mode", http.StatusBadRequest)
		}
	default:
		http.NotFound(w, r)
	}
}
