//go:build e2e

package sources

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// runEnrichFixture is the server the enrichment end-to-end suite points the
// worker at: stand-ins for the NVD CVE API (nvd.test, and nvd2.test as a host
// that is not the official one), the FIRST EPSS API (epss.test) and the CISA KEV
// catalog (kev.test), plus the wildcard DNS server of the other suites. Compiled
// only with the e2e build tag.
//
//	enrich-fixture PUBLIC-IP
//
// Control (port 9000):
//
//	/ctl/ping
//	/ctl/log?host=H      one line per request to H: milliseconds since start, path,
//	                     what the NVD key header held (none | ok | wrong), the answer
//	                     status and, for EPSS, how many CVEs the request named
//	/ctl/reset           clear the log, the modes and the throttle; KEV list back to default
//	/ctl/mode?nvd=M&epss=M&kev=M    M: normal | garbage | oversize | badscore |
//	                     nometrics | badvalue | empty | badshape (each host knows its own);
//	                     epss also stall (3 MiB, then the answer hangs); kev also small
//	                     (the listed entries only, no filler)
//	/ctl/throttle?n=N&code=C&retry=S   the next N NVD requests answer C (429 or 403),
//	                     with Retry-After S seconds when S > 0
//	/ctl/kev?list=CVE:DATE,CVE:DATE   the catalog's entries (a 600-entry filler of
//	                     CVE-2097-NNNN is added, so it looks like the real size)
//	/ctl/bump?v=SCORE    CVE-2021-44228's CVSS 3.1 score, to prove a re-query refreshes
//
// The NVD key it expects is in FIXTURE_NVD_KEY. It is never printed.
func runEnrichFixture(args []string, stderr io.Writer) int {
	if len(args) != 1 {
		_, _ = fmt.Fprintln(stderr, "usage: enrich-fixture PUBLIC-IP")
		return 2
	}
	ip := net.ParseIP(args[0]).To4()
	if ip == nil {
		_, _ = fmt.Fprintln(stderr, "bad IP")
		return 2
	}
	f := &efixture{start: time.Now(), key: os.Getenv("FIXTURE_NVD_KEY")}
	f.reset()
	go serveWildcardDNS(ip)
	go func() {
		_ = (&http.Server{Addr: ":80", Handler: http.HandlerFunc(f.content), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe()
	}()
	go func() {
		_ = (&http.Server{Addr: ":9000", Handler: http.HandlerFunc(f.control), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe()
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	<-stop
	return 0
}

type efixture struct {
	start time.Time
	key   string

	mu       sync.Mutex
	log      []string // "host ms path key status n"
	nvdMode  string
	epssMode string
	kevMode  string
	kev      string
	bump     string
	thrN     int
	thrCode  int
	thrRetry int
}

func (f *efixture) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log = nil
	f.nvdMode, f.epssMode, f.kevMode = "normal", "normal", "normal"
	f.kev = "CVE-2021-44228:2021-12-10,CVE-2024-3400:2024-04-12"
	f.bump = ""
	f.thrN = 0
}

func (f *efixture) record(host, path, key string, status, n int) {
	f.mu.Lock()
	f.log = append(f.log, fmt.Sprintf("%s %d %s %s %d %d", host, time.Since(f.start).Milliseconds(), path, key, status, n))
	f.mu.Unlock()
}

func (f *efixture) control(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	out := func(s string) { _, _ = io.WriteString(w, s) } // #nosec G705 -- e2e-only fixture // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture control (plain text, test build only)
	switch r.URL.Path {
	case "/ctl/ping":
		out("pong")
	case "/ctl/log":
		host := strings.ToLower(q.Get("host"))
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, l := range f.log {
			if rest, ok := strings.CutPrefix(l, host+" "); ok {
				out(rest + "\n")
			}
		}
	case "/ctl/reset":
		f.reset()
		out("ok")
	case "/ctl/mode":
		f.mu.Lock()
		if v := q.Get("nvd"); v != "" {
			f.nvdMode = v
		}
		if v := q.Get("epss"); v != "" {
			f.epssMode = v
		}
		if v := q.Get("kev"); v != "" {
			f.kevMode = v
		}
		f.mu.Unlock()
		out("ok")
	case "/ctl/throttle":
		n, _ := strconv.Atoi(q.Get("n"))
		code, _ := strconv.Atoi(q.Get("code"))
		retry, _ := strconv.Atoi(q.Get("retry"))
		f.mu.Lock()
		f.thrN, f.thrCode, f.thrRetry = n, code, retry
		f.mu.Unlock()
		out("ok")
	case "/ctl/kev":
		f.mu.Lock()
		f.kev = q.Get("list")
		f.mu.Unlock()
		out("ok")
	case "/ctl/bump":
		f.mu.Lock()
		f.bump = q.Get("v")
		f.mu.Unlock()
		out("ok")
	default:
		http.NotFound(w, r)
	}
}

func (f *efixture) content(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	switch {
	case (host == "nvd.test" || host == "nvd2.test") && r.URL.Path == "/rest/json/cves/2.0":
		f.nvd(w, r, host)
	case host == "epss.test" && r.URL.Path == "/data/v1/epss":
		f.epss(w, r, host)
	case host == "kev.test" && r.URL.Path == "/feeds/kev.json":
		f.kevCatalog(w, r, host)
	default:
		http.NotFound(w, r)
	}
}

func (f *efixture) keyState(r *http.Request) string {
	switch got := r.Header.Get("apiKey"); {
	case got == "":
		return "none"
	case f.key != "" && got == f.key:
		return "ok"
	}
	return "wrong"
}

func writeJSON(w http.ResponseWriter, code int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_, _ = io.WriteString(w, body) // #nosec G705 -- e2e-only fixture // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture answer (JSON, test build only)
}

var fxCVERe = regexp.MustCompile(`^CVE-(\d{4})-(\d{4,})$`)

func (f *efixture) nvd(w http.ResponseWriter, r *http.Request, host string) {
	cve := strings.ToUpper(r.URL.Query().Get("cveId"))
	key := f.keyState(r)
	f.mu.Lock()
	mode, bump := f.nvdMode, f.bump
	throttled := f.thrN > 0
	code, retry := f.thrCode, f.thrRetry
	if throttled {
		f.thrN--
	}
	f.mu.Unlock()
	if throttled {
		if retry > 0 {
			w.Header().Set("Retry-After", strconv.Itoa(retry))
		}
		f.record(host, "/"+cve, key, code, 0)
		writeJSON(w, code, `{"message":"throttled"}`)
		return
	}
	f.record(host, "/"+cve, key, 200, 0)
	switch mode {
	case "garbage":
		writeJSON(w, 200, `{"totalResults":1,"vulnerabilities":[{"cve":{"id":"`+cve+`","SERVER-TEXT-MARKER`)
		return
	case "oversize":
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"totalResults":1,"pad":"`) // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only oversized answer (test build only)
		chunk := strings.Repeat("a", 1<<20)
		for range 11 {
			if _, err := io.WriteString(w, chunk); err != nil { // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only oversized answer (test build only)
				return
			}
		}
		_, _ = io.WriteString(w, `"}`) // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only oversized answer (test build only)
		return
	}
	m := fxCVERe.FindStringSubmatch(cve)
	if m == nil {
		writeJSON(w, 404, `{}`)
		return
	}
	if m[1] == "2099" {
		writeJSON(w, 200, `{"resultsPerPage":0,"startIndex":0,"totalResults":0,"vulnerabilities":[]}`)
		return
	}
	writeJSON(w, 200, nvdFixtureDoc(cve, m[2], mode, bump))
}

// nvdFixtureDoc builds the NVD answer for one CVE. Four CVEs are real-looking
// and exercise the parser; any other CVE of the suite (CVE-2098-NNNN) gets a
// plain CVSS 3.1 record, so the pacing and cap checks can use many of them.
func nvdFixtureDoc(cve, num, mode, bump string) string {
	wrap := func(inner string) string {
		return `{"resultsPerPage":1,"startIndex":0,"totalResults":1,"format":"NVD_CVE","version":"2.0","vulnerabilities":[{"cve":{"id":"` + cve + `",` + inner + `}}]}`
	}
	metric := func(key, ver, typ, score string) string {
		return `"` + key + `":[{"source":"x","type":"` + typ + `","cvssData":{"version":"` + ver + `","baseScore":` + score + `,"baseSeverity":"CRITICAL-LABEL-IGNORED"}}]`
	}
	if mode == "nometrics" {
		return wrap(`"metrics":{},"weaknesses":[],"configurations":[]`)
	}
	switch cve {
	case "CVE-2021-44228":
		v31 := "10.0"
		if bump != "" {
			v31 = bump
		}
		if mode == "badscore" {
			v31 = "11.5"
		}
		return wrap(`"metrics":{"cvssMetricV31":[` +
			`{"source":"other","type":"Secondary","cvssData":{"version":"3.1","baseScore":9.0}},` +
			`{"source":"nvd","type":"Primary","cvssData":{"version":"3.1","baseScore":` + v31 + `}}],` +
			`"cvssMetricV2":[{"source":"nvd","type":"Primary","cvssData":{"version":"2.0","baseScore":9.3}}]},` +
			`"weaknesses":[{"source":"nvd","type":"Primary","description":[{"lang":"en","value":"CWE-502"},{"lang":"en","value":"NVD-CWE-Other"}]},` +
			`{"source":"other","type":"Secondary","description":[{"lang":"en","value":"CWE-400"},{"lang":"en","value":"CWE-20"},{"lang":"en","value":"CWE-502"}]}],` +
			`"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[` +
			`{"vulnerable":true,"criteria":"cpe:2.3:a:apache:log4j:2.14.1:*:*:*:*:*:*:*"},` +
			`{"vulnerable":true,"criteria":"cpe:2.3:a:Apache:LOG4J:2.0:beta9:*:*:*:*:*:*"},` +
			`{"vulnerable":false,"criteria":"cpe:2.3:o:linux:linux_kernel:-:*:*:*:*:*:*:*"},` +
			`{"vulnerable":true,"criteria":"cpe:2.3:a:apache:*:*:*:*:*:*:*:*:*"},` +
			`{"vulnerable":true,"criteria":"cpe:2.3:a:bad\\:vendor:thing:1:*:*:*:*:*:*:*"},` +
			`{"vulnerable":true,"criteria":"cpe:2.3:a:evil:x"},` +
			`{"vulnerable":true,"criteria":"not a cpe at all"}]}]}]`)
	case "CVE-2024-3400":
		return wrap(`"metrics":{` + metric("cvssMetricV40", "4.0", "Primary", "8.7") + `,` + metric("cvssMetricV31", "3.1", "Primary", "10.0") + `},` +
			`"weaknesses":[{"source":"nvd","type":"Primary","description":[{"lang":"en","value":"CWE-77"}]}],` +
			`"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[` +
			`{"vulnerable":true,"criteria":"cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:*:*:*:*:*:*:*"},` +
			`{"vulnerable":true,"criteria":"cpe:2.3:o:paloaltonetworks:pan-os:11.0.0:*:*:*:*:*:*:*"}]}]}]`)
	case "CVE-2019-0708":
		return wrap(`"metrics":{` + metric("cvssMetricV30", "3.0", "Primary", "9.8") + `,` + metric("cvssMetricV2", "2.0", "Primary", "10.0") + `},` +
			`"weaknesses":[{"source":"nvd","type":"Primary","description":[{"lang":"en","value":"CWE-416"}]}],` +
			`"configurations":[{"nodes":[{"operator":"OR","cpeMatch":[` +
			`{"vulnerable":true,"criteria":"cpe:2.3:o:microsoft:windows_7:-:sp1:*:*:*:*:*:*"},` +
			`{"vulnerable":true,"criteria":"cpe:2.3:o:microsoft:windows_server_2008:r2:sp1:*:*:*:*:*:*"}]}]}]`)
	case "CVE-2020-0001":
		return wrap(`"metrics":{` + metric("cvssMetricV2", "2.0", "Primary", "5.0") + `},"weaknesses":[],"configurations":[]`)
	}
	n, _ := strconv.Atoi(num)
	return wrap(`"metrics":{` + metric("cvssMetricV31", "3.1", "Primary", fmt.Sprintf("%d.0", 4+n%6)) + `},"weaknesses":[],"configurations":[]`)
}

func (f *efixture) epss(w http.ResponseWriter, r *http.Request, host string) {
	ids := strings.Split(strings.ToUpper(r.URL.Query().Get("cve")), ",")
	f.mu.Lock()
	mode := f.epssMode
	f.mu.Unlock()
	f.record(host, "/epss", f.keyState(r), 200, len(ids))
	if mode == "garbage" {
		writeJSON(w, 200, `{"status":"OK","data":[{"cve":"`+ids[0]+`","epss":"SERVER-TEXT-MARKER`)
		return
	}
	if mode == "stall" {
		// Three MiB of an answer, then silence: a client that applies its 2 MiB
		// limit while reading gives up at once; one that waits for the end of
		// the body hangs here.
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(200)
		chunk := []byte(strings.Repeat("a", 64<<10))
		_, _ = w.Write([]byte(`{"status":"OK","pad":"`))
		for range 48 {
			if _, err := w.Write(chunk); err != nil { // nosemgrep: no-direct-write-to-responsewriter -- e2e-only fixture streaming constant padding bytes
				return
			}
		}
		if fl, ok := w.(http.Flusher); ok {
			fl.Flush()
		}
		select {
		case <-r.Context().Done():
		case <-time.After(45 * time.Second):
		}
		return
	}
	date := time.Now().UTC().Format("2006-01-02")
	var rows []string
	for i, id := range ids {
		m := fxCVERe.FindStringSubmatch(id)
		if m == nil || m[1] == "2099" {
			continue
		}
		var score, pct string
		switch id {
		case "CVE-2021-44228":
			score, pct = "0.97565", "0.99961"
		case "CVE-2024-3400":
			score, pct = "0.94312", "0.99880"
		default:
			n, _ := strconv.Atoi(m[2])
			score, pct = fmt.Sprintf("0.%05d", 100+n%900), fmt.Sprintf("0.%05d", 5000+n%4000)
		}
		if mode == "badvalue" && i == 0 {
			score = "1.70000"
		}
		rows = append(rows, `{"cve":"`+id+`","epss":"`+score+`","percentile":"`+pct+`","date":"`+date+`"}`)
	}
	status := "OK"
	if mode == "badshape" {
		status = "ERROR"
	}
	writeJSON(w, 200, `{"status":"`+status+`","status-code":200,"version":"1.0","total":`+strconv.Itoa(len(rows))+`,"offset":0,"limit":100,"data":[`+strings.Join(rows, ",")+`]}`)
}

func (f *efixture) kevCatalog(w http.ResponseWriter, r *http.Request, host string) {
	f.mu.Lock()
	mode, list := f.kevMode, f.kev
	f.mu.Unlock()
	f.record(host, "/kev", f.keyState(r), 200, 0)
	switch mode {
	case "garbage":
		writeJSON(w, 200, `{"title":"CISA","vulnerabilities":[{"cveID":"SERVER-TEXT-MARKER`)
		return
	case "empty":
		writeJSON(w, 200, `{"title":"CISA","count":0,"vulnerabilities":[]}`)
		return
	case "badshape":
		writeJSON(w, 200, `{"title":"CISA","vulnerabilities":5}`)
		return
	}
	var rows []string
	for _, e := range strings.Split(list, ",") {
		if id, date, ok := strings.Cut(e, ":"); ok && id != "" {
			rows = append(rows, `{"cveID":"`+id+`","vendorProject":"v","product":"p","dateAdded":"`+date+`","knownRansomwareCampaignUse":"Unknown"}`)
		}
	}
	if mode != "small" {
		// The real catalog has well over a thousand entries; so does this one.
		for i := 1; i <= 600; i++ {
			rows = append(rows, fmt.Sprintf(`{"cveID":"CVE-2097-%04d","dateAdded":"2023-01-01"}`, i))
		}
	}
	writeJSON(w, 200, `{"title":"CISA Catalog","catalogVersion":"x","count":`+strconv.Itoa(len(rows))+`,"vulnerabilities":[`+strings.Join(rows, ",")+`]}`)
}
