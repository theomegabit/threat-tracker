//go:build e2e

package integrations

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"slices"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// The keys the web search suite makes start with these, so the fixture can say
// which provider's key it saw and where, without ever keeping a value.
var searchKeyPrefixes = []string{"BRKEY-", "TVKEY-", "EXKEY-", "SPKEY-"}

// RunWebSearchE2E runs the fixture of the web search end-to-end suite: fake
// Brave, Tavily, Exa and SerpAPI behind the wildcard DNS server. Compiled only
// with the e2e build tag. The second result is false when args is not its
// command.
//
//	websearch-fixture PUBLIC-IP
//
// Content (port 80, by Host): brave.test, tavily.test, exa.test, serpapi.test;
// leak.test records anything that reaches it. One line per request:
//
//	ms host method status keys params query
//
// keys lists every place in the request that held a suite key, as
// place:PREFIX (never the value), or "-"; params lists the request's other
// search parameters.
//
// Control (port 9000): /ctl/ping, /ctl/log, /ctl/reset,
// /ctl/mode?v=normal|garbage|huge|hostile|redirect|rate|unauth|forbidden|drop
func RunWebSearchE2E(args []string, _, stderr io.Writer) (int, bool) {
	if len(args) == 0 || args[0] != "websearch-fixture" {
		return 0, false
	}
	if len(args) != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: websearch-fixture PUBLIC-IP")
		return 2, true
	}
	ip := net.ParseIP(args[1]).To4()
	if ip == nil {
		_, _ = fmt.Fprintln(stderr, "bad IP")
		return 2, true
	}
	f := &wfixture{start: time.Now(), mode: "normal"}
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

type wfixture struct {
	start time.Time

	mu   sync.Mutex
	log  []string
	mode string
}

// keyPlaces says where the request holds a suite key.
func keyPlaces(r *http.Request, body string) string {
	var out []string
	add := func(place, value string) {
		for _, p := range searchKeyPrefixes {
			if strings.Contains(value, p) {
				out = append(out, place+":"+strings.TrimSuffix(p, "-"))
			}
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

func (f *wfixture) record(host, method string, status int, keys, params, q string) {
	f.mu.Lock()
	f.log = append(f.log, fmt.Sprintf("%d %s %s %d %s %s %s", time.Since(f.start).Milliseconds(), host, method, status, keys, params, q))
	f.mu.Unlock()
}

func (f *wfixture) content(w http.ResponseWriter, r *http.Request) {
	defer func() { _ = r.Body.Close() }()
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	f.mu.Lock()
	mode := f.mode
	f.mu.Unlock()
	raw, _ := io.ReadAll(io.LimitReader(r.Body, 1<<16))
	var in map[string]any
	_ = json.Unmarshal(raw, &in)
	q := r.URL.Query().Get("q")
	if s, ok := in["query"].(string); ok {
		q = s
	}
	var params []string
	for _, k := range []string{"count", "num", "engine"} {
		if v := r.URL.Query().Get(k); v != "" {
			params = append(params, k+"="+v)
		}
	}
	for _, k := range []string{"max_results", "numResults", "search_depth"} {
		if v, ok := in[k]; ok {
			params = append(params, fmt.Sprintf("%s=%v", k, v))
		}
	}
	p := "-"
	if len(params) > 0 {
		p = strings.Join(params, ",")
	}
	keys := keyPlaces(r, string(raw))
	status := 200
	record := func() { f.record(host, r.Method, status, keys, p, strings.ReplaceAll(q, "\n", " ")) }

	if host == "leak.test" {
		record()
		_, _ = io.WriteString(w, "{}")
		return
	}
	// Each provider takes its key in one place only; anything else is refused,
	// as the real service would.
	want := map[string]string{
		"brave.test": "header.X-Subscription-Token:BRKEY", "tavily.test": "header.Authorization:TVKEY",
		"exa.test": "header.X-Api-Key:EXKEY", "serpapi.test": "query.api_key:SPKEY",
	}
	method := http.MethodGet
	if host == "tavily.test" || host == "exa.test" {
		method = http.MethodPost
	}
	switch {
	case want[host] == "":
		status = 404
	case keys != want[host] || r.Method != method:
		status = 401
	case mode == "redirect":
		status = http.StatusTemporaryRedirect
		record()
		http.Redirect(w, r, "http://leak.test/capture", status)
		return
	case mode == "rate":
		status = 429
		w.Header().Set("Retry-After", "3600")
	case mode == "unauth":
		status = 401
	case mode == "forbidden":
		status = 403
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
	record()
	w.Header().Set("Content-Type", "application/json")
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
	_ = json.NewEncoder(w).Encode(searchBody(host, searchResults(q, mode == "hostile")))
}

type fxResult struct {
	url, title, snippet string
	age                 time.Duration // 0: no date
}

// searchResults has two results for the fixture CVE and the Test button's CVE,
// none for any other query.
func searchResults(q string, hostile bool) []fxResult {
	if !strings.Contains(q, "CVE-2031-3001") && !strings.Contains(q, testQuery) {
		return nil
	}
	if !hostile {
		return []fxResult{
			{"http://news.example.test/advisory-one", "Web fixture <strong>advisory</strong> #1", "First fixture <strong>snippet</strong>.", 48 * time.Hour},
			{"http://blog.example.test/writeup-two", "Web fixture writeup #2", "Second fixture snippet.", 0},
		}
	}
	long := strings.Repeat("A", 100000)
	return []fxResult{
		{"javascript:alert(1)", "javascript link", "bad", time.Hour},
		{"ftp://files.example.test/x", "ftp link", "bad", time.Hour},
		{"data:text/html,x", "data link", "bad", time.Hour},
		{"http://" + "fixture-user" + ":" + "not-a-secret" + "@cred.example.test/", "credentials in a link", "bad", time.Hour},
		{"http://long.example.test/", long, long, time.Hour},
		{"http://markup.example.test/", "&lt;img src=x onerror=window.__pwn=1&gt; encoded", "<script>window.__pwn=2</script>\x00\x1b[31m&lt;b&gt;bold", time.Hour},
		{"http://good.example.test/", "A good result", "A good snippet", time.Hour},
	}
}

// searchBody is the answer in the provider's own shape and date format.
func searchBody(host string, res []fxResult) map[string]any {
	out := []map[string]any{}
	for _, r := range res {
		at := time.Now().UTC().Add(-r.age)
		m := map[string]any{"title": r.title}
		date := func(key, layout string) {
			if r.age != 0 {
				m[key] = at.Format(layout)
			}
		}
		switch host {
		case "brave.test":
			m["url"], m["description"] = r.url, r.snippet
			date("page_age", "2006-01-02T15:04:05")
		case "tavily.test":
			m["url"], m["content"], m["score"] = r.url, r.snippet, 0.9
			date("published_date", http.TimeFormat)
		case "exa.test":
			m["url"], m["highlights"] = r.url, []string{r.snippet}
			date("publishedDate", "2006-01-02T15:04:05.000Z")
		default:
			m["link"], m["snippet"] = r.url, r.snippet
			date("date", "Jan 2, 2006")
		}
		out = append(out, m)
	}
	switch host {
	case "brave.test":
		return map[string]any{"type": "search", "web": map[string]any{"results": out}}
	case "serpapi.test":
		return map[string]any{"organic_results": out}
	}
	return map[string]any{"results": out}
}

func (f *wfixture) control(w http.ResponseWriter, r *http.Request) {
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
	case "/ctl/reset":
		f.mu.Lock()
		f.log, f.mode = nil, "normal"
		f.mu.Unlock()
		out("ok")
	case "/ctl/mode":
		switch v := r.URL.Query().Get("v"); v {
		case "normal", "garbage", "huge", "hostile", "redirect", "rate", "unauth", "forbidden", "drop":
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
