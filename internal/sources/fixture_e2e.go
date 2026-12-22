//go:build e2e

package sources

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// RunE2E runs the fixture the sources end-to-end suite points the worker at: a
// public-looking feed and API server, plus a DNS server that answers every
// *.test name with the fixture's own address. It is compiled only with the e2e
// build tag and never exists in a real image. The second result is false when
// args is not its command.
//
//	sources-fixture PUBLIC-IP
func RunE2E(args []string, _, stderr io.Writer) (int, bool) {
	if len(args) > 0 && args[0] == "enrich-fixture" {
		return runEnrichFixture(args[1:], stderr), true
	}
	if len(args) == 0 || args[0] != "sources-fixture" {
		return 0, false
	}
	if len(args) != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: sources-fixture PUBLIC-IP")
		return 2, true
	}
	ip := net.ParseIP(args[1]).To4()
	if ip == nil {
		_, _ = fmt.Fprintln(stderr, "bad IP")
		return 2, true
	}
	f := &fixture{barriers: map[string]*barrier{}, modes: map[string]mode{}, inflight: map[string]int{}, maxflight: map[string]int{}, token: os.Getenv("FIXTURE_TOKEN")}
	go serveWildcardDNS(ip)
	go func() {
		_ = (&http.Server{Addr: ":80", Handler: f.content(), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe()
	}()
	go func() {
		_ = (&http.Server{Addr: ":9000", Handler: f.control(), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe()
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	<-stop
	return 0, true
}

// mode is a scripted behaviour for one host+path.
type mode struct {
	code       int // 0 = normal
	retryAfter int // seconds, sent as Retry-After when code is set
	delayMs    int
	location   string // sent as Location when code is a redirect
	retryRaw   string // sent as Retry-After verbatim (overrides retryAfter)
}

type fixture struct {
	mu        sync.Mutex
	modes     map[string]mode
	log       []string
	inflight  map[string]int
	maxflight map[string]int
	token     string
	altB      int
	barriers  map[string]*barrier
}

// barrier holds every request to one host until n of them are waiting at once
// (then all go: released) or the timeout passes (then all go: timedOut). It is
// the suite's way to ask "do n requests ever overlap?" without sleeping for a
// guessed time: a client that caps the host at two can never fill a barrier of
// three, and one that does not always can.
type barrier struct {
	n        int
	timeout  time.Duration
	arrived  int // requests that reached it while it was still closed
	released bool
	timedOut bool
	done     chan struct{}
}

// closed reports whether the barrier has let its requests go. The caller holds f.mu.
func (b *barrier) closed() bool { return b.released || b.timedOut }

// hold blocks the caller at the barrier for host, if one is armed and not yet
// done. It must be called without f.mu held.
func (f *fixture) hold(host string) {
	f.mu.Lock()
	b := f.barriers[host]
	if b == nil || b.closed() {
		f.mu.Unlock()
		return
	}
	b.arrived++
	if b.arrived >= b.n {
		b.released = true
		close(b.done)
	}
	f.mu.Unlock()
	select {
	case <-b.done:
	case <-time.After(b.timeout):
		f.mu.Lock()
		if !b.closed() {
			b.timedOut = true
			close(b.done)
		}
		f.mu.Unlock()
	}
}

func hostOnly(r *http.Request) string {
	h := r.Host
	if i := strings.IndexByte(h, ':'); i >= 0 {
		h = h[:i]
	}
	return strings.TrimSuffix(strings.ToLower(h), ".")
}

func (f *fixture) record(r *http.Request) {
	auth := r.Header.Get("Authorization")
	if v := r.Header.Get("X-Api-Key"); v != "" {
		auth = v
	}
	if v := r.Header.Get("ApiKey"); v != "" {
		auth = v
	}
	sum := sha256.Sum256([]byte(auth))
	line := fmt.Sprintf("%s %s %s q=%s inm=%s ims=%s auth=%s ghver=%s", time.Now().UTC().Format(time.RFC3339Nano), hostOnly(r), r.URL.Path, r.URL.RawQuery,
		r.Header.Get("If-None-Match"), r.Header.Get("If-Modified-Since"), authTag(auth, sum), r.Header.Get("X-GitHub-Api-Version"))
	f.mu.Lock()
	f.log = append(f.log, line)
	f.mu.Unlock()
}

func authTag(auth string, sum [32]byte) string {
	if auth == "" {
		return "none"
	}
	return hex.EncodeToString(sum[:4])
}

func (f *fixture) control() http.Handler {
	mux := http.NewServeMux()
	// POST /ctl/mode?host=H&path=P&code=500&retry_after=2&delay_ms=0 ; code=0 clears.
	mux.HandleFunc("/ctl/mode", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		m := mode{}
		m.code, _ = strconv.Atoi(q.Get("code"))
		m.retryAfter, _ = strconv.Atoi(q.Get("retry_after"))
		m.delayMs, _ = strconv.Atoi(q.Get("delay_ms"))
		m.location = q.Get("loc")
		m.retryRaw = q.Get("retry_raw")
		f.mu.Lock()
		f.modes[q.Get("host")+q.Get("path")] = m
		f.mu.Unlock()
		_, _ = io.WriteString(w, "ok\n")
	})
	// POST /ctl/alt?v=N : which version /alt-b.xml serves.
	mux.HandleFunc("/ctl/alt", func(w http.ResponseWriter, r *http.Request) {
		v, _ := strconv.Atoi(r.URL.Query().Get("v"))
		f.mu.Lock()
		f.altB = v
		f.mu.Unlock()
		_, _ = io.WriteString(w, "ok\n")
	})
	// GET /ctl/log?host=H&path=P : the matching request lines.
	mux.HandleFunc("/ctl/log", func(w http.ResponseWriter, r *http.Request) {
		host, path := r.URL.Query().Get("host"), r.URL.Query().Get("path")
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, l := range f.log {
			fields := strings.Fields(l)
			if (host == "" || fields[1] == host) && (path == "" || fields[2] == path) {
				_, _ = io.WriteString(w, l+"\n") // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
			}
		}
	})
	// GET /ctl/maxconc?host=H : the most requests in flight at once to H.
	mux.HandleFunc("/ctl/maxconc", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		_, _ = fmt.Fprintf(w, "%d\n", f.maxflight[r.URL.Query().Get("host")]) // nosemgrep: no-fprintf-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
	})
	// POST /ctl/barrier?host=H&n=3&timeout_ms=10000 : arm a barrier (see barrier).
	mux.HandleFunc("/ctl/barrier", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		n, _ := strconv.Atoi(q.Get("n"))
		ms, _ := strconv.Atoi(q.Get("timeout_ms"))
		if n < 1 || ms < 1 {
			http.Error(w, "bad barrier", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.barriers[q.Get("host")] = &barrier{n: n, timeout: time.Duration(ms) * time.Millisecond, done: make(chan struct{})}
		f.mu.Unlock()
		_, _ = io.WriteString(w, "ok\n")
	})
	// POST /ctl/barrier/release?host=H : let the held requests go now.
	mux.HandleFunc("/ctl/barrier/release", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		if b := f.barriers[r.URL.Query().Get("host")]; b != nil && !b.closed() {
			b.released = true
			close(b.done)
		}
		f.mu.Unlock()
		_, _ = io.WriteString(w, "ok\n")
	})
	// GET /ctl/barrier/status?host=H : "none", or "waiting|released|timedout ARRIVED".
	mux.HandleFunc("/ctl/barrier/status", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		b := f.barriers[r.URL.Query().Get("host")]
		switch {
		case b == nil:
			_, _ = io.WriteString(w, "none\n")
		case b.timedOut:
			_, _ = fmt.Fprintf(w, "timedout %d\n", b.arrived) // nosemgrep: no-fprintf-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
		case b.released:
			_, _ = fmt.Fprintf(w, "released %d\n", b.arrived) // nosemgrep: no-fprintf-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
		default:
			_, _ = fmt.Fprintf(w, "waiting %d\n", b.arrived) // nosemgrep: no-fprintf-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
		}
	})
	mux.HandleFunc("/ctl/reset", func(w http.ResponseWriter, _ *http.Request) {
		f.mu.Lock()
		for _, b := range f.barriers {
			if !b.closed() {
				b.released = true
				close(b.done) // let any held request go
			}
		}
		f.barriers = map[string]*barrier{}
		f.modes, f.log, f.inflight, f.maxflight, f.altB = map[string]mode{}, nil, map[string]int{}, map[string]int{}, 0
		f.mu.Unlock()
		_, _ = io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/ctl/ping", func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, "pong\n") })
	return mux
}

func (f *fixture) content() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := hostOnly(r)
		f.record(r)
		f.mu.Lock()
		f.inflight[host]++
		if f.inflight[host] > f.maxflight[host] {
			f.maxflight[host] = f.inflight[host]
		}
		m := f.modes[host+r.URL.Path]
		f.mu.Unlock()
		defer func() {
			f.mu.Lock()
			f.inflight[host]--
			f.mu.Unlock()
		}()
		f.hold(host)
		if m.delayMs > 0 {
			time.Sleep(time.Duration(m.delayMs) * time.Millisecond)
		}
		if m.code != 0 {
			if m.location != "" {
				w.Header().Set("Location", m.location)
			}
			if m.retryAfter > 0 {
				w.Header().Set("Retry-After", strconv.Itoa(m.retryAfter))
			}
			if m.retryRaw != "" {
				w.Header().Set("Retry-After", m.retryRaw)
			}
			http.Error(w, "scripted", m.code)
			return
		}
		f.mu.Lock()
		alt := f.altB
		f.mu.Unlock()
		serveContent(w, r, f.token, alt)
	})
}

func conditional(w http.ResponseWriter, r *http.Request, etag string) bool {
	w.Header().Set("ETag", etag)
	if r.Header.Get("If-None-Match") == etag {
		w.WriteHeader(http.StatusNotModified)
		return true
	}
	return false
}

func serveContent(w http.ResponseWriter, r *http.Request, token string, altB int) {
	now := time.Now().UTC()
	rfc := func(d time.Duration) string { return now.Add(d).Format(time.RFC1123Z) }
	iso := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	// A fixture response is built from constants and times, never from the request.
	out := func(ctype, body string) {
		w.Header().Set("Content-Type", ctype)
		_, _ = io.WriteString(w, body) // #nosec G705 -- e2e-only fixture, constant content // nosemgrep: no-io-writestring-to-responsewriter, no-direct-write-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
	}
	switch r.URL.Path {
	case "/rss.xml":
		if conditional(w, r, `"rss-v1"`) {
			return
		}
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>Fixture</title><link>https://feeds.test/</link>
<item><title>Fixture RSS item one</title><link>https://feeds.test/post/one?utm_source=newsletter&amp;utm_medium=rss</link><description>&lt;p&gt;Body one&lt;/p&gt;</description><pubDate>`+rfc(-time.Hour)+`</pubDate><guid>one</guid></item>
<item><title>Fixture RSS item two</title><link>https://feeds.test/post/two</link><description>&lt;p onclick="alert(1)"&gt;Two&lt;/p&gt;&lt;script&gt;alert('x')&lt;/script&gt;&lt;style&gt;body{display:none}&lt;/style&gt;&lt;img src="https://tracker.test/pixel.gif"&gt;&lt;a href="javascript:alert(1)"&gt;bad&lt;/a&gt; &lt;a href="https://feeds.test/ok" onmouseover="x()"&gt;ok&lt;/a&gt;&lt;iframe src="https://evil.test/"&gt;&lt;/iframe&gt;</description><pubDate>`+rfc(-2*time.Hour)+`</pubDate><guid>two</guid></item>
<item><title>Item with an absurd past date</title><link>https://feeds.test/post/past</link><description>old</description><pubDate>Mon, 01 Jan 1850 00:00:00 +0000</pubDate><guid>past</guid></item>
<item><title>Item with an absurd future date</title><link>https://feeds.test/post/future</link><description>future</description><pubDate>Fri, 01 Jan 2999 00:00:00 +0000</pubDate><guid>future</guid></item>
</channel></rss>`)
	case "/rss091.xml":
		out("text/xml", `<?xml version="1.0"?><rss version="0.91"><channel><title>Old</title><link>https://feeds.test/</link><description>d</description>
<item><title>Fixture RSS 0.91 item</title><link>https://feeds.test/post/ninety-one</link><description>old style</description></item></channel></rss>`)
	case "/atom.xml":
		out("application/atom+xml", `<?xml version="1.0" encoding="utf-8"?><feed xmlns="http://www.w3.org/2005/Atom"><title>Atom fixture</title><id>urn:atom</id><updated>`+iso(0)+`</updated>
<entry><title>Fixture Atom entry one</title><link href="https://feeds.test/atom/one"/><id>urn:a1</id><updated>`+iso(-time.Hour)+`</updated><summary type="html">&lt;b&gt;atom&lt;/b&gt; one</summary><author><name>Alice</name></author></entry>
<entry><title>Fixture Atom entry two</title><link href="https://feeds.test/atom/two"/><id>urn:a2</id><updated>`+iso(-3*time.Hour)+`</updated><content type="html">&lt;p&gt;atom two&lt;/p&gt;</content></entry></feed>`)
	case "/feed.json":
		out("application/feed+json", `{"version":"https://jsonfeed.org/version/1.1","title":"JSON fixture","items":[
{"id":"j1","url":"https://feeds.test/json/one","title":"Fixture JSON Feed item one","content_html":"<p>json one</p>","date_published":"`+iso(-time.Hour)+`"},
{"id":"j2","url":"https://feeds.test/json/two","title":"Fixture JSON Feed item two","content_text":"json two","date_published":"`+iso(-4*time.Hour)+`"}]}`)
	case "/big.xml":
		var b strings.Builder
		b.WriteString(`<?xml version="1.0"?><rss version="2.0"><channel><title>Big</title><link>https://feeds.test/</link>`)
		for i := 0; i < 1000; i++ {
			fmt.Fprintf(&b, `<item><title>Big item %d</title><link>https://feeds.test/big/%d</link><description>b%d</description><pubDate>%s</pubDate></item>`, i, i, i, rfc(-time.Duration(i)*time.Minute))
		}
		b.WriteString(`</channel></rss>`)
		out("application/rss+xml", b.String())
	case "/synd/a.xml":
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>A</title><link>https://a.test/</link>
<item><title>Syndicated story X</title><link>https://a.test/x?utm_medium=a</link><description>Same body text of story X, long enough to be a real summary.</description><pubDate>`+rfc(-time.Hour)+`</pubDate></item>
<item><title>Story Y</title><link>https://a.test/y</link><description>Why Y matters.</description><pubDate>`+rfc(-2*time.Hour)+`</pubDate></item>
</channel></rss>`)
	case "/synd/b.xml":
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>B</title><link>https://b.test/</link>
<item><title>Syndicated story X</title><link>https://b.test/reprint-of-x</link><description>Same body text of story X, long enough to be a real summary.</description><pubDate>`+rfc(-30*time.Minute)+`</pubDate></item>
<item><title>Story Y, another headline</title><link>https://A.test:443/y?utm_campaign=z&amp;fbclid=1#top</link><description>Different words here.</description><pubDate>`+rfc(-90*time.Minute)+`</pubDate></item>
</channel></rss>`)
	case "/kev.json":
		if conditional(w, r, `"kev-v1"`) {
			return
		}
		d := func(n int) string { return now.AddDate(0, 0, -n).Format("2006-01-02") }
		out("application/json", `{"title":"CISA KEV","catalogVersion":"x","count":3,"vulnerabilities":[
{"cveID":"CVE-2099-0001","vendorProject":"Acme","product":"Widget","vulnerabilityName":"Acme Widget RCE","dateAdded":"`+d(1)+`","shortDescription":"Remote code execution in Widget.","requiredAction":"Apply updates.","dueDate":"`+d(-20)+`","knownRansomwareCampaignUse":"Known","notes":"","cwes":["CWE-78"]},
{"cveID":"CVE-2099-0002","vendorProject":"Globex","product":"Gadget","vulnerabilityName":"Globex Gadget bypass","dateAdded":"`+d(3)+`","shortDescription":"Auth bypass.","requiredAction":"Apply updates.","dueDate":"`+d(-18)+`","knownRansomwareCampaignUse":"Unknown"},
{"cveID":"CVE-2099-0003","vendorProject":"Initech","product":"Thing","vulnerabilityName":"Initech Thing overflow","dateAdded":"`+d(5)+`","shortDescription":"Overflow <script>alert(1)</script>.","requiredAction":"Mitigate.","dueDate":"`+d(-16)+`","knownRansomwareCampaignUse":"Unknown"}]}`)
	case "/rest/json/cves/2.0":
		out("application/json", `{"resultsPerPage":2,"startIndex":0,"totalResults":2,"vulnerabilities":[
{"cve":{"id":"CVE-2099-1001","published":"`+iso(-48*time.Hour)+`","lastModified":"`+iso(-time.Hour)+`","descriptions":[{"lang":"es","value":"hola"},{"lang":"en","value":"A heap overflow in Widget. It allows code execution."}],"metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":9.8,"baseSeverity":"CRITICAL"}}]}}},
{"cve":{"id":"CVE-2099-1002","published":"`+iso(-24*time.Hour)+`","lastModified":"`+iso(-2*time.Hour)+`","descriptions":[{"lang":"en","value":"Information disclosure in Gadget."}],"metrics":{}}}]}`)
	case "/advisories":
		if conditional(w, r, `"ghsa-v1"`) {
			return
		}
		out("application/json; charset=utf-8", `[
{"ghsa_id":"GHSA-aaaa-bbbb-cccc","cve_id":"CVE-2099-2001","html_url":"https://github.com/advisories/GHSA-aaaa-bbbb-cccc","summary":"Prototype pollution in lib-one","description":"Details.","severity":"high","published_at":"`+iso(-5*time.Hour)+`","vulnerabilities":[{"package":{"ecosystem":"npm","name":"lib-one"},"vulnerable_version_range":"<1.2.3"}]},
{"ghsa_id":"GHSA-dddd-eeee-ffff","cve_id":null,"html_url":"https://github.com/advisories/GHSA-dddd-eeee-ffff","summary":"Path traversal in lib-two","description":"More.","severity":"moderate","published_at":"`+iso(-6*time.Hour)+`","vulnerabilities":[]}]`)
	case "/v1/alerts":
		if token == "" || r.Header.Get("Authorization") != "Bearer "+token {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		out("application/json", `{"data":[
{"headline":"Fixture alert one","url":"https://api.test/alerts/1?utm_source=x","published_at":"`+iso(-time.Hour)+`","description":"<p>alert <b>one</b></p>"},
{"headline":"Fixture alert two","url":"https://api.test/alerts/2","published_at":`+strconv.FormatInt(now.Add(-2*time.Hour).Unix(), 10)+`,"description":"alert two"},
{"headline":"Fixture alert three","url":"/alerts/3","published_at":"2020-01-02","description":"alert three"}],"meta":{"x":1}}`)
	case "/sink.json":
		out("application/json", `{"data":[]}`)
	case "/echo-status.json", "/echo-type.json":
		// Deliberately hostile: the server repeats the credential it was sent in
		// its error answer (the body and a header for a bad status; the
		// Content-Type for a 200). Whatever the worker stores for the failed run
		// must not contain it, however short it is.
		cred := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if r.URL.Path == "/echo-type.json" {
			w.Header().Set("Content-Type", "text/x-echo-"+cred)
			_, _ = io.WriteString(w, "echo")
			return
		}
		w.Header().Set("X-Echo", cred)
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = io.WriteString(w, "echo "+cred) // #nosec G705 -- e2e-only fixture // nosemgrep: no-io-writestring-to-responsewriter, no-direct-write-to-responsewriter -- e2e-only fixture server (build tag e2e)
	case "/query.xml":
		// Same page, different value of a parameter the site uses to pick content.
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>Q</title><link>https://q.test/</link>
<item><title>Query item one</title><link>https://q.test/page?rss=1&amp;feedname=a&amp;utm_source=x</link><description>First page.</description></item>
<item><title>Query item two</title><link>https://q.test/page?rss=2&amp;feedname=a</link><description>Second page.</description></item>
<item><title>Query item three</title><link>https://q.test/page?feedtype=atom</link><description>Third page.</description></item></channel></rss>`)
	case "/query2.xml":
		// Links that differ only in a component Go's query parser rejects or
		// splits on (";", a malformed "%" escape) are different pages; links that
		// differ only in tracking parameters are one.
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>Q2</title><link>https://q2.test/</link>
<item><title>Semicolon alpha</title><link>https://q2.test/item?id=alpha;one</link><description>Page alpha.</description></item>
<item><title>Semicolon beta</title><link>https://q2.test/item?id=beta;two</link><description>Page beta.</description></item>
<item><title>Escape a</title><link>https://q2.test/bad?id=a%zz</link><description>Page a.</description></item>
<item><title>Escape b</title><link>https://q2.test/bad?id=b%zz</link><description>Page b.</description></item>
<item><title>Tracked one</title><link>https://q2.test/t?utm_source=x&amp;id=7&amp;gclid=1</link><description>Page seven.</description></item>
<item><title>Tracked two</title><link>https://q2.test/t?id=7&amp;fbclid=9</link><description>Page seven again.</description></item></channel></rss>`)
	case "/query3.xml":
		// Keys that are the same once decoded (x and %78, x+ and x%20) in a
		// different written order: a server that takes the first value serves
		// a different page for each order, so these are four items.
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>Q3</title><link>https://q3.test/</link>
<item><title>Order one</title><link>https://q3.test/p?x=a&amp;%78=b</link><description>Order one page.</description></item>
<item><title>Order two</title><link>https://q3.test/p?%78=b&amp;x=a</link><description>Order two page.</description></item>
<item><title>Plus one</title><link>https://q3.test/p?x+=a&amp;x%20=b</link><description>Plus one page.</description></item>
<item><title>Plus two</title><link>https://q3.test/p?x%20=b&amp;x+=a</link><description>Plus two page.</description></item></channel></rss>`)
	case "/host.xml":
		// A dotted capital I (U+0130) is not the letter i: IDNA turns it into
		// xn--i-9bb, so these are two hosts and two items.
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>H</title><link>https://h.test/</link>
<item><title>Dotted I host</title><link>http://İ.test/item</link><description>Dotted capital I.</description></item>
<item><title>Plain i host</title><link>http://i.test/item</link><description>Plain i.</description></item></channel></rss>`)
	case "/long.xml":
		// Two entries with the same title and the same first 2000+ characters of
		// body; only the very end differs.
		head := strings.Repeat("The same long opening paragraph. ", 120)
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>L</title><link>https://long.test/</link>
<item><title>Long story</title><link>https://long.test/a</link><description>`+head+`Ending ALPHA.</description></item>
<item><title>Long story</title><link>https://long.test/b</link><description>`+head+`Ending BETA.</description></item></channel></rss>`)
	case "/alt-a.xml":
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>AltA</title><link>https://alt.test/</link>
<item><title>Alt story</title><link>https://alt.test/one</link><description>Alt body, first version.</description></item></channel></rss>`)
	case "/alt-b.xml":
		// Version 1: the same story under another URL (a content duplicate).
		// Version 2: that other URL again, but the text has changed.
		title, body := "Alt story", "Alt body, first version."
		if altB >= 2 {
			title, body = "Alt story, updated", "Alt body, rewritten after the fact."
		}
		out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>AltB</title><link>https://alt.test/</link>
<item><title>`+title+`</title><link>https://alt.test/two</link><description>`+body+`</description></item></channel></rss>`)
	case "/not-a-feed.xml":
		out("application/rss+xml", `<html>this is not a feed`)
	case "/garbage.json":
		out("application/json", `{"vulnerabilities": [ {{{ nope`)
	default:
		switch {
		case strings.HasPrefix(r.URL.Path, "/cap/"):
			n := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/cap/"), ".xml")
			out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>Cap `+htmlText(n)+`</title><link>https://cap.test/</link>  // nosemgrep: raw-html-format -- e2e-only fixture server (build tag e2e), never in a real image
<item><title>Cap item `+htmlText(n)+`</title><link>https://cap.test/item/`+htmlText(n)+`</link><description>cap</description></item></channel></rss>`)
		case strings.HasPrefix(r.URL.Path, "/flaky/"):
			n := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, "/flaky/"), ".xml")
			out("application/rss+xml", `<?xml version="1.0"?><rss version="2.0"><channel><title>Flaky</title><link>https://flaky.test/</link>  // nosemgrep: raw-html-format -- e2e-only fixture server (build tag e2e), never in a real image
<item><title>Flaky item `+htmlText(n)+`</title><link>https://flaky.test/item/`+htmlText(n)+`</link><description>flaky</description></item></channel></rss>`)
		default:
			http.NotFound(w, r)
		}
	}
}

// serveWildcardDNS answers every A query with ip (and an empty answer for other
// types), so any *.test name reaches the fixture.
func serveWildcardDNS(ip net.IP) {
	pc, err := net.ListenPacket("udp", ":53")
	if err != nil {
		return
	}
	buf := make([]byte, 512)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		q := buf[:n]
		if n < 17 {
			continue
		}
		i := 12
		for i < n && q[i] != 0 {
			i += int(q[i]) + 1
		}
		if i+5 > n {
			continue
		}
		qEnd := i + 5
		qtype := binary.BigEndian.Uint16(q[i+1:])
		reply := append([]byte{}, q[:qEnd]...)
		reply[2], reply[3] = 0x81, 0x80
		for j := 6; j < 12; j++ {
			reply[j] = 0
		}
		if qtype == 1 {
			reply[7] = 1
			reply = append(reply, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
			reply = append(reply, ip...)
		}
		_, _ = pc.WriteTo(reply, from)
	}
}

// ServeWildcardDNS answers every A query with ip, on UDP port 53, for other
// end-to-end fixtures (compiled only with the e2e build tag).
func ServeWildcardDNS(ip net.IP) { serveWildcardDNS(ip) }
