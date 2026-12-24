//go:build e2e

package integrations

import (
	"encoding/base64"
	"encoding/json"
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

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// RunDiscussionE2E runs the fixture of the discussion end-to-end suite: fake
// Hacker News, Bluesky (public and signed-in), Mastodon, Reddit (token and API)
// and X, all behind the wildcard DNS server of the other suites. Compiled only
// with the e2e build tag. The second result is false when args is not its
// command.
//
//	discussion-fixture PUBLIC-IP
//
// Content (port 80, by Host): hn.test, bskypublic.test, bskyauth.test,
// reddittoken.test, redditapi.test, x.test, mastodon.test; leak.test records
// anything that reaches it. One line per request goes to the log:
//
//	ms host method auth status query      (auth is 1 when an Authorization header
//	                                       was present; its value is never kept)
//
// Posts exist for the queries that contain CVE-2031-3001 (two each) and
// "threatintel" (two each, for the social feed); other queries find nothing.
//
// Control (port 9000):
//
//	/ctl/ping, /ctl/log, /ctl/reset (log, mode and counters cleared)
//	/ctl/mode?v=M     normal | garbage | huge | hostile | redirect | rate
//	/ctl/revoke       the Reddit and Bluesky tokens issued so far stop working (401)
//	/ctl/issued       "reddit N bluesky M": tokens issued since the last reset
func RunDiscussionE2E(args []string, _, stderr io.Writer) (int, bool) {
	if len(args) == 0 || args[0] != "discussion-fixture" {
		return 0, false
	}
	if len(args) != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: discussion-fixture PUBLIC-IP")
		return 2, true
	}
	ip := net.ParseIP(args[1]).To4()
	if ip == nil {
		_, _ = fmt.Fprintln(stderr, "bad IP")
		return 2, true
	}
	f := &dfixture{start: time.Now(), mode: "normal", valid: map[string]bool{}}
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

type dfixture struct {
	start time.Time

	mu      sync.Mutex
	log     []string
	mode    string
	valid   map[string]bool // tokens issued and not revoked
	reddit  int
	bluesky int
}

func (f *dfixture) record(host, method string, auth bool, status int, q string) {
	a := 0
	if auth {
		a = 1
	}
	f.mu.Lock()
	f.log = append(f.log, fmt.Sprintf("%d %s %s %d %d %s", time.Since(f.start).Milliseconds(), host, method, a, status, q))
	f.mu.Unlock()
}

func (f *dfixture) tokenOK(r *http.Request, prefix string) bool {
	tok := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	f.mu.Lock()
	defer f.mu.Unlock()
	return strings.HasPrefix(tok, prefix) && f.valid[tok]
}

// n is how many posts the query has, and the first index of its ids.
func postsFor(q string) (n, base int) {
	switch {
	case strings.Contains(q, "CVE-2031-3001"):
		return 2, 1
	case strings.Contains(q, "threatintel"):
		return 2, 11
	}
	return 0, 0
}

func huge(n int) string { return strings.Repeat("A", n) }

func (f *dfixture) content(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	f.mu.Lock()
	mode := f.mode
	f.mu.Unlock()
	hasAuth := r.Header.Get("Authorization") != ""
	q := r.URL.Query().Get("q")
	if q == "" {
		q = r.URL.Query().Get("query")
	}
	status := 200
	var body any
	raw := ""
	finish := func() {
		f.record(host, r.Method, hasAuth, status, strings.ReplaceAll(q, "\n", " "))
		switch {
		case status == 429:
			w.Header().Set("Retry-After", "3600")
			w.WriteHeader(status)
		case raw != "":
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = io.WriteString(w, raw) // #nosec G705 -- e2e-only fixture // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture answer (test build only)
		default:
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_ = json.NewEncoder(w).Encode(body)
		}
	}
	defer func() { _ = r.Body.Close() }()

	switch host {
	case "leak.test":
		status, body = 200, map[string]any{}
		finish()
		return
	case "reddittoken.test", "bskyauth.test":
		if r.Method == http.MethodPost && mode == "redirect" {
			f.record(host, r.Method, hasAuth, 307, "")
			http.Redirect(w, r, "http://leak.test/capture", http.StatusTemporaryRedirect)
			return
		}
	}
	if mode == "rate" && !strings.HasSuffix(host, "token.test") && r.Method == http.MethodGet {
		status = 429
		finish()
		return
	}
	switch mode {
	case "garbage":
		if r.Method == http.MethodGet {
			raw = "SERVER-SAID-THIS not json"
			finish()
			return
		}
	case "huge":
		if r.Method == http.MethodGet {
			raw = `{"hits":[],"posts":[],"statuses":[],"data":[` + strings.Repeat(`"`+huge(1000)+`",`, 2200) + `"x"]}`
			finish()
			return
		}
	}
	hostile := mode == "hostile"
	n, base := postsFor(q)

	switch host {
	case "reddittoken.test":
		user, pass, ok := r.BasicAuth()
		if r.Method != http.MethodPost || !ok || user == "" || pass == "" {
			status, body = 401, map[string]string{"error": "invalid_client"}
			break
		}
		f.mu.Lock()
		f.reddit++
		tok := fmt.Sprintf("RT-%d-%d", f.reddit, time.Now().UnixNano())
		f.valid[tok] = true
		f.mu.Unlock()
		body = map[string]any{"access_token": tok, "token_type": "bearer", "expires_in": 86400, "scope": "*"}
	case "bskyauth.test":
		if strings.HasSuffix(r.URL.Path, "createSession") {
			var in struct{ Identifier, Password string }
			if json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in) != nil || in.Identifier == "" || in.Password == "" {
				status, body = 401, map[string]string{"error": "AuthenticationRequired"}
				break
			}
			f.mu.Lock()
			f.bluesky++
			hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none"}`))
			pl := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(2*time.Hour).Unix())))
			tok := fmt.Sprintf("%s.%s.s%d", hdr, pl, f.bluesky)
			f.valid[tok] = true
			f.mu.Unlock()
			body = map[string]string{"accessJwt": tok, "handle": "fx.bsky.social"}
			break
		}
		if !f.tokenOK(r, "ey") {
			status, body = 401, map[string]string{"error": "ExpiredToken"}
			break
		}
		body = blueskyBody(q, n, base, hostile)
	case "bskypublic.test":
		body = blueskyBody(q, n, base, hostile)
	case "redditapi.test":
		if !f.tokenOK(r, "RT-") || r.Header.Get("User-Agent") == "" {
			status, body = 401, map[string]string{"message": "Unauthorized"}
			break
		}
		kids := []map[string]any{}
		sub := ""
		if strings.HasPrefix(r.URL.Path, "/r/") {
			sub = strings.Split(r.URL.Path, "/")[2]
		}
		for i := 0; i < n; i++ {
			link := fmt.Sprintf("/r/netsec/comments/fx%d/fixture_post/", base+i)
			if sub != "" {
				link = fmt.Sprintf("/r/%s/comments/fx%d/fixture_sub_post/", sub, base+i)
			}
			title := fmt.Sprintf("Reddit fixture %s #%d", q, base+i)
			if hostile && i == 0 {
				link, title = "javascript:alert(1)", "<img src=x onerror=alert(1)>"
			}
			if hostile && i == 1 {
				title = huge(100000)
			}
			kids = append(kids, map[string]any{"data": map[string]any{"permalink": link, "title": title, "author": "rfx", "score": 40 + i, "created_utc": float64(time.Now().Add(-time.Hour).Unix())}})
		}
		body = map[string]any{"data": map[string]any{"children": kids}}
	case "x.test":
		if !f.tokenOK2(r, "XT") {
			status, body = 401, map[string]string{"title": "Unauthorized"}
			break
		}
		data := []map[string]any{}
		for i := 0; i < n; i++ {
			id := strconv.Itoa(1700000000000000 + base + i)
			text := fmt.Sprintf("X fixture %s #%d", q, base+i)
			if hostile && i == 0 {
				id = "12abc"
			}
			if hostile && i == 1 {
				text = huge(100000)
			}
			data = append(data, map[string]any{"id": id, "text": text, "created_at": time.Now().Add(-time.Hour).Format(time.RFC3339), "author_id": "u1", "public_metrics": map[string]any{"like_count": 7 + i}})
		}
		body = map[string]any{"data": data, "includes": map[string]any{"users": []map[string]string{{"id": "u1", "username": "fxuser"}}}}
	case "mastodon.test":
		if !f.tokenOK2(r, "MT") {
			status, body = 401, map[string]string{"error": "The access token is invalid"}
			break
		}
		st := []map[string]any{}
		for i := 0; i < n; i++ {
			u := fmt.Sprintf("http://mastodon.test/@fx/%d", 109000+base+i)
			content := fmt.Sprintf("<p>Mastodon fixture <b>%s</b> #%d</p>", q, base+i) // nosemgrep: raw-html-format -- e2e-only fake API: the HTML is a JSON string field the client strips, never rendered
			if hostile && i == 0 {
				u, content = "javascript:alert(document.domain)", "<script>alert(1)</script>\x00\x1b[31mred"
			}
			if hostile && i == 1 {
				content = "\x1b[31m\x00<p>" + huge(100000) + "</p>"
			}
			st = append(st, map[string]any{"url": u, "content": content, "created_at": time.Now().Add(-time.Hour).Format(time.RFC3339), "favourites_count": 3 + i, "account": map[string]string{"acct": "fx@mastodon.test"}})
		}
		body = map[string]any{"statuses": st}
	case "hn.test":
		hits := []map[string]any{}
		for i := 0; i < n; i++ {
			id := strconv.Itoa(9000000 + base + i)
			title := fmt.Sprintf("HN fixture %s #%d", q, base+i)
			if hostile && i == 0 {
				id = "abc"
			}
			if hostile && i == 1 {
				title = "<b>" + huge(100000) + "</b>"
			}
			hits = append(hits, map[string]any{"objectID": id, "title": title, "author": "hnfx", "points": 100 + i, "created_at_i": time.Now().Add(-time.Hour).Unix()})
		}
		body = map[string]any{"hits": hits}
	default:
		status, body = 404, map[string]string{"error": "no such host"}
	}
	finish()
}

// tokenOK2 accepts the fixed-form API tokens of X ("XT-...") and Mastodon
// ("MT-...") that the suite writes into the secret files.
func (f *dfixture) tokenOK2(r *http.Request, name string) bool {
	got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
	return strings.HasPrefix(got, name+"-") && len(got) > 10
}

func blueskyBody(q string, n, base int, hostile bool) map[string]any {
	posts := []map[string]any{}
	for i := 0; i < n; i++ {
		handle, text := "fx.bsky.social", fmt.Sprintf("Bluesky fixture %s #%d", q, base+i)
		if hostile && i == 0 {
			handle = "<script>.x"
		}
		if hostile && i == 1 {
			text = huge(100000)
		}
		posts = append(posts, map[string]any{
			"uri":    fmt.Sprintf("at://did:plc:fx/app.bsky.feed.post/3kfx%d", base+i),
			"author": map[string]string{"handle": handle}, "likeCount": 5 + i,
			"record": map[string]any{"text": text, "createdAt": time.Now().Add(-time.Hour).Format(time.RFC3339)},
		})
	}
	return map[string]any{"posts": posts}
}

func (f *dfixture) control(w http.ResponseWriter, r *http.Request) {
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
		f.log, f.mode, f.reddit, f.bluesky = nil, "normal", 0, 0
		f.mu.Unlock()
		out("ok")
	case "/ctl/revoke":
		f.mu.Lock()
		f.valid = map[string]bool{}
		f.mu.Unlock()
		out("ok")
	case "/ctl/issued":
		f.mu.Lock()
		defer f.mu.Unlock()
		out(fmt.Sprintf("reddit %d bluesky %d", f.reddit, f.bluesky))
	case "/ctl/mode":
		switch v := r.URL.Query().Get("v"); v {
		case "normal", "garbage", "huge", "hostile", "redirect", "rate":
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
