//go:build e2e

package integrations

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// RunE2E runs the fixture of the integrations end-to-end suite: the mock
// provider (mock.test) and the wildcard DNS server of the other suites, so the
// worker reaches it only through the egress proxy. Compiled only with the e2e
// build tag. The second result is false when args is not its command.
//
//	integrations-fixture PUBLIC-IP
//
// Content (port 80, host mock.test):
//
//	/lookup?q=Q[&test=1]   answers {"ok":true}; in mode "status" a 500 and in
//	                       mode "garbage" a 200, both carrying SERVER-SAID-THIS
//
// With FIXTURE_GOLDEN_FEED set to a file, host feeds.test path /golden.xml serves
// that file as an RSS feed: the journey suite's golden corpus (web/e2e/fixtures).
//
// Control (port 9000):
//
//	/ctl/ping
//	/ctl/log               one line per request to /lookup: ms, q, test, status
//	/ctl/reset             clear the log; mode back to normal
//	/ctl/mode?v=M          M: normal | status | garbage
func RunE2E(args []string, _, stderr io.Writer) (int, bool) {
	if len(args) == 0 || args[0] != "integrations-fixture" {
		return 0, false
	}
	if len(args) != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: integrations-fixture PUBLIC-IP")
		return 2, true
	}
	ip := net.ParseIP(args[1]).To4()
	if ip == nil {
		_, _ = fmt.Fprintln(stderr, "bad IP")
		return 2, true
	}
	f := &ifixture{start: time.Now(), mode: "normal"}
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

type ifixture struct {
	start time.Time

	mu   sync.Mutex
	log  []string
	mode string
}

func (f *ifixture) content(w http.ResponseWriter, r *http.Request) {
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if golden := os.Getenv("FIXTURE_GOLDEN_FEED"); golden != "" && host == "feeds.test" && r.URL.Path == "/golden.xml" {
		page, err := os.ReadFile(golden) // #nosec G304 G703 -- e2e-only fixture; the path is the suite's own mount
		if err != nil {
			http.Error(w, "no golden feed", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = w.Write(page) // #nosec G705 -- e2e-only fixture serving the suite's own file // nosemgrep: no-direct-write-to-responsewriter -- e2e-only fixture answer (test build only)
		return
	}
	if host != "mock.test" || r.URL.Path != "/lookup" {
		http.NotFound(w, r)
		return
	}
	f.mu.Lock()
	mode := f.mode
	f.mu.Unlock()
	status, body := 200, `{"ok":true}`
	switch mode {
	case "status":
		status, body = 500, "SERVER-SAID-THIS"
	case "garbage":
		body = "SERVER-SAID-THIS not json"
	}
	f.mu.Lock()
	test := "0"
	if r.URL.Query().Get("test") == "1" {
		test = "1"
	}
	f.log = append(f.log, fmt.Sprintf("%d %s %s %d", time.Since(f.start).Milliseconds(), r.URL.Query().Get("q"), test, status))
	f.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body) // #nosec G705 -- e2e-only fixture // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture answer (test build only)
}

func (f *ifixture) control(w http.ResponseWriter, r *http.Request) {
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
		if v := r.URL.Query().Get("v"); v == "normal" || v == "status" || v == "garbage" {
			f.mu.Lock()
			f.mode = v
			f.mu.Unlock()
			out("ok")
			return
		}
		http.Error(w, "bad mode", http.StatusBadRequest)
	default:
		http.NotFound(w, r)
	}
}
