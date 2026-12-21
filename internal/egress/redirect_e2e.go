//go:build e2e

package egress

import (
	"context"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"time"
)

// runRedirectProof checks, with the real client, where a credential header goes
// when a response redirects. It needs no network: it starts a small proxy and
// three local servers (one TLS) in this process and gives the client names
// (example.com, example.org) that the proxy maps onto them, so a redirect from
// https to http on the very same host name can be tried. Prints PASS/FAIL lines;
// the exit status is non-zero on a FAIL. Compiled only with the e2e build tag.
func runRedirectProof(stdout io.Writer) int {
	seen := &hopLog{got: map[string]string{}}
	plain := httptest.NewServer(seen.handler("http"))
	defer plain.Close()
	secure := httptest.NewTLSServer(seen.handler("https"))
	defer secure.Close()

	pool := x509.NewCertPool()
	pool.AddCert(secure.Certificate())
	rootCAs = pool

	routes := map[string]string{
		"example.com:80": plain.Listener.Addr().String(), "example.com:8080": plain.Listener.Addr().String(),
		"example.org:80":  plain.Listener.Addr().String(),
		"example.com:443": secure.Listener.Addr().String(),
		// Spellings of one host that differ on the wire (see the idn cases).
		"i.test:80": plain.Listener.Addr().String(), "xn--i-9bb.test:80": plain.Listener.Addr().String(),
		"xn--bfa.test:80": plain.Listener.Addr().String(),
	}
	proxy := httptest.NewServer(&proofProxy{routes: routes})
	defer proxy.Close()
	client, err := New(proxy.URL, proxy.URL, "e2e")
	if err != nil {
		_, _ = fmt.Fprintf(stdout, "FAIL cannot build the client: %v\n", err)
		return 1
	}

	const cred = "X-E2E-Credential"
	fail := 0
	report := func(ok bool, label string) {
		if ok {
			_, _ = fmt.Fprintf(stdout, "PASS %s\n", label)
			return
		}
		fail++
		_, _ = fmt.Fprintf(stdout, "FAIL %s\n", label)
	}
	run := func(start string) {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		if _, err := client.Do(ctx, Request{URL: start, Accept: []string{"text/plain"}, Headers: map[string]string{cred: "proof-secret"}}); err != nil {
			_, _ = fmt.Fprintf(stdout, "note: %s: %v\n", start, err)
		}
	}
	has := func(key string) (string, bool) { return seen.lookup(key) }

	run("http://example.com/same")
	v1, ok1 := has("http example.com /same")
	v2, ok2 := has("http example.com /same-next")
	report(ok1 && v1 != "" && ok2 && v2 != "", "a redirect that stays on the same origin keeps the credential")

	run("https://example.com/down")
	v1, ok1 = has("https example.com /down")
	v2, ok2 = has("http example.com /down-next")
	report(ok1 && v1 != "" && ok2 && v2 == "", "https to http on the same host: the second hop carries no credential")

	run("http://example.com/port")
	v1, ok1 = has("http example.com /port")
	v2, ok2 = has("http example.com:8080 /port-next")
	report(ok1 && v1 != "" && ok2 && v2 == "", "same host, another port: the redirect carries no credential")

	run("http://example.com/host")
	v1, ok1 = has("http example.com /host")
	v2, ok2 = has("http example.org /host-next")
	report(ok1 && v1 != "" && ok2 && v2 == "", "another host: the redirect carries no credential")

	// One host form for the wire, the bucket and the origin check. U+0130 (İ)
	// lower-cases to a plain "i" but is a different name once converted to
	// ASCII, so İ.test and i.test are different hosts on the wire.
	idnWire := func(path string) string { // the host the backend was asked for
		for _, h := range []string{"xn--i-9bb.test", "xn--bfa.test", "i.test"} {
			if _, ok := has("http " + h + " " + path); ok {
				return h
			}
		}
		return ""
	}
	run("http://\u0130.test/idn1")
	first := idnWire("/idn1")
	v1, ok1 = has("http " + first + " /idn1")
	v2, ok2 = has("http i.test /idn1-next")
	report(first != "" && first != "i.test" && ok1 && v1 != "" && ok2 && v2 == "", "dotted capital I host (wire name differs from i.test): a redirect to i.test carries no credential")

	run("http://\u0130.test/idn2")
	first = idnWire("/idn2")
	v1, ok1 = has("http " + first + " /idn2")
	v2, ok2 = has("http xn--i-9bb.test /idn2-next")
	report(first == "xn--i-9bb.test" && ok1 && v1 != "" && ok2 && v2 != "", "dotted capital I host and its own ASCII form are one origin on the wire: the credential stays")

	dest := func(h string) string {
		u, _ := url.Parse("http://" + h + "/")
		return Destination(u)
	}
	report(dest("\u0130.test") == dest("xn--i-9bb.test") && dest("\u0130.test") != dest("i.test") && dest("xn--bfa.test") != dest("i.test"),
		"dotted capital I host: same bucket as its ASCII form, not the bucket of i.test")
	return map[bool]int{true: 1, false: 0}[fail > 0]
}

// hopLog records, per request, the value of the credential header it carried.
type hopLog struct {
	mu  sync.Mutex
	got map[string]string
}

func (h *hopLog) lookup(key string) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	v, ok := h.got[key]
	return v, ok
}

func (h *hopLog) handler(scheme string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.mu.Lock()
		h.got[scheme+" "+r.Host+" "+r.URL.Path] = r.Header.Get("X-E2E-Credential")
		h.mu.Unlock()
		redirect := map[string]string{
			"/same": "/same-next", "/down": "http://example.com/down-next",
			"/port": "http://example.com:8080/port-next", "/host": "http://example.org/host-next",
			"/idn1": "http://i.test/idn1-next", "/idn2": "http://xn--i-9bb.test/idn2-next",
		}[r.URL.Path]
		if redirect != "" {
			w.Header().Set("Location", redirect)
			w.WriteHeader(http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/plain")
		_, _ = io.WriteString(w, "ok") // #nosec G705 -- e2e-only, constant body // nosemgrep: no-direct-write-to-responsewriter -- e2e-only fixture (build tag e2e)
	})
}

// proofProxy is a minimal forward proxy: absolute-form GETs and CONNECT, both
// sent to the local server a name is mapped to.
type proofProxy struct{ routes map[string]string }

func (p *proofProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		backend, ok := p.routes[r.Host]
		if !ok {
			http.Error(w, "unknown", http.StatusBadGateway)
			return
		}
		up, err := net.DialTimeout("tcp", backend, 5*time.Second)
		if err != nil {
			http.Error(w, "dial", http.StatusBadGateway)
			return
		}
		hj, ok := w.(http.Hijacker)
		if !ok {
			_ = up.Close()
			return
		}
		down, _, err := hj.Hijack()
		if err != nil {
			_ = up.Close()
			return
		}
		_, _ = io.WriteString(down, "HTTP/1.1 200 Connection Established\r\n\r\n")
		go func() { _, _ = io.Copy(up, down); _ = up.Close() }()
		go func() { _, _ = io.Copy(down, up); _ = down.Close() }()
		return
	}
	backend, ok := p.routes[Destination(r.URL)]
	if !ok {
		http.Error(w, "unknown", http.StatusBadGateway)
		return
	}
	out := r.Clone(r.Context())
	out.RequestURI = ""
	out.URL.Scheme, out.URL.Host = "http", backend
	out.Host = r.URL.Host
	if !strings.Contains(out.Host, ":") && r.URL.Port() == "" {
		out.Host = r.URL.Hostname()
	}
	resp, err := http.DefaultTransport.RoundTrip(out)
	if err != nil {
		http.Error(w, "upstream", http.StatusBadGateway)
		return
	}
	defer func() { _ = resp.Body.Close() }()
	for k, vs := range resp.Header {
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}
