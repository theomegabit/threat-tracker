// Package egress is the one HTTP client the worker uses to reach the outside
// world (design §4.6). It talks only to the egress proxy: it refuses to dial
// anything else and fails closed when no proxy is configured. The proxy owns
// the SSRF policy (private ranges, ports, allowlist); this client adds the
// limits that belong to the caller: scheme, redirects, size, time and type.
package egress

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// maxPostBody caps a POST body (a token or session request is a few hundred
// bytes).
const maxPostBody = 64 << 10

// MaxTimeout bounds a request's own Timeout.
const MaxTimeout = 5 * time.Minute

// Limits from design §4.6. They are variables only so the end-to-end suite can
// build a deliberately broken client (brokenclient tag) to prove its checks can
// fail; nothing else changes them.
var (
	maxBody          int64 = 10 << 20
	maxRedirects           = 5
	timeout                = 30 * time.Second
	checkContentType       = true
	checkEncoding          = true
	// checkOrigin makes credential headers stop at the origin they were meant
	// for; false only in the broken build of the sources suite.
	checkOrigin = true
	// rootCAs, when set, replaces the system roots. Only the e2e build sets it
	// (a test server's certificate); a real build always uses the system roots.
	rootCAs *x509.CertPool
)

// proxyErrorHeader is set by the proxy on a request it refused.
const proxyErrorHeader = "X-Smokescreen-Error"

// Errors a caller can test with errors.Is.
var (
	// ErrNoProxy means the proxy environment is missing or unusable. The
	// client never falls back to a direct connection.
	ErrNoProxy = errors.New("egress: no proxy configured (HTTP_PROXY and HTTPS_PROXY are both required)")
	// ErrDenied means the proxy refused the destination.
	ErrDenied = errors.New("egress: the proxy denied the request")
	// ErrTooLarge means the response body, after decompression, passed the cap.
	ErrTooLarge = errors.New("egress: response body is too large")
	// ErrContentType means the response type is not one the caller accepts. The
	// error is a *ContentTypeError; its message never quotes the server's value.
	ErrContentType = errors.New("egress: unexpected content type")
	// ErrScheme means the URL (or a redirect) is not http or https.
	ErrScheme = errors.New("egress: only http and https URLs are allowed")
	// ErrRedirects means the redirect limit was passed.
	ErrRedirects = errors.New("egress: too many redirects")
	// ErrEncoding means the response uses a Content-Encoding the client does
	// not decode: anything other than none, identity or a single gzip.
	ErrEncoding = errors.New("egress: unsupported content encoding")
	// ErrRequest means the request could not be completed (connection, TLS or
	// timeout failure). The cause is wrapped.
	ErrRequest = errors.New("egress: request failed")
)

// ContentTypeError is the error for a response type the caller does not accept.
// Type is the server's Content-Type value: hostile text, kept out of the message
// so it cannot reach a log or a database by accident.
type ContentTypeError struct{ Type string }

// Error is the fixed message; the server's value is in Type only.
func (e *ContentTypeError) Error() string { return ErrContentType.Error() }

// Is makes errors.Is(err, ErrContentType) true for a *ContentTypeError.
func (e *ContentTypeError) Is(target error) bool { return target == ErrContentType }

// StatusError is returned for a response that is not 2xx. RetryAfter is the
// server's Retry-After (zero when absent or unusable).
type StatusError struct {
	Code       int
	RetryAfter time.Duration
}

func (e *StatusError) Error() string { return fmt.Sprintf("egress: unexpected HTTP status %d", e.Code) }

// Response is a fetched body, already limited and type-checked. Status 304 (only
// for a request that sent a validator) has no body.
type Response struct {
	Status      int
	ContentType string
	Body        []byte
	// ETag and LastModified are the response's validators, for the next
	// conditional request.
	ETag         string
	LastModified string
}

// Request is a fetch with the extras a source needs: headers (an auth header,
// never logged) and the validators of the copy the caller already holds.
type Request struct {
	URL    string
	Accept []string
	// AcceptHeader, when set, is sent as the Accept request header instead of
	// the Accept list (some APIs want a vendor type that comes back as plain
	// JSON). The response must still be one of the Accept types.
	AcceptHeader string
	// Headers are added to the request. They may carry a credential: they are
	// sent only to the exact origin of URL (scheme, host and port) and dropped
	// from any redirect hop to another origin, an https to http downgrade on
	// the same host included.
	Headers map[string]string
	// Gate, when set, is entered for the destination of every hop (the first
	// request and each redirect) and left again before the next, so a caller
	// can cap concurrent requests per destination.
	Gate Gate
	// ETag and LastModified make the request conditional; a 304 answer comes
	// back as a Response with Status 304 instead of an error.
	ETag         string
	LastModified string
	// MaxBody, when positive and below the client's own cap, is a smaller cap on
	// the decoded body for this request; the read stops one byte past it.
	MaxBody int64
	// Post, when set, makes the request a POST with this body (for an API that
	// hands out a token or a session). A POST never follows a redirect: the
	// body may carry a credential and must not be sent anywhere but URL.
	Post *Post
	// NoRedirect refuses a redirect answer instead of following it
	// (ErrRedirectRefused): for a caller that counts every request it sends,
	// a followed redirect would be a request it never counted.
	NoRedirect bool
	// Timeout, when positive, replaces the client's 30 s total and 20 s
	// response-header limits for this request (at most MaxTimeout). Only the
	// LLM clients set it: a model may take longer than a feed to answer
	// (design §11.2, the provider's request timeout).
	Timeout time.Duration
}

// Post is the body of a POST request.
type Post struct {
	// ContentType is application/x-www-form-urlencoded or application/json.
	ContentType string
	Body        []byte
}

// ErrPostRedirect is a redirect answered to a POST: it is never followed.
var ErrPostRedirect = errors.New("egress: a POST is never redirected")

// ErrRedirectRefused is a redirect answered to a request made with NoRedirect.
var ErrRedirectRefused = errors.New("egress: redirect refused")

// Gate limits concurrent requests per destination. Enter is called with the
// destination's normalized "host:port" before a request to it and may block; the
// returned function is called when that request has finished.
type Gate interface {
	Enter(ctx context.Context, hostPort string) (leave func(), err error)
}

// canonicalDestinations is true in every real build. The end-to-end suite's
// broken build (TT_E2E_BREAK=dest-canon) clears it to prove the suite notices
// when equivalent spellings of one destination get separate buckets.
var canonicalDestinations = true

// foldFirst is false in every real build. The broken build (TT_E2E_BREAK=
// host-order) sets it to fold case before the IDNA conversion and to send the
// URL as written, the old behaviour, to prove the suite notices.
var foldFirst = false

// Destination returns the one spelling of the "host:port" a URL's request goes
// to, the same for every spelling that reaches the same place: host in lower
// case with at most one trailing dot removed (as the egress proxy reads it), an
// internationalised name in its punycode form, an IP literal in its canonical
// text form (an IPv4-mapped IPv6 address as the IPv4 address), and the port as a
// plain number with the scheme's default filled in. It is only meant for URLs
// that passed checkScheme; for any other it returns a best-effort string.
func Destination(u *url.URL) string {
	if !canonicalDestinations {
		port := u.Port()
		if port == "" {
			port = defaultPort(u.Scheme)
		}
		return net.JoinHostPort(strings.ToLower(u.Hostname()), port)
	}
	host, port, err := canonHostPort(u)
	if err != nil {
		return net.JoinHostPort(strings.ToLower(u.Hostname()), u.Port())
	}
	return net.JoinHostPort(host, port)
}

func defaultPort(scheme string) string {
	if strings.EqualFold(scheme, "https") {
		return "443"
	}
	return "80"
}

// canonHostPort is the canonical form of a URL's host and port, or an error if
// either is not usable (an out-of-range port, a name that is not a valid host).
func canonHostPort(u *url.URL) (host, port string, err error) {
	host, err = canonHost(u.Hostname())
	if err != nil {
		return "", "", err
	}
	port = u.Port()
	if port == "" {
		return host, defaultPort(u.Scheme), nil
	}
	n, perr := strconv.ParseUint(port, 10, 16)
	if perr != nil || n == 0 {
		return "", "", fmt.Errorf("port %q is out of range", port)
	}
	return host, strconv.FormatUint(n, 10), nil
}

// CanonHostPort is canonHostPort for other packages: the host exactly as the
// client sends it and buckets it, and the port as a plain number (the scheme's
// default when the URL has none).
func CanonHostPort(u *url.URL) (host, port string, err error) { return canonHostPort(u) }

// canonHost is the one spelling of a host name used for the request on the
// wire, the per-destination bucket and the origin check. A name with any
// non-ASCII byte is converted to its ASCII (punycode) form first, with the
// strict lookup profile and before any case folding (as net/http does when it
// writes the request), and refused if that fails; only then is the ASCII result
// lower-cased and one trailing dot removed. An IP literal becomes its canonical
// text form (an IPv4-mapped IPv6 address as the IPv4 address, no zone).
func canonHost(raw string) (string, error) {
	if i := strings.IndexByte(raw, '%'); i >= 0 {
		raw = raw[:i] // an IPv6 zone does not change the destination
	}
	if addr, perr := netip.ParseAddr(raw); perr == nil {
		return addr.Unmap().String(), nil
	}
	host := raw
	if foldFirst {
		host = strings.ToLower(host) // broken build only: the old order
	}
	nonASCII := false
	for i := 0; i < len(host); i++ {
		if host[i] >= 0x80 {
			nonASCII = true
			break
		}
	}
	if nonASCII {
		var err error
		if host, err = idna.Lookup.ToASCII(host); err != nil {
			return "", fmt.Errorf("host name: %w", err)
		}
	}
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if err := validHostLabels(host); err != nil {
		return "", err
	}
	return host, nil
}

// validHostLabels checks an ASCII, lower-case host name (one trailing dot
// already removed): 1 to 253 bytes, dot-separated labels of 1 to 63 bytes made
// of letters, digits, hyphen and underscore (underscore is kept because
// container and service names use it), no label starting or ending with a
// hyphen. An empty label ("foo.test..", ".foo") is refused, so canonHost of its
// own output is always the same string.
func validHostLabels(host string) error {
	if host == "" {
		return errors.New("no host")
	}
	if len(host) > 253 {
		return errors.New("host name is too long")
	}
	for _, label := range strings.Split(host, ".") {
		if label == "" || len(label) > 63 {
			return errors.New("host name has an empty or too long label")
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return errors.New("host name label starts or ends with a hyphen")
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' && c != '_' {
				return errors.New("host name has a character a host cannot contain")
			}
		}
	}
	return nil
}

// Origin returns the canonical "scheme://host[:port]" of a URL (the port is left
// out when it is the scheme's default), the one spelling that every URL with
// the same wire origin shares. It is an error for a URL whose scheme is not
// http or https or whose host or port cannot be used.
func Origin(u *url.URL) (string, error) {
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", ErrScheme
	}
	host, port, err := canonHostPort(u)
	if err != nil {
		return "", err
	}
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	if port == defaultPort(scheme) {
		return scheme + "://" + host, nil
	}
	return scheme + "://" + host + ":" + port, nil
}

// rewriteHosts is true in every real build: the URL that is sent carries the
// canonical host. The broken builds (see canonicalDestinations and foldFirst)
// send it as written, as the first rounds did.
func rewriteHosts() bool { return canonicalDestinations && !foldFirst }

// wireURL is a copy of u whose host is the canonical host, so the request that
// is sent, the bucket and the origin check all use the same form. The port is
// kept as a plain number when there is one.
func wireURL(u *url.URL) (*url.URL, error) {
	host, port, err := canonHostPort(u)
	if err != nil {
		return nil, err
	}
	out := *u
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	out.Host = host
	if u.Port() != "" {
		out.Host = host + ":" + port
	}
	return &out, nil
}

// sameOrigin reports whether two URLs have the same scheme, host and port
// (default ports filled in).
func sameOrigin(a, b *url.URL) bool {
	return strings.EqualFold(a.Scheme, b.Scheme) && Destination(a) == Destination(b)
}

// hopState tracks, for one Do call, the credential header names and the gate
// slot held by the hop in flight.
type hopState struct {
	names      []string
	gate       Gate
	leave      func()
	post       bool
	noRedirect bool
}

func (h *hopState) enter(ctx context.Context, u *url.URL) error {
	if h.gate == nil {
		return nil
	}
	leave, err := h.gate.Enter(ctx, Destination(u))
	if err != nil {
		return err
	}
	h.leave = leave
	return nil
}

func (h *hopState) exit() {
	if h.leave != nil {
		h.leave()
		h.leave = nil
	}
}

type hopStateKey struct{}

// Client fetches URLs through the egress proxy and nothing else.
type Client struct {
	http      *http.Client
	long      *http.Client // for Request.Timeout: no header deadline
	userAgent string
}

// New builds a client that uses httpProxy for http URLs and httpsProxy for
// https URLs. Both must be set: a missing one is an error, never a bypass.
// version names the build in the User-Agent.
func New(httpProxy, httpsProxy, version string) (*Client, error) {
	httpURL, err := parseProxy(httpProxy)
	if err != nil {
		return nil, err
	}
	httpsURL, err := parseProxy(httpsProxy)
	if err != nil {
		return nil, err
	}
	allowed := map[string]bool{hostPort(httpURL): true, hostPort(httpsURL): true}

	dialer := &net.Dialer{Timeout: 10 * time.Second}
	transport := &http.Transport{
		// Every request goes to the proxy; NO_PROXY is ignored on purpose.
		Proxy: func(r *http.Request) (*url.URL, error) {
			if r.URL.Scheme == "https" {
				return httpsURL, nil
			}
			return httpURL, nil
		},
		// The only address this client may dial is a proxy. Target hosts are
		// reached through it (absolute-form request or CONNECT), never directly.
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			if !allowed[addr] {
				return nil, fmt.Errorf("egress: refusing to dial %q directly: only the proxy may be dialled", addr)
			}
			return dialer.DialContext(ctx, network, addr)
		},
		OnProxyConnectResponse: func(_ context.Context, _ *url.URL, _ *http.Request, res *http.Response) error {
			if res.StatusCode != http.StatusOK {
				return denied(res)
			}
			return nil
		},
		// Decoding is done in Get, under the size cap, and only for gzip. With
		// the transport's own handling off, no encoding is undone behind our
		// back and none goes unchecked.
		DisableCompression:    true,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 20 * time.Second,
	}
	if rootCAs != nil {
		transport.TLSClientConfig = &tls.Config{RootCAs: rootCAs, MinVersion: tls.VersionTLS12}
	}
	// The same transport without the header deadline, for requests that set
	// their own (longer) Timeout.
	patient := transport.Clone()
	patient.ResponseHeaderTimeout = 0
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout, // covers connecting, redirects and reading the body
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return ErrRedirects
			}
			if err := checkScheme(req.URL); err != nil {
				return err
			}
			if rewriteHosts() {
				w, err := wireURL(req.URL)
				if err != nil {
					return fmt.Errorf("%w: %v", ErrScheme, err)
				}
				req.URL = w
				req.Host = "" // the Host header follows the URL
			}
			hop, _ := req.Context().Value(hopStateKey{}).(*hopState)
			if hop == nil {
				return nil
			}
			if hop.post {
				return ErrPostRedirect
			}
			if hop.noRedirect {
				return ErrRedirectRefused
			}
			// Credentials stay with the exact origin they were meant for. Go
			// copies the first request's headers onto every hop, so the check is
			// made against the first request each time.
			if checkOrigin && !sameOrigin(req.URL, via[0].URL) {
				for _, n := range hop.names {
					req.Header.Del(n)
				}
			}
			// The previous hop is finished: free its destination before waiting
			// for the next one, so a chain never holds one slot while it waits for
			// another.
			hop.exit()
			return hop.enter(req.Context(), req.URL)
		},
	}
	long := *client
	long.Transport = patient
	return &Client{http: client, long: &long, userAgent: userAgent(version)}, nil
}

// NewFromEnv reads the proxy the Compose file gives the worker. Missing
// settings fail closed.
func NewFromEnv(version string) (*Client, error) {
	return New(envProxy("HTTP_PROXY", "http_proxy"), envProxy("HTTPS_PROXY", "https_proxy"), version)
}

func envProxy(names ...string) string {
	for _, name := range names {
		if v := strings.TrimSpace(os.Getenv(name)); v != "" {
			return v
		}
	}
	return ""
}

func parseProxy(raw string) (*url.URL, error) {
	if raw == "" {
		return nil, ErrNoProxy
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "http" || u.Hostname() == "" || u.Port() == "" {
		return nil, fmt.Errorf("%w: unusable proxy address", ErrNoProxy)
	}
	return u, nil
}

func hostPort(u *url.URL) string { return net.JoinHostPort(u.Hostname(), u.Port()) }

func userAgent(version string) string {
	if version == "" {
		version = "dev"
	}
	return "ThreatTracker/" + version + " (+https://github.com/theomegabit/threat-tracker)"
}

func checkScheme(u *url.URL) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return fmt.Errorf("%w: %q", ErrScheme, u.Scheme)
	}
	if u.Hostname() == "" {
		return fmt.Errorf("%w: no host", ErrScheme)
	}
	if u.User != nil {
		return fmt.Errorf("%w: credentials in a URL are not allowed", ErrScheme)
	}
	if _, _, err := canonHostPort(u); err != nil {
		return fmt.Errorf("%w: %v", ErrScheme, err)
	}
	return nil
}

// denied turns a proxy refusal into ErrDenied, keeping the proxy's reason.
func denied(res *http.Response) error {
	if reason := res.Header.Get(proxyErrorHeader); reason != "" {
		return fmt.Errorf("%w: %s", ErrDenied, reason)
	}
	return fmt.Errorf("%w: HTTP %d", ErrDenied, res.StatusCode)
}

// Get fetches rawURL. accept lists the media types the caller will take (for
// example "application/rss+xml"); a response of any other type is refused
// before its body is read. An empty list is an error: callers must say what
// they expect.
func (c *Client) Get(ctx context.Context, rawURL string, accept []string) (*Response, error) {
	return c.Do(ctx, Request{URL: rawURL, Accept: accept})
}

// Do is Get with headers and validators; see Request.
func (c *Client) Do(ctx context.Context, r Request) (*Response, error) {
	accept := r.Accept
	if checkContentType && len(accept) == 0 {
		return nil, errors.New("egress: the caller must list the content types it accepts")
	}
	u, err := url.Parse(r.URL)
	if err != nil {
		return nil, fmt.Errorf("egress: bad URL: %w", err)
	}
	if err := checkScheme(u); err != nil {
		return nil, err
	}
	if rewriteHosts() {
		// One host form for the wire, the bucket and the origin check.
		if u, err = wireURL(u); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrScheme, err)
		}
	}
	var names []string
	for name, value := range r.Headers {
		if !validHeaderField(name, value) {
			// Never quote the value: it may be a credential.
			return nil, fmt.Errorf("egress: header %q is not a valid HTTP header", name)
		}
		names = append(names, name)
	}
	method, reqBody := http.MethodGet, io.Reader(nil)
	if r.Post != nil {
		if r.Post.ContentType != "application/x-www-form-urlencoded" && r.Post.ContentType != "application/json" {
			return nil, errors.New("egress: a POST body must be a form or JSON")
		}
		if len(r.Post.Body) > maxPostBody {
			return nil, errors.New("egress: the POST body is too large")
		}
		method, reqBody = http.MethodPost, bytes.NewReader(r.Post.Body)
	}
	hop := &hopState{names: names, gate: r.Gate, post: r.Post != nil, noRedirect: r.NoRedirect}
	defer hop.exit()
	ctx = context.WithValue(ctx, hopStateKey{}, hop)
	if err := hop.enter(ctx, u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u.String(), reqBody)
	if err != nil {
		return nil, fmt.Errorf("egress: bad request: %w", err)
	}
	if r.Post != nil {
		req.Header.Set("Content-Type", r.Post.ContentType)
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", strings.Join(accept, ", "))
	if r.AcceptHeader != "" && validHeaderValue(r.AcceptHeader) {
		req.Header.Set("Accept", r.AcceptHeader)
	}
	req.Header.Set("Accept-Encoding", "gzip")
	for name, value := range r.Headers {
		req.Header.Set(name, value)
	}
	conditional := false
	if r.ETag != "" && validHeaderValue(r.ETag) {
		req.Header.Set("If-None-Match", r.ETag)
		conditional = true
	}
	if r.LastModified != "" && validHeaderValue(r.LastModified) {
		req.Header.Set("If-Modified-Since", r.LastModified)
		conditional = true
	}

	doer := c.http
	if r.Timeout > 0 && c.long != nil {
		patient := *c.long
		patient.Timeout = min(r.Timeout, MaxTimeout)
		doer = &patient
	}
	resp, err := doer.Do(req) // #nosec G107 G704 -- the URL is the caller's; the proxy enforces the SSRF policy
	if err != nil {
		return nil, unwrap(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.Header.Get(proxyErrorHeader) != "" || resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, denied(resp)
	}
	if resp.StatusCode == http.StatusNotModified && conditional {
		return &Response{Status: resp.StatusCode, ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")}, nil
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &StatusError{Code: resp.StatusCode, RetryAfter: retryAfter(resp.Header.Get("Retry-After"), time.Now())}
	}
	contentType := resp.Header.Get("Content-Type")
	if checkContentType && !typeAccepted(contentType, accept) {
		return nil, &ContentTypeError{Type: contentType}
	}

	// The cap counts decoded bytes: whatever the server claims in
	// Content-Length (or does not), a small compressed bomb stops at the cap.
	reader, err := bodyReader(resp)
	if err != nil {
		return nil, err
	}
	limit := maxBody
	if r.MaxBody > 0 && r.MaxBody < limit {
		limit = r.MaxBody
	}
	body, err := io.ReadAll(io.LimitReader(reader, limit+1))
	if err != nil {
		return nil, unwrap(err)
	}
	if int64(len(body)) > limit {
		return nil, fmt.Errorf("%w (over %d bytes)", ErrTooLarge, limit)
	}
	return &Response{
		Status: resp.StatusCode, ContentType: contentType, Body: body,
		ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified"),
	}, nil
}

// MaxRetryAfter is the longest wait a server can ask for: a larger value, in
// any form, counts as this long, never as none.
const MaxRetryAfter = 24 * time.Hour

// retryAfter reads a Retry-After header: delay-seconds or an HTTP date. An
// absent, unusable or past value is zero; a value over MaxRetryAfter (including
// one too large to parse as a number) is MaxRetryAfter.
func retryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if v[0] >= '0' && v[0] <= '9' || v[0] == '+' {
		digits := strings.TrimLeft(v, "+")
		allDigits := digits != ""
		for i := 0; i < len(digits); i++ {
			if digits[i] < '0' || digits[i] > '9' {
				allDigits = false
				break
			}
		}
		if allDigits {
			secs, err := strconv.ParseInt(digits, 10, 64)
			if err != nil || secs > int64(MaxRetryAfter/time.Second) {
				return MaxRetryAfter // too large for an int64 is still "a very long time"
			}
			return time.Duration(secs) * time.Second
		}
	}
	if t, err := http.ParseTime(v); err == nil {
		d := t.Sub(now)
		switch {
		case d <= 0:
			return 0
		case d > MaxRetryAfter:
			return MaxRetryAfter
		}
		return d
	}
	return 0
}

// validHeaderField reports whether name is a plain header name and value has
// no control characters (so it cannot split the request).
func validHeaderField(name, value string) bool {
	if name == "" {
		return false
	}
	for i := 0; i < len(name); i++ {
		b := name[i]
		if !isTokenByte(b) {
			return false
		}
	}
	return validHeaderValue(value)
}

// isTokenByte reports whether b may appear in an RFC 9110 token.
func isTokenByte(b byte) bool {
	switch {
	case b >= 'a' && b <= 'z', b >= 'A' && b <= 'Z', b >= '0' && b <= '9':
		return true
	}
	return strings.IndexByte("!#$%&'*+-.^_`|~", b) >= 0
}

func validHeaderValue(v string) bool {
	for i := 0; i < len(v); i++ {
		if v[i] < 0x20 && v[i] != '\t' || v[i] == 0x7f {
			return false
		}
	}
	return len(v) <= 4096
}

// bodyReader returns the response body with its Content-Encoding undone. Only
// no encoding, identity, or one gzip is accepted; deflate, brotli, zstd and
// stacked encodings are refused rather than passed on undecoded.
func bodyReader(resp *http.Response) (io.Reader, error) {
	var encodings []string
	for _, v := range resp.Header.Values("Content-Encoding") {
		for _, e := range strings.Split(v, ",") {
			if e = strings.ToLower(strings.TrimSpace(e)); e != "" && e != "identity" {
				encodings = append(encodings, e)
			}
		}
	}
	switch {
	case len(encodings) == 0:
		return resp.Body, nil
	case len(encodings) == 1 && encodings[0] == "gzip":
		zr, err := gzip.NewReader(resp.Body)
		if err != nil {
			return nil, fmt.Errorf("%w (bad gzip data)", ErrEncoding)
		}
		return zr, nil
	}
	if !checkEncoding {
		return resp.Body, nil
	}
	return nil, ErrEncoding
}

// unwrap drops the URL net/http puts in its errors (it can carry a query
// string) and keeps the cause.
func unwrap(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("%w: %w", ErrRequest, ue.Err)
	}
	return fmt.Errorf("%w: %w", ErrRequest, err)
}

func typeAccepted(header string, accept []string) bool {
	media, _, err := mime.ParseMediaType(header)
	if err != nil {
		return false
	}
	for _, want := range accept {
		if strings.EqualFold(strings.TrimSpace(want), media) {
			return true
		}
	}
	return false
}
