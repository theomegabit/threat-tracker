// Package egress is the one HTTP client the worker uses to reach the outside
// world (design §4.6). It talks only to the egress proxy: it refuses to dial
// anything else and fails closed when no proxy is configured. The proxy owns
// the SSRF policy (private ranges, ports, allowlist); this client adds the
// limits that belong to the caller: scheme, redirects, size, time and type.
package egress

import (
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// Limits from design §4.6. They are variables only so the end-to-end suite can
// build a deliberately broken client (brokenclient tag) to prove its checks can
// fail; nothing else changes them.
var (
	maxBody          int64 = 10 << 20
	maxRedirects           = 5
	timeout                = 30 * time.Second
	checkContentType       = true
	checkEncoding          = true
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
	// ErrContentType means the response type is not one the caller accepts.
	ErrContentType = errors.New("egress: unexpected content type")
	// ErrScheme means the URL (or a redirect) is not http or https.
	ErrScheme = errors.New("egress: only http and https URLs are allowed")
	// ErrRedirects means the redirect limit was passed.
	ErrRedirects = errors.New("egress: too many redirects")
	// ErrEncoding means the response uses a Content-Encoding the client does
	// not decode: anything other than none, identity or a single gzip.
	ErrEncoding = errors.New("egress: unsupported content encoding")
)

// StatusError is returned for a response that is not 2xx.
type StatusError struct{ Code int }

func (e *StatusError) Error() string { return fmt.Sprintf("egress: unexpected HTTP status %d", e.Code) }

// Response is a fetched body, already limited and type-checked.
type Response struct {
	Status      int
	ContentType string
	Body        []byte
}

// Client fetches URLs through the egress proxy and nothing else.
type Client struct {
	http      *http.Client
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
	client := &http.Client{
		Transport: transport,
		Timeout:   timeout, // covers connecting, redirects and reading the body
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return ErrRedirects
			}
			return checkScheme(req.URL)
		},
	}
	return &Client{http: client, userAgent: userAgent(version)}, nil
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
	if checkContentType && len(accept) == 0 {
		return nil, errors.New("egress: the caller must list the content types it accepts")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("egress: bad URL: %w", err)
	}
	if err := checkScheme(u); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, fmt.Errorf("egress: bad request: %w", err)
	}
	req.Header.Set("User-Agent", c.userAgent)
	req.Header.Set("Accept", strings.Join(accept, ", "))
	req.Header.Set("Accept-Encoding", "gzip")

	resp, err := c.http.Do(req) // #nosec G107 G704 -- the URL is the caller's; the proxy enforces the SSRF policy
	if err != nil {
		return nil, unwrap(err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.Header.Get(proxyErrorHeader) != "" || resp.StatusCode == http.StatusProxyAuthRequired {
		return nil, denied(resp)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return nil, &StatusError{Code: resp.StatusCode}
	}
	contentType := resp.Header.Get("Content-Type")
	if checkContentType && !typeAccepted(contentType, accept) {
		return nil, fmt.Errorf("%w: %q", ErrContentType, contentType)
	}

	// The cap counts decoded bytes: whatever the server claims in
	// Content-Length (or does not), a small compressed bomb stops at the cap.
	reader, err := bodyReader(resp)
	if err != nil {
		return nil, err
	}
	body, err := io.ReadAll(io.LimitReader(reader, maxBody+1))
	if err != nil {
		return nil, unwrap(err)
	}
	if int64(len(body)) > maxBody {
		return nil, fmt.Errorf("%w (over %d bytes)", ErrTooLarge, maxBody)
	}
	return &Response{Status: resp.StatusCode, ContentType: contentType, Body: body}, nil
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
			return nil, fmt.Errorf("egress: bad gzip response: %w", err)
		}
		return zr, nil
	}
	if !checkEncoding {
		return resp.Body, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrEncoding, strings.Join(encodings, ", "))
}

// unwrap drops the URL net/http puts in its errors (it can carry a query
// string) and keeps the cause.
func unwrap(err error) error {
	var ue *url.Error
	if errors.As(err, &ue) {
		return fmt.Errorf("egress: request failed: %w", ue.Err)
	}
	return fmt.Errorf("egress: request failed: %w", err)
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
