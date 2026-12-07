package cli

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"
)

// healthCheckTimeout bounds the probe so a hung web container fails fast.
const healthCheckTimeout = 3 * time.Second

// runHealthcheck probes the local web server. It runs inside the distroless
// image, so it must not rely on a shell, curl or wget.
func runHealthcheck(stderr io.Writer) int {
	port, err := listenPort()
	if err != nil {
		writef(stderr, "healthcheck: %v\n", err)
		return 1
	}

	url := "http://127.0.0.1:" + port + "/healthz"
	client := &http.Client{
		Timeout: healthCheckTimeout,
		// Judge the response to the probe itself: a redirect means the health
		// endpoint is misconfigured, not that a later URL is healthy.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Get(url) // #nosec G107 -- loopback URL derived from TT_LISTEN, not user input
	if err != nil {
		writef(stderr, "healthcheck: %v\n", err)
		return 1
	}
	// Draining and closing the body are best effort: only the status is judged.
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, resp.Body)

	if resp.StatusCode != http.StatusOK {
		writef(stderr, "healthcheck: %s returned %s\n", url, resp.Status)
		return 1
	}
	return 0
}

// listenAddr returns TT_LISTEN or DefaultListen.
func listenAddr() string {
	if addr := os.Getenv(listenEnv); addr != "" {
		return addr
	}
	return DefaultListen
}

// listenPort returns just the port of listenAddr, for the loopback probe.
func listenPort() (string, error) {
	_, port, err := net.SplitHostPort(listenAddr())
	if err != nil {
		return "", fmt.Errorf("%s: %w", listenEnv, err)
	}
	return port, nil
}
