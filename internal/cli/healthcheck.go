package cli

import (
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strings"
	"time"
)

// healthCheckTimeout bounds the probe so a hung web container fails fast.
const healthCheckTimeout = 3 * time.Second

// runHealthcheck probes the local web server. It runs inside the distroless
// image, so it must not rely on a shell, curl or wget.
func runHealthcheck(args []string, stderr io.Writer) int {
	worker := len(args) == 1 && args[0] == "--worker"
	if len(args) > 0 && !worker {
		writef(stderr, "usage: threattracker healthcheck [--worker]\n")
		return 2
	}
	if worker {
		addr := os.Getenv("TT_WORKER_HEALTH_LISTEN")
		if addr == "" {
			addr = "127.0.0.1:8081"
		}
		return probeHealth("http://"+addr+"/healthz", stderr)
	}
	port, err := listenPort()
	if err != nil {
		writef(stderr, "healthcheck: %v\n", err)
		return 1
	}

	return probeHealth("https://127.0.0.1:"+port+"/healthz", stderr)
}

func probeHealth(url string, stderr io.Writer) int {
	transport := http.DefaultTransport.(*http.Transport).Clone()
	// Only the fixed loopback HTTPS probe skips certificate verification.
	if strings.HasPrefix(url, "https://127.0.0.1:") {
		// nosemgrep: problem-based-packs.insecure-transport.go-stdlib.bypass-tls-verification.bypass-tls-verification -- loopback-only probe of our own self-signed cert
		transport.TLSClientConfig = &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: true} // #nosec G402 -- loopback liveness only, including self-signed mode
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport,
		Timeout: healthCheckTimeout,
		// Judge the response to the probe itself: a redirect means the health
		// endpoint is misconfigured, not that a later URL is healthy.
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}

	resp, err := client.Get(url) // #nosec G107 G704 -- URL targets a local health endpoint only
	if err != nil {
		writef(stderr, "healthcheck: %v\n", err)
		return 1
	}
	// Draining and closing the body are best effort: only the status is judged.
	defer func() { _ = resp.Body.Close() }()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 256))

	if resp.StatusCode != http.StatusOK {
		writef(stderr, "healthcheck: %s returned %s: %s\n", url, resp.Status, strings.TrimSpace(string(body)))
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
