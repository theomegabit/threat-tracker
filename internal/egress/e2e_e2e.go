//go:build e2e

package egress

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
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
	"sync/atomic"
	"syscall"
	"time"
)

// RunE2E runs the commands the egress end-to-end suite needs inside images it
// builds with the e2e tag: a probe that uses the real worker client, a bare
// TCP dial, and a fixture server (HTTP plus a small DNS server). The second
// result is false when args is not one of them. Never compiled into a real
// image.
func RunE2E(args []string, stdout, stderr io.Writer) (int, bool) {
	if len(args) == 0 {
		return 0, false
	}
	switch args[0] {
	case "egress-fetch":
		return runFetch(args[1:], stdout, stderr), true
	case "egress-dial":
		return runDial(args[1:], stdout, stderr), true
	case "egress-fixture":
		return runFixture(args[1:], stderr), true
	case "egress-redirect-proof":
		return runRedirectProof(stdout), true
	}
	return 0, false
}

// runFetch: egress-fetch URL [ACCEPTED-TYPE...]. Prints "OK ..." or "ERR ...".
func runFetch(args []string, stdout, stderr io.Writer) int {
	if len(args) < 1 {
		_, _ = fmt.Fprintln(stderr, "usage: egress-fetch URL [TYPE...]")
		return 2
	}
	if os.Getenv("TT_E2E_RAW_HOST") == "1" {
		// Send the host exactly as written (a trailing dot, odd case), so a test
		// can show what the proxy itself does with such a name. The client
		// normally sends its canonical form. Never compiled into a real image.
		canonicalDestinations = false
	}
	client, err := NewFromEnv("e2e")
	if err != nil {
		_, _ = fmt.Fprintf(stdout, "ERR %v\n", err)
		return 1
	}
	accept := args[1:]
	if len(accept) == 0 {
		accept = []string{"application/rss+xml"}
	}
	start := time.Now()
	resp, err := client.Get(context.Background(), args[0], accept)
	if err != nil {
		_, _ = fmt.Fprintf(stdout, "ERR after=%ds %v\n", int(time.Since(start).Seconds()), err)
		return 1
	}
	sum := sha256.Sum256(resp.Body)
	head := string(resp.Body)
	if len(head) > 160 {
		head = head[:160]
	}
	_, _ = fmt.Fprintf(stdout, "OK status=%d bytes=%d sha=%s body=%q\n", resp.Status, len(resp.Body), hex.EncodeToString(sum[:4]), head)
	return 0
}

// runDial: egress-dial HOST:PORT. Exit 0 only if a TCP connection opens.
func runDial(args []string, stdout, _ io.Writer) int {
	if len(args) != 1 {
		return 2
	}
	conn, err := net.DialTimeout("tcp", args[0], 4*time.Second)
	if err != nil {
		_, _ = fmt.Fprintf(stdout, "DIAL-FAIL %v\n", err)
		return 1
	}
	_ = conn.Close()
	_, _ = fmt.Fprintln(stdout, "DIAL-OK")
	return 0
}

// runFixture: egress-fixture MARKER PORT[,PORT...] [DNS-PUBLIC-IP DNS-PRIVATE-IP].
// With the two IPs it also answers DNS on UDP 53 for public.test, private.test
// and rebind.test (public on the 1st, 3rd... lookup, private on the 2nd, 4th...,
// counted across all the r1..r6.rebind.test names together; each of the names
// x1..x3.rebind.test has its own count, so the same name answers public first and
// private on its next lookup).
func runFixture(args []string, stderr io.Writer) int {
	if len(args) != 2 && len(args) != 4 {
		_, _ = fmt.Fprintln(stderr, "usage: egress-fixture MARKER PORTS [DNS-PUBLIC-IP DNS-PRIVATE-IP]")
		return 2
	}
	marker := args[0]
	mux := fixtureMux(marker)
	for _, p := range strings.Split(args[1], ",") {
		if _, err := strconv.Atoi(p); err != nil {
			_, _ = fmt.Fprintf(stderr, "bad port %q\n", p)
			return 2
		}
		srv := &http.Server{Addr: ":" + p, Handler: mux, ReadHeaderTimeout: 5 * time.Second}
		go func() { _ = srv.ListenAndServe() }()
	}
	if len(args) == 4 {
		go serveDNS(net.ParseIP(args[2]).To4(), net.ParseIP(args[3]).To4())
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	<-stop
	return 0
}

func fixtureMux(marker string) *http.ServeMux {
	mux := http.NewServeMux()
	feed := func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = fmt.Fprintf(w, "<rss>%s</rss>", marker) // nosemgrep: no-fprintf-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
	}
	mux.HandleFunc("/", feed)
	mux.HandleFunc("/feed", feed)
	// A real (tiny) RSS feed whose one item names the host that served it, so a source
	// pointed at a private fixture shows by its ingested item whether the request got
	// through (the security suite). The marker is a fixed command-line argument.
	mux.HandleFunc("/rss", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = fmt.Fprintf(w, `<?xml version="1.0"?><rss version="2.0"><channel><title>Fixture</title><link>https://fixture.example/</link><item><title>%s item</title><link>https://fixture.example/%s</link><description>served by %s</description></item></channel></rss>`, marker, strings.ToLower(marker), marker) // nosemgrep: no-fprintf-to-responsewriter, raw-html-format -- e2e-only fixture server (build tag e2e), never in a real image
	})
	mux.HandleFunc("/ua", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		_, _ = fmt.Fprintf(w, "<rss>UA=%s</rss>", r.UserAgent()) // nosemgrep: no-fprintf-to-responsewriter, raw-html-format -- e2e-only fixture server (build tag e2e), never in a real image
	})
	mux.HandleFunc("/html", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = fmt.Fprintf(w, "<html>%s</html>", marker) // nosemgrep: no-fprintf-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
	})
	mux.HandleFunc("/big", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		chunk := []byte(strings.Repeat("a", 1<<20))
		for i := 0; i < 11; i++ {
			if _, err := w.Write(chunk); err != nil { // nosemgrep: no-direct-write-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
				return
			}
		}
	})
	mux.HandleFunc("/gzbomb", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		chunk := make([]byte, 1<<20)
		for i := 0; i < 64; i++ {
			if _, err := zw.Write(chunk); err != nil {
				return
			}
		}
		_ = zw.Close()
	})
	mux.HandleFunc("/gzsmall", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		w.Header().Set("Content-Encoding", "gzip")
		zw := gzip.NewWriter(w)
		_, _ = fmt.Fprintf(zw, "<rss>%s</rss>", marker)
		_ = zw.Close()
	})
	// Encodings the client must refuse (it decodes gzip only, under the cap).
	mux.HandleFunc("/deflate", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		w.Header().Set("Content-Encoding", "deflate")
		fw, _ := flate.NewWriter(w, flate.BestCompression)
		chunk := make([]byte, 1<<20)
		for i := 0; i < 64; i++ {
			if _, err := fw.Write(chunk); err != nil {
				return
			}
		}
		_ = fw.Close()
	})
	mux.HandleFunc("/br", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		w.Header().Set("Content-Encoding", "br")
		_, _ = w.Write([]byte("not really brotli, but claimed to be"))
	})
	mux.HandleFunc("/gzgz", func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		w.Header().Set("Content-Encoding", "gzip, gzip")
		var inner bytes.Buffer
		zi := gzip.NewWriter(&inner)
		chunk := make([]byte, 1<<20)
		for i := 0; i < 64; i++ {
			_, _ = zi.Write(chunk)
		}
		_ = zi.Close()
		zo := gzip.NewWriter(w)
		_, _ = zo.Write(inner.Bytes())
		_ = zo.Close()
	})
	// Content-Length lies: claims 5 bytes but sends far more; claims 1 GiB but
	// sends a few bytes and hangs up. Neither may get a body past the cap.
	lie := func(claimed string, send func(io.Writer)) http.HandlerFunc {
		return func(w http.ResponseWriter, _ *http.Request) {
			conn, buf, err := w.(http.Hijacker).Hijack()
			if err != nil {
				return
			}
			defer func() { _ = conn.Close() }()
			_, _ = fmt.Fprintf(buf, "HTTP/1.1 200 OK\r\nContent-Type: application/rss+xml\r\nContent-Length: %s\r\nConnection: close\r\n\r\n", claimed)
			send(buf)
			_ = buf.Flush()
		}
	}
	mux.HandleFunc("/lie-small", lie("5", func(w io.Writer) {
		chunk := []byte(strings.Repeat("b", 1<<20))
		for i := 0; i < 12; i++ {
			if _, err := w.Write(chunk); err != nil {
				return
			}
		}
	}))
	mux.HandleFunc("/lie-huge", lie("1073741824", func(w io.Writer) { _, _ = w.Write([]byte("short")) }))
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/rss+xml")
		// A first chunk big enough to be passed on by the proxy straight away,
		// then one byte a second for ever (so the client sees the headers and
		// is cut off by its total timeout, not its header timeout).
		if _, err := w.Write(make([]byte, 64<<10)); err != nil { // nosemgrep: no-direct-write-to-responsewriter -- e2e-only fixture server (build tag e2e), never in a real image
			return
		}
		for {
			w.(http.Flusher).Flush()
			if _, err := w.Write([]byte("x")); err != nil {
				return
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(time.Second):
			}
		}
	})
	mux.HandleFunc("/redir/", func(w http.ResponseWriter, r *http.Request) {
		n, err := strconv.Atoi(strings.TrimPrefix(r.URL.Path, "/redir/"))
		if err != nil || n <= 0 {
			feed(w, r)
			return
		}
		http.Redirect(w, r, "/redir/"+strconv.Itoa(n-1), http.StatusFound) // nosemgrep: open-redirect -- e2e-only fixture server (build tag e2e), never in a real image; redirect chain for the 5-redirect limit test
	})
	mux.HandleFunc("/to", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("u"), http.StatusFound) // nosemgrep: open-redirect -- e2e-only fixture server (build tag e2e), never in a real image; deliberate open redirect to prove redirect-to-private is refused
	})
	return mux
}

// serveDNS answers A queries (and AAAA for the v6-*.test names) by hand; everything else gets an empty answer.
func serveDNS(public, private net.IP) {
	pc, err := net.ListenPacket("udp", ":53")
	if err != nil {
		return
	}
	var rebinds atomic.Int64
	perName := map[string]int{} // only this goroutine touches it
	buf := make([]byte, 512)
	for {
		n, from, err := pc.ReadFrom(buf)
		if err != nil {
			return
		}
		if reply := dnsReply(buf[:n], public, private, &rebinds, perName); reply != nil {
			_, _ = pc.WriteTo(reply, from)
		}
	}
}

func dnsReply(q []byte, public, private net.IP, rebinds *atomic.Int64, perName map[string]int) []byte {
	if len(q) < 12 {
		return nil
	}
	var labels []string
	i := 12
	for i < len(q) && q[i] != 0 {
		l := int(q[i])
		if i+1+l > len(q) {
			return nil
		}
		labels = append(labels, strings.ToLower(string(q[i+1:i+1+l])))
		i += 1 + l
	}
	if i+5 > len(q) {
		return nil
	}
	qEnd := i + 5 // the zero label, type and class
	qtype := binary.BigEndian.Uint16(q[i+1:])
	name := strings.Join(labels, ".")

	var answer, answer6 net.IP
	known := true
	switch name {
	case "v6-ula.test": // AAAA only, in the IPv6 unique-local range
		answer6 = net.ParseIP("fd00::1")
	case "v6-loopback.test": // AAAA only, ::1
		answer6 = net.ParseIP("::1")
	case "v6-mapped.test": // AAAA only, an IPv4-mapped private address
		answer6 = net.ParseIP("::ffff:10.0.0.1")
	case "v6-doc.test": // AAAA only, IPv6 documentation (RFC 9637)
		answer6 = net.ParseIP("3fff::1")
	case "v6-bench.test": // AAAA only, IPv6 benchmarking
		answer6 = net.ParseIP("2001:2::1")
	case "v6-dummy.test": // AAAA only, the dummy IPv6 prefix
		answer6 = net.ParseIP("100:0:0:1::1")
	case "v6-srv6.test": // AAAA only, SRv6 SIDs
		answer6 = net.ParseIP("5f00::1")
	case "v6-orchid.test": // AAAA only, deprecated ORCHID
		answer6 = net.ParseIP("2001:10::1")
	case "v6-reserved.test": // AAAA only, reserved part of 2001::/23
		answer6 = net.ParseIP("2001:100::1")
	case "public.test", "other.test", "evil-public.test", "public.test.evil.test", "sub.public.test":
		answer = public
	case "private.test":
		answer = private
	case "rebind.test", "r1.rebind.test", "r2.rebind.test", "r3.rebind.test", "r4.rebind.test", "r5.rebind.test", "r6.rebind.test":
		if qtype == 1 {
			if rebinds.Add(1)%2 == 1 {
				answer = public
			} else {
				answer = private
			}
		}
	case "x1.rebind.test", "x2.rebind.test", "x3.rebind.test":
		if qtype == 1 {
			perName[name]++
			if perName[name]%2 == 1 {
				answer = public
			} else {
				answer = private
			}
		}
	default:
		known = false
	}
	reply := append([]byte{}, q[:qEnd]...)
	reply[2], reply[3] = 0x81, 0x80 // response, recursion available
	if !known {
		reply[3] = 0x83 // NXDOMAIN
	}
	reply[6], reply[7], reply[8], reply[9], reply[10], reply[11] = 0, 0, 0, 0, 0, 0
	if known && qtype == 1 && answer != nil {
		reply[7] = 1
		reply = append(reply, 0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 0, 0, 4)
		reply = append(reply, answer...)
	}
	if known && qtype == 28 && answer6 != nil {
		reply[7] = 1
		reply = append(reply, 0xC0, 0x0C, 0, 28, 0, 1, 0, 0, 0, 0, 0, 16)
		reply = append(reply, answer6.To16()...)
	}
	return reply
}
