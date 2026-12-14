// Command ttproxy is ThreatTracker's egress proxy: Smokescreen (pinned in the
// Dockerfile) used as a library, with the policy of design §4.6 around it.
//
//   - The deny list below is compiled in. Nothing in the configuration file can
//     remove a range from it, and the IP behind a name is checked on every
//     connection, after resolution (Smokescreen dials the address it checked).
//   - Only ports 80 and 443 are allowed, with one exception: the exact host and
//     port named by llm.providers.compatible.allow_private_endpoint.
//   - network.egress_allowlist limits destinations to listed domains when it is
//     enabled.
//
// The file is re-read every second; a change takes effect for new requests
// without a restart. A change that only tightens applies once the file has been
// identical on two looks; one that permits more must stay identical for
// looseHold first (see loosens and watch). A reload can never broaden the policy by accident: a file
// that is missing, empty, too large, not a regular file, refused by the
// application's own validation (ttconfigcheck, which runs config.CheckRaw) or
// that drops an enabled allowlist by omission leaves the last accepted policy
// in place. Before any policy has been accepted the proxy refuses everything.
//
// This file is built inside a checkout of Smokescreen (see the Dockerfile), so
// it uses that module's vendored dependencies and is not part of the
// ThreatTracker Go module.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"strconv"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/sirupsen/logrus"
	"github.com/stripe/smokescreen/pkg/smokescreen"
	acl "github.com/stripe/smokescreen/pkg/smokescreen/acl/v1"
	"github.com/stripe/smokescreen/pkg/smokescreen/conntrack"
	"go.yaml.in/yaml/v3"
)

// denyRanges is the hard-coded deny list (design §4.6): private (RFC 1918),
// loopback, link-local (including the 169.254.169.254 metadata address),
// CGNAT, multicast, reserved, documentation and benchmark ranges, IPv6 ULA and
// link-local, and the ranges Docker and OrbStack hand out to their networks
// (Docker's default pools sit inside 172.16/12 and 192.168/16; OrbStack uses
// 198.19/16 and 0.250.250.254, which are inside 198.18/15 and 0/8).
// Smokescreen also refuses these on its own; the list is kept explicit so the
// policy does not depend on that. IPv4-mapped IPv6 (::ffff:0:0/96) is left out
// on purpose: Go's net.IPNet treats that prefix as 0.0.0.0/0 and would refuse
// every IPv4 address. A mapped address is converted to IPv4 by net.IP.To4 and
// so is judged by the IPv4 ranges above.
var denyRanges = []string{
	"0.0.0.0/8",
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16",
	"172.16.0.0/12",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"192.88.99.0/24",
	"192.168.0.0/16",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"224.0.0.0/4",
	"240.0.0.0/4",
	"::/96", // "::" and the IPv4-compatible form ::a.b.c.d (also covers ::1)
	"::1/128",
	"64:ff9b::/96",   // NAT64 well-known prefix
	"64:ff9b:1::/48", // NAT64 local-use prefix
	"100::/64",
	"100:0:0:1::/64", // dummy IPv6 prefix (RFC 9780)
	"2001::/23",      // IETF protocol assignments: mostly reserved/non-global; its few global infrastructure services (anycast, AMT, AS112, ORCHIDv2) are blocked too, on purpose
	"2001::/32",      // Teredo
	"2001:2::/48",    // benchmarking (RFC 5180)
	"2001:10::/28",   // deprecated ORCHID
	"2001:db8::/32",
	"2002::/16", // 6to4
	"3fff::/20", // documentation (RFC 9637)
	"5f00::/16", // SRv6 SIDs (RFC 9602)
	"fc00::/7",
	"fe80::/10",
	"fec0::/10",
	"ff00::/8",
}

// Set only by the negative-proof build tags (broken_*.go), never in a real image.
var (
	skipIPFilter   bool
	decideAnything bool
	skipCanon      bool
	// replaceOnBad makes a missing, empty or partial file replace the policy
	// with the defaults, and skips the application's validation.
	replaceOnBad bool
	// rememberAttempts remembers a file's content when it is first tried, so a
	// transient failure is never retried, and accepts a file on first sight (no
	// stability check).
	rememberAttempts bool
	acceptUnstable   bool
	// loosenAfterTwoPolls skips looseHold: a policy that permits more applies
	// as soon as it is stable on two looks.
	loosenAfterTwoPolls bool
	// anyExitRejects treats every checker failure (a kill, a timeout, any exit
	// code) as the application refusing the file, which is then never retried.
	anyExitRejects bool
	// validateHook, set only by a test build tag, runs before every validation
	// and can fail it as a transient error.
	validateHook func(raw []byte) error
)

const (
	pollEvery = time.Second
	role      = "worker"
	// maxConfigBytes caps what the proxy reads from the configuration file.
	maxConfigBytes = 1 << 20
	checkTimeout   = 10 * time.Second
	// looseHold is how long a policy that permits MORE than the current one
	// (see loosens) must stay byte-identical (same hash, size and inode)
	// before it is applied. A polling reader cannot know that an in-place hand
	// edit is finished; this makes a writer pausing mid-file for less than this
	// long harmless. A policy that permits no more applies after the two-poll
	// stability check alone.
	looseHold = 10 * time.Second
	// checkRejectedExit is ttconfigcheck's exit code for "the configuration is
	// invalid". Any other outcome (another code, a signal, a timeout, a start
	// failure) says nothing about the file and is retried.
	checkRejectedExit = 3
)

// fileConfig is the part of threattracker.yaml the proxy reads.
type fileConfig struct {
	Network struct {
		EgressAllowlist struct {
			Enabled *bool    `yaml:"enabled"`
			Domains []string `yaml:"domains"`
		} `yaml:"egress_allowlist"`
	} `yaml:"network"`
	LLM struct {
		Providers struct {
			Compatible struct {
				AllowPrivateEndpoint string `yaml:"allow_private_endpoint"`
			} `yaml:"compatible"`
		} `yaml:"providers"`
	} `yaml:"llm"`
}

// policy is one immutable snapshot of what the file asks for.
type policy struct {
	allowlistOn bool
	// enabledSet is true when the file states network.egress_allowlist.enabled.
	enabledSet bool
	domains    []string
	// The private-endpoint exception: exactly this host and this port.
	exHost string
	exPort int
	exIP   net.IP // set when exHost is an IPv4 literal
}

func (p *policy) summary() string {
	ex := "none"
	if p.exHost != "" {
		ex = net.JoinHostPort(p.exHost, strconv.Itoa(p.exPort))
	}
	return fmt.Sprintf("allowlist=%t domains=%d private_endpoint=%s", p.allowlistOn, len(p.domains), ex)
}

// integrationDomains is the seam for design §4.6 ("each integration you turn on
// adds its own API domains"). No integration exists yet, so it adds nothing;
// the integrations card returns the enabled integrations' domains from cfg.
func integrationDomains(*fileConfig) []string { return nil }

// canonHost is the one spelling of a host name used everywhere (the allowlist,
// the private-endpoint exception and the decision about a request): lower case,
// at most one trailing dot removed, plain ASCII letters, digits, '-', '_' and
// dots. Anything else (empty, a second trailing dot, an empty label, a space,
// '*', ':', '/', '@', non-ASCII) is not a host name and is refused, so no
// spelling of an exempt host can slip past a comparison made on another one.
// Internationalised names must be given in their xn-- form.
func canonHost(h string) (string, bool) {
	if skipCanon {
		return strings.ToLower(h), true
	}
	h = strings.ToLower(h)
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return "", false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 {
			return "", false
		}
	}
	for _, r := range h {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '-', r == '_', r == '.':
		default:
			return "", false
		}
	}
	return h, true
}

// parsePolicy reads the keys the proxy cares about from a file that the
// application's own validation has already accepted.
func parsePolicy(raw []byte, log *logrus.Logger) (*policy, error) {
	var cfg fileConfig
	if err := yaml.Unmarshal(raw, &cfg); err != nil {
		return nil, errors.New("configuration is not valid YAML")
	}
	p := &policy{}
	if e := cfg.Network.EgressAllowlist.Enabled; e != nil {
		p.allowlistOn, p.enabledSet = *e, true
	}
	for _, d := range append(append([]string{}, cfg.Network.EgressAllowlist.Domains...), integrationDomains(&cfg)...) {
		d = strings.TrimSpace(d)
		glob, wild := strings.CutPrefix(d, "*.")
		if wild {
			d = glob
		}
		c, ok := canonHost(d)
		if wild {
			c = "*." + c
		}
		if !ok || acl.ValidateDomainGlob("egress_allowlist", c) != nil {
			log.Warn("ignoring an invalid egress allowlist entry")
			continue
		}
		p.domains = append(p.domains, c)
	}
	if ep := strings.TrimSpace(cfg.LLM.Providers.Compatible.AllowPrivateEndpoint); ep != "" {
		host, port, err := net.SplitHostPort(ep)
		n, perr := strconv.Atoi(port)
		if ip := net.ParseIP(host); ip != nil {
			host = ip.String()
		} else {
			var ok bool
			host, ok = canonHost(host)
			if !ok {
				host = ""
			}
		}
		switch {
		case err != nil || perr != nil || n < 1 || n > 65535 || host == "":
			log.Warn("ignoring an invalid allow_private_endpoint (want an exact host:port)")
		default:
			p.exHost, p.exPort = host, n
			if ip := net.ParseIP(host); ip != nil {
				p.exIP = ip.To4()
				if p.exIP == nil {
					log.Warn("ignoring allow_private_endpoint: IPv6 literals are not supported")
					p.exHost, p.exPort = "", 0
				}
			}
		}
	}
	return p, nil
}

// loosens reports whether next permits anything that cur does not: the
// allowlist turned off, a domain added (while the allowlist stays on), or a
// private-endpoint exception added or changed. Everything else (allowlist
// turned on, domains or the exception removed, no difference) is tightening.
// A mix counts as loosening. With no current policy (nothing accepted yet) the
// proxy refuses everything, so any first policy permits more than that and
// counts as loosening: the first load waits out looseHold too.
func loosens(cur, next *policy) bool {
	if cur == nil {
		return true
	}
	if cur.allowlistOn && !next.allowlistOn {
		return true
	}
	if cur.allowlistOn && next.allowlistOn {
		have := make(map[string]bool, len(cur.domains))
		for _, d := range cur.domains {
			have[d] = true
		}
		for _, d := range next.domains {
			if !have[d] {
				return true
			}
		}
	}
	return next.exHost != "" && (next.exHost != cur.exHost || next.exPort != cur.exPort)
}

// decider applies one policy snapshot to each request.
type decider struct{ p *policy }

func (d decider) Decide(args acl.DecideArgs) (acl.Decision, error) {
	deny := func(reason string) (acl.Decision, error) {
		return acl.Decision{Result: acl.Deny, Reason: reason}, nil
	}
	allow := func(reason string) (acl.Decision, error) {
		return acl.Decision{Result: acl.Allow, Reason: reason}, nil
	}
	if decideAnything {
		return allow("negative-proof build: no policy")
	}
	if args.ConnectProxyHost != "" {
		return deny("chaining through another proxy is not allowed")
	}
	port, ok := requestPort(args.Req)
	if !ok {
		return deny("destination port cannot be determined")
	}
	p := d.p
	host, ok := canonHost(args.Host)
	if !ok {
		if net.ParseIP(args.Host) == nil {
			return deny("destination is not a valid host name")
		}
		host = strings.ToLower(args.Host)
	}
	// The exception's host is exempt from the IP filter inside Smokescreen, by
	// Smokescreen's own name matching. Ask that same matcher here as well, so a
	// spelling that one accepts and this code did not recognise still has to
	// pass the port test below: the exemption can never apply on another port.
	if p.exHost != "" {
		if host == p.exHost || (p.exIP == nil && !skipCanon && acl.HostMatchesGlob(args.Host, p.exHost)) {
			if port == p.exPort {
				return allow("private endpoint exception (exact host and port)")
			}
			return deny("this host is allowed only on its configured port")
		}
	}
	if port != 80 && port != 443 {
		return deny("only ports 80 and 443 are allowed")
	}
	if p.allowlistOn {
		for _, glob := range p.domains {
			if acl.HostMatchesGlob(host, glob) {
				return allow("host is on the egress allowlist")
			}
		}
		return deny("host is not on the egress allowlist")
	}
	return allow("allowed by default policy")
}

// requestPort returns the destination port of a proxied request: explicit in a
// CONNECT target or absolute URL, otherwise the scheme's default.
func requestPort(req *http.Request) (int, bool) {
	if req == nil {
		return 0, false
	}
	target := req.URL.Host
	if target == "" {
		target = req.Host
	}
	if _, p, err := net.SplitHostPort(target); err == nil {
		n, err := strconv.Atoi(p)
		return n, err == nil && n > 0 && n < 65536
	}
	switch {
	case req.Method == http.MethodConnect:
		return 0, false
	case req.URL.Scheme == "http":
		return 80, true
	case req.URL.Scheme == "https":
		return 443, true
	}
	return 0, false
}

// build makes a proxy handler for one policy snapshot.
func build(p *policy, log *logrus.Logger) (http.Handler, error) {
	c := smokescreen.NewConfig()
	c.Log = log
	c.EgressACL = decider{p}
	c.RoleFromRequest = func(*http.Request) (string, error) { return role, nil }
	if skipIPFilter {
		c.UnsafeAllowPrivateRanges = true
	} else if err := c.SetDenyRanges(denyRanges); err != nil {
		return nil, err
	}
	if p.exHost != "" {
		// Smokescreen's IP filter is the only thing that refuses private
		// destinations, so the exception must be known to it. The decider has
		// already limited this host to this port, and an IP literal is allowed
		// only on this one port by Smokescreen itself.
		var err error
		if p.exIP != nil {
			err = c.SetAllowAddresses([]string{net.JoinHostPort(p.exIP.String(), strconv.Itoa(p.exPort))})
		} else {
			err = c.SetIPFilterBypassedDomains([]string{p.exHost})
		}
		if err != nil {
			return nil, err
		}
	}
	c.ConnTracker = conntrack.NewTracker(c.IdleTimeout, c.MetricsClient, c.Log, c.ShuttingDown, nil)
	if err := c.Validate(); err != nil {
		return nil, err
	}
	if err := c.InitializeSelfConnectionDetection(); err != nil {
		return nil, err
	}
	c.ShuttingDown.Store(false)
	c.MetricsClient.SetStarted()
	return smokescreen.BuildProxy(c), nil
}

type box struct{ h http.Handler }

// swap serves each request with the newest handler.
type swap struct{ cur atomic.Pointer[box] }

func (s *swap) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.cur.Load().h.ServeHTTP(w, r) }

var refuseAll = http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("X-Smokescreen-Error", "egress policy is not loaded")
	http.Error(w, "egress policy is not loaded", http.StatusProxyAuthRequired)
})

func main() {
	listen := flag.String("listen", "", "address to listen on (host:port); use --listen-alias in the Compose stack")
	alias := flag.String("listen-alias", "", "listen only on the address this name resolves to (a network alias that exists on the egress network only), at --port")
	port := flag.Int("port", 4750, "port for --listen-alias")
	configPath := flag.String("config", "/config/threattracker.yaml", "ThreatTracker configuration file")
	check := flag.String("check", "/ttconfigcheck", "program that validates the configuration (reads it on standard input)")
	flag.Parse()

	log := logrus.New()
	log.SetFormatter(&logrus.JSONFormatter{})
	log.SetOutput(os.Stderr)

	addr := *listen
	var only *net.IPNet // when set, only peers inside this network may connect
	switch {
	case addr != "" && *alias != "", addr == "" && *alias == "":
		log.Fatal("give exactly one of --listen and --listen-alias")
	case *alias != "":
		ip, err := resolveAlias(*alias)
		if err != nil {
			log.WithError(err).Fatal("cannot resolve the listen alias")
		}
		addr = net.JoinHostPort(ip, strconv.Itoa(*port))
		var nerr error
		if only, nerr = networkOf(ip); nerr != nil {
			log.WithError(nerr).Fatal("cannot find the egress network of the listen address")
		}
	}

	front := &swap{}
	front.cur.Store(&box{refuseAll})
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.WithError(err).Fatal("cannot listen")
	}
	if only != nil {
		ln = &guardedListener{Listener: ln, only: only, gateway: gatewayOf(only), log: log}
	}
	srv := &http.Server{Handler: front, ReadHeaderTimeout: 10 * time.Second, ReadTimeout: 30 * time.Second, WriteTimeout: 120 * time.Second, IdleTimeout: 60 * time.Second}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, os.Interrupt)
	defer stop()
	go watch(ctx, *configPath, *check, front, log)
	go func() {
		<-ctx.Done()
		shutdown, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdown)
	}()
	log.WithField("listen", addr).Info("egress proxy started")
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.WithError(err).Fatal("server stopped")
	}
}

// resolveAlias returns the one IPv4 address a network alias resolves to. The
// alias is registered on the egress network only, so the proxy listens only
// there. On runtimes that route between bridge networks (OrbStack, Docker
// Desktop) another container (web) can still reach that address; the source
// filter in guardedListener is what refuses it there.
func resolveAlias(name string) (string, error) {
	var last error
	for range 30 {
		ips, err := net.LookupIP(name)
		last = err
		var v4 []string
		for _, ip := range ips {
			if ip4 := ip.To4(); ip4 != nil {
				v4 = append(v4, ip4.String())
			}
		}
		if err == nil && len(v4) == 1 {
			return v4[0], nil
		}
		if err == nil {
			last = fmt.Errorf("%q resolves to %d IPv4 addresses, want exactly 1", name, len(v4))
		}
		time.Sleep(time.Second)
	}
	return "", last
}

// networkOf returns the network (address and mask) of the local interface that
// holds ip.
func networkOf(ip string) (*net.IPNet, error) {
	want := net.ParseIP(ip)
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	for _, a := range addrs {
		if n, ok := a.(*net.IPNet); ok && n.IP.Equal(want) {
			return &net.IPNet{IP: want.Mask(n.Mask), Mask: n.Mask}, nil
		}
	}
	return nil, fmt.Errorf("no local interface holds %s", ip)
}

// gatewayOf is the network's first address, where Docker puts the bridge's own
// (host-side) address. Traffic from it is not a container's.
func gatewayOf(n *net.IPNet) net.IP {
	g := append(net.IP{}, n.IP.To4()...)
	if g == nil {
		return nil
	}
	g[3]++
	return g
}

// guardedListener drops every connection whose peer is outside the egress
// network (or is its gateway). The worker is the only service on that network.
// Some runtimes route between bridge networks, so the address the proxy
// listens on is reachable from web; this is what keeps web from using it.
type guardedListener struct {
	net.Listener
	only    *net.IPNet
	gateway net.IP
	log     *logrus.Logger
	refused atomic.Int64
}

func (l *guardedListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		if ta, ok := c.RemoteAddr().(*net.TCPAddr); ok && l.only.Contains(ta.IP) && !ta.IP.Equal(l.gateway) {
			return c, nil
		}
		_ = c.Close()
		if n := l.refused.Add(1); n == 1 || n%100 == 0 {
			l.log.WithField("refused_connections", n).Warn("refused a connection from outside the egress network")
		}
	}
}

// readConfig reads the configuration file the careful way: it must be a
// regular file (a symlink, FIFO or device is refused), no larger than
// maxConfigBytes, and is read through a limit, so a hostile or broken file
// cannot stall or exhaust the proxy.
func readConfig(path string) ([]byte, fileID, error) {
	var id fileID
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, id, err
	}
	if !fi.Mode().IsRegular() {
		return nil, id, errors.New("not a regular file")
	}
	// O_NONBLOCK so a FIFO swapped in after the Lstat cannot block the open.
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0) // #nosec G304 -- the operator's own config path, mounted read-only
	if err != nil {
		return nil, id, err
	}
	defer func() { _ = f.Close() }()
	st, err := f.Stat()
	if err != nil {
		return nil, id, err
	}
	if !st.Mode().IsRegular() {
		return nil, id, errors.New("not a regular file")
	}
	id = fileID{size: st.Size(), mtime: st.ModTime().UnixNano()}
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		id.inode = uint64(sys.Ino) // #nosec G115 -- an identity to compare, not arithmetic
	}
	if st.Size() > maxConfigBytes {
		return nil, id, errors.New("file is too large")
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxConfigBytes+1))
	if err != nil {
		return nil, id, err
	}
	if len(raw) > maxConfigBytes {
		return nil, id, errors.New("file is too large")
	}
	// The file must not have moved under the read: a write in progress changes
	// its size or time while we read.
	if st2, err := f.Stat(); err != nil || st2.Size() != st.Size() || st2.ModTime().UnixNano() != id.mtime || int64(len(raw)) != st.Size() {
		return nil, id, errors.New("file changed while it was read")
	}
	return raw, id, nil
}

// fileID is what must be identical on two consecutive looks before a new file
// is believed to be finished: a writer still at work changes at least one.
type fileID struct {
	size  int64
	mtime int64
	inode uint64
}

// transientError marks a failure that says nothing about the file (the checker
// could not run, ran out of time, or an I/O problem), so it is tried again.
type transientError struct{ msg string }

func (e transientError) Error() string { return e.msg }

// validate asks the application's own validator whether raw is acceptable.
func validate(ctx context.Context, checker string, raw []byte) error {
	if validateHook != nil {
		if err := validateHook(raw); err != nil {
			return transientError{err.Error()}
		}
	}
	ctx, cancel := context.WithTimeout(ctx, checkTimeout)
	defer cancel()
	var out bytes.Buffer
	cmd := exec.CommandContext(ctx, checker) // #nosec G204 nosemgrep: dangerous-exec-command -- a fixed program path from the command line, not from the config
	cmd.Stdin = bytes.NewReader(raw)
	cmd.Stderr = &out
	cmd.Env = []string{}
	err := cmd.Run()
	if err == nil {
		return nil
	}
	// Only the checker's own "invalid" exit code is a verdict on the file. A
	// kill by a signal (ExitCode -1), the timeout's kill, any other exit code
	// and a failure to start say nothing about the file: retry.
	var ee *exec.ExitError
	if errors.As(err, &ee) && (ctx.Err() == nil || anyExitRejects) && (ee.ExitCode() == checkRejectedExit || anyExitRejects) {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 400 {
			msg = msg[:400]
		}
		return fmt.Errorf("refused by the application's validation: %s", msg)
	}
	return transientError{"the configuration validator could not run or finish"}
}

// watch applies the file's policy now and whenever its content changes. A new
// file is believed only when it is stable: identical bytes with the same size,
// time and inode on two looks at least one poll apart. A policy that only
// tightens applies then (about two seconds after the edit). A policy that
// permits more (loosens) must also stay identical for looseHold, because a
// polling reader cannot tell a finished in-place edit from one paused mid-file;
// the application's own saves replace the file atomically and are never in that
// state. It then replaces the current policy only if it
// passes every test; otherwise the last accepted policy stays (one warning per
// distinct problem). Only accepted content, and content the application
// refused, are remembered; a transient failure (the checker could not run) is
// tried again on the next poll.
func watch(ctx context.Context, path, checker string, front *swap, log *logrus.Logger) {
	var (
		accepted, rejected, pendSum [sha256.Size]byte
		haveAccepted                bool
		haveRejected, havePend      bool
		pendID                      fileID
		pendSince                   time.Time
		current                     *policy
		lastWarn                    string
	)
	warn := func(msg string) {
		if msg == lastWarn {
			return
		}
		lastWarn = msg
		kept := "refusing all requests until a valid policy is loaded"
		if current != nil {
			kept = "keeping the last accepted policy (" + current.summary() + ")"
		}
		log.WithField("reason", msg).Warn("egress policy unchanged: " + kept)
	}
	tick := time.NewTicker(pollEvery)
	defer tick.Stop()
	for {
		raw, id, err := readConfig(path)
		switch {
		case err != nil && replaceOnBad:
			if sum := sha256.Sum256(nil); !haveAccepted || sum != accepted {
				accepted, haveAccepted = sum, true
				_, _ = accept(ctx, nil, checker, &current, front, log)
			}
		case err != nil:
			havePend = false
			warn("configuration file cannot be read: " + readErrKind(err))
		default:
			sum := sha256.Sum256(raw)
			switch {
			case haveAccepted && sum == accepted:
				// Unchanged since the last look; a later problem is a new warning.
				// Back on the accepted file: a refused file seen again is news again.
				havePend, haveRejected = false, false
				lastWarn = ""
			case haveRejected && sum == rejected:
				// Already refused and reported; nothing new to say.
				havePend = false
			case !acceptUnstable && !(havePend && sum == pendSum && id == pendID):
				// New or still changing: look again next poll before judging it.
				pendSum, pendID, havePend, pendSince = sum, id, true, time.Now()
			case !loosenAfterTwoPolls && !replaceOnBad && !acceptUnstable && time.Since(pendSince) < looseHold && holdsBack(raw, current):
				// Stable, but it would permit more than the current policy: an in-place
				// edit may be paused mid-file, so it must stay identical for looseHold.
				// Any change in the meantime restarts the wait (case above).
			default:
				havePend = false
				if rememberAttempts {
					accepted, haveAccepted = sum, true
				}
				msg, transient := accept(ctx, raw, checker, &current, front, log)
				switch {
				case msg == "":
					accepted, haveAccepted, haveRejected = sum, true, false
					lastWarn = ""
				case transient:
					// Not remembered, and the file is still the one being waited on, so the
					// next poll tries again.
					havePend = true
					warn(msg)
				default:
					rejected, haveRejected = sum, true
					warn(msg)
				}
			}
		}
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
	}
}

// holdsBack reports whether raw, read from a file that is stable on two looks,
// has to wait out looseHold: it parses and permits more than current. A file
// that does not parse is not held (the application's validation refuses it).
func holdsBack(raw []byte, current *policy) bool {
	quiet := logrus.New()
	quiet.SetOutput(io.Discard)
	next, err := parsePolicy(raw, quiet)
	return err == nil && loosens(current, next)
}

func readErrKind(err error) string {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return "missing"
	case errors.Is(err, os.ErrPermission):
		return "permission denied"
	default:
		return err.Error()
	}
}

// accept tests raw and, if it passes, installs its policy. It returns why the
// file was not accepted ("" when it was), and whether that failure is transient
// (to be retried) rather than a verdict on the file.
func accept(ctx context.Context, raw []byte, checker string, current **policy, front *swap, log *logrus.Logger) (string, bool) {
	if !replaceOnBad {
		if len(bytes.TrimSpace(raw)) == 0 {
			return "configuration file is empty", false
		}
		if err := validate(ctx, checker, raw); err != nil {
			var te transientError
			return err.Error(), errors.As(err, &te)
		}
	}
	p, err := parsePolicy(raw, log)
	if err != nil {
		return err.Error(), false
	}
	// A file that does not mention the allowlist switch must not switch a
	// running allowlist off: that is what a truncated or partial write looks
	// like. Turning it off takes an explicit "enabled: false".
	if !replaceOnBad && *current != nil && (*current).allowlistOn && !p.enabledSet {
		return "configuration does not state network.egress_allowlist.enabled (an enabled allowlist is only switched off explicitly)", false
	}
	h, err := build(p, log)
	if err != nil {
		return "policy could not be built: " + err.Error(), true
	}
	front.cur.Store(&box{h})
	*current = p
	log.WithField("policy", p.summary()).Info("egress policy loaded")
	return "", false
}
