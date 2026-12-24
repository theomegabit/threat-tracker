// Package auth owns account authentication, server-side sessions and passkeys.
package auth

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

const sessionCookie = "__Host-tt_session"
const preCookie = "__Host-tt_presession"
const stateLimit = 10000

// Service bounds IP, rate, session and ceremony maps to stateLimit entries each.
// Account failures exist only for known users and are never evicted. Cookieless
// reads allocate no state. Indexed heaps bound eviction to O(log stateLimit),
// including under churn; each heap retains exactly one item per map entry.
// Only map access uses mu.
// Per-session locks serialize ceremonies; SQL protects cross-process invariants.
type Service struct {
	mu sync.Mutex
	// lastSecretsTest spaces secrets test requests (under mu).
	lastSecretsTest   time.Time
	stateMu           sync.Mutex
	hashSlots         chan struct{}
	preKey            []byte
	pool              *pgxpool.Pool
	logger            *slog.Logger
	policy            config.Auth
	wa                *webauthn.WebAuthn
	origin            string
	breached          map[string]struct{}
	dummy             string
	setupResetThrough int64
	setupHash         [32]byte
	setupExpiry       time.Time
	initialized       bool
	setup             bool
	sessions          map[[32]byte]*session
	pres              map[[32]byte]*preSession
	accountFailures   map[string]failure
	ipFailures        map[string]failure
	ipOrder           expiryIndex[string]
	sessionOrder      expiryIndex[[32]byte]
	preOrder          expiryIndex[[32]byte]
	rateOrder         expiryIndex[string]
	rates             map[string]rate
	sealer            *configSealer
	sources           *sourceAPI
	dashboards        *dashboardAPI
	integrations      *integrationAPI
	settings          *settingsAPI
	items             *itemAPI
	iocs              *iocAPI
	mux               *http.ServeMux
	done              chan struct{}
}

type session struct {
	mu        sync.Mutex
	csrf      string
	reauth    time.Time
	enrolment bool
	expires   time.Time
	seenAt    time.Time
	ceremony  *webauthn.SessionData
	purpose   string
	name      string
}
type preSession struct {
	mu           sync.Mutex
	csrf         string
	expires      time.Time
	ceremony     *webauthn.SessionData
	userID       int64
	mode         string
	passwordHash string
}
type failure struct {
	count          int
	until, touched time.Time
}
type rate struct {
	count int
	until time.Time
}
type user struct {
	id                       int64
	username, password, mode string
	credentials              []webauthn.Credential
}

func (u *user) WebAuthnID() []byte                         { return []byte(strconv.FormatInt(u.id, 10)) }
func (u *user) WebAuthnName() string                       { return u.username }
func (u *user) WebAuthnDisplayName() string                { return u.username }
func (u *user) WebAuthnCredentials() []webauthn.Credential { return u.credentials }

type request struct {
	w       http.ResponseWriter
	r       *http.Request
	s       *Service
	session *session
	key     [32]byte
	user    *user
	pre     *preSession
	// passive: the request is not user activity (an open event stream, or a GET
	// marked X-TT-Passive), so it neither extends the session's idle time nor
	// writes last-seen.
	passive bool
}

// New constructs the auth boundary. Initialization retries an unavailable DB
// without delaying the health endpoint. Policy and RP configuration apply at
// startup; changing these settings requires restarting web.
func New(ctx context.Context, pool *pgxpool.Pool, policy config.Auth, server config.Server, logger *slog.Logger) (*Service, error) {
	for _, check := range []struct {
		key     string
		invalid bool
	}{
		{"auth.password_min_length", policy.PasswordMinLength < 12},
		{"auth.default_mode", policy.DefaultMode != "password+passkey" && policy.DefaultMode != "passkey-only"},
		{"auth.lockout.base_delay", time.Duration(policy.Lockout.BaseDelay) < time.Second},
		{"auth.lockout.max_attempts", policy.Lockout.MaxAttempts < 1},
		{"auth.session_idle_timeout", policy.SessionIdleTimeout <= 0},
		{"auth.session_max_age", policy.SessionMaxAge <= 0 || policy.SessionMaxAge < policy.SessionIdleTimeout},
	} {
		if check.invalid {
			return nil, fmt.Errorf("invalid %s", check.key)
		}
	}
	origin := "https://" + server.Hostname
	if server.Port != 443 {
		origin += ":" + strconv.Itoa(server.Port)
	}
	wa, err := webauthn.New(&webauthn.Config{
		RPID:          server.Hostname,
		RPDisplayName: "ThreatTracker",
		RPOrigins:     []string{origin},
		Timeouts: webauthn.TimeoutsConfig{
			Login:        webauthn.TimeoutConfig{Enforce: true, Timeout: 2 * time.Minute},
			Registration: webauthn.TimeoutConfig{Enforce: true, Timeout: 2 * time.Minute},
		},
		AuthenticatorSelection: protocol.AuthenticatorSelection{
			ResidentKey:      protocol.ResidentKeyRequirementRequired,
			UserVerification: protocol.VerificationRequired,
		},
	})
	if err != nil {
		return nil, err
	}
	breached, err := loadBreached()
	if err != nil {
		return nil, err
	}
	s := &Service{
		pool: pool, logger: logger, policy: policy, origin: origin, wa: wa,
		hashSlots: make(chan struct{}, 2), preKey: randomBytes(32),
		breached: breached, dummy: hashPassword(randomToken()),
		sessions: make(map[[32]byte]*session), pres: make(map[[32]byte]*preSession),
		accountFailures: make(map[string]failure), ipFailures: make(map[string]failure), rates: make(map[string]rate),
		mux: http.NewServeMux(), done: make(chan struct{}),
	}

	s.routes()
	s.mux.HandleFunc("/", func(w http.ResponseWriter, _ *http.Request) { jsonError(w, 404, "not found") })
	go s.run(ctx)
	return s, nil
}

// Done closes after the service's background tasks stop.
func (s *Service) Done() <-chan struct{} { return s.done }

func (s *Service) run(ctx context.Context) {
	defer close(s.done)
	ticker := time.NewTicker(time.Second)
	defer ticker.Stop()
	prune := time.NewTicker(time.Minute)
	defer prune.Stop()
	for {
		s.stateMu.Lock()
		initialize := !s.initialized
		s.stateMu.Unlock()
		if initialize && s.pool != nil {
			checkCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
			var exists bool
			var resetThrough int64
			err := s.pool.QueryRow(checkCtx, "SELECT EXISTS(SELECT 1 FROM tt.webauthn_credentials), COALESCE((SELECT max(id) FROM tt.users),0)").Scan(&exists, &resetThrough)
			cancel()
			if err == nil {
				var token string
				var hash [32]byte
				var expiry time.Time
				if !exists {
					token = randomToken()
					hash = sha256.Sum256([]byte(token))
					expiry = time.Now().Add(time.Hour)
				}
				s.stateMu.Lock()
				s.initialized = true
				s.setup = !exists
				s.setupResetThrough = resetThrough
				s.setupHash, s.setupExpiry = hash, expiry
				s.stateMu.Unlock()
				if !exists {
					s.logger.Warn("first-run setup token", "setup_token", token, "expires_at", expiry.UTC())
				}
			}
		}
		now := time.Now()
		s.mu.Lock()
		for key, v := range s.pres {
			if now.After(v.expires) {
				delete(s.pres, key)
				s.preOrder.remove(key)
			}
		}
		for key, v := range s.sessions {
			if now.After(v.expires) {
				delete(s.sessions, key)
				s.sessionOrder.remove(key)
			}
		}
		for key, v := range s.ipFailures {
			if now.Sub(v.touched) > 2*time.Hour {
				delete(s.ipFailures, key)
				s.ipOrder.remove(key)
			}
		}
		for key, v := range s.rates {
			if now.After(v.until) {
				delete(s.rates, key)
				s.rateOrder.remove(key)
			}
		}
		s.mu.Unlock()
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-prune.C:
			if s.pool != nil {
				pruneCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
				_, err := s.pool.Exec(pruneCtx, "DELETE FROM tt.sessions WHERE expires_at <= now() OR last_seen_at <= now() - make_interval(secs => $1)", (time.Duration(s.policy.SessionIdleTimeout) + time.Minute).Seconds())
				cancel()
				if err != nil && ctx.Err() == nil {
					s.logger.Warn("expired session pruning unavailable")
				}
			}
		}
	}
}

// Handler protects all /api/ routes, including unknown routes and methods.
func (s *Service) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json")
		ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
		defer cancel()
		r = r.WithContext(ctx)
		// Bound both bytes and read time before touching authentication state.
		controller := http.NewResponseController(w)
		if err := controller.SetReadDeadline(time.Now().Add(5 * time.Second)); err != nil && !errors.Is(err, http.ErrNotSupported) {
			jsonError(w, 400, "invalid request")
			return
		}
		body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, 64*1024))
		if err != nil {
			jsonError(w, 400, "invalid request")
			return
		}
		_ = controller.SetReadDeadline(time.Time{})
		r.Body = io.NopCloser(bytes.NewReader(body))
		s.stateMu.Lock()
		initialized := s.initialized
		s.stateMu.Unlock()
		if !initialized {
			jsonError(w, 503, "authentication unavailable")
			return
		}
		// A GET marked X-TT-Passive (the widgets' data reads, which refresh on
		// their own when new items arrive) is not user activity: it is
		// authenticated and held to the idle limit like any request, but does
		// not extend the session's idle time. The header can only make a
		// session expire sooner, so it is honoured from any client.
		passive := r.Method == http.MethodGet && r.Header.Get("X-TT-Passive") == "1"
		req := &request{w: w, r: r, s: s, passive: passive}
		if err := req.loadSession(); err != nil {
			jsonError(w, 503, "authentication unavailable")
			return
		}
		if req.session != nil {
			lockedSession := req.session
			defer lockedSession.mu.Unlock()
		}
		if req.session == nil {
			req.loadPre()
			if req.pre != nil {
				req.pre.mu.Lock()
				defer req.pre.mu.Unlock()
			}
		}
		if r.Method != "GET" && r.Method != "HEAD" && r.Method != "OPTIONS" {
			expected := ""
			if req.session != nil {
				expected = req.session.csrf
			} else if req.pre != nil {
				expected = req.pre.csrf
			}
			skipCSRF := (sources.Broken("csrf") && strings.HasPrefix(r.URL.Path, "/api/sources")) ||
				(sources.Broken("dash-csrf") && (strings.HasPrefix(r.URL.Path, "/api/dashboards") || strings.HasPrefix(r.URL.Path, "/api/appearance"))) ||
				(sources.Broken("item-csrf") && strings.HasPrefix(r.URL.Path, "/api/items")) ||
				(sources.Broken("int-csrf") && strings.HasPrefix(r.URL.Path, "/api/integrations")) ||
				(sources.Broken("set-csrf") && strings.HasPrefix(r.URL.Path, "/api/settings"))
			if !skipCSRF && (expected == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-TT-CSRF")), []byte(expected)) != 1) {
				jsonError(w, 403, "CSRF check failed")
				return
			}
			if origin := r.Header.Get("Origin"); origin != "" && origin != s.origin {
				jsonError(w, 403, "origin refused")
				return
			}
		}
		s.mux.ServeHTTP(w, r.WithContext(context.WithValue(ctx, requestKey{}, req)))
	})
}

type requestKey struct{}

func (s *Service) route(pattern, scope string, fn func(*request)) {
	s.mux.HandleFunc(pattern, func(w http.ResponseWriter, r *http.Request) {
		q := r.Context().Value(requestKey{}).(*request)
		q.r = r // ServeMux attaches path parameters to this request.
		if scope != "public" && q.session == nil {
			jsonError(w, 401, "sign in required")
			return
		}
		if scope == "full" && q.session.enrolment {
			jsonError(w, 403, "passkey enrolment required")
			return
		}
		s.stateMu.Lock()
		setup := s.setup
		s.stateMu.Unlock()
		if strings.HasPrefix(r.URL.Path, "/api/setup") && !setup {
			jsonError(w, 404, "not found")
			return
		}
		// Separate per-route/IP fixed windows cap even non-password auth traffic.
		key := r.Pattern + "|" + clientKey(r)
		s.mu.Lock()
		v := s.rates[key]
		now := time.Now()
		if now.After(v.until) {
			v = rate{until: now.Add(time.Minute)}
		}
		v.count++
		if len(s.rates) >= stateLimit && s.rates[key].count == 0 {
			delete(s.rates, s.rateOrder.pop())
		}
		s.rates[key] = v
		s.rateOrder.set(key, v.until)
		s.mu.Unlock()
		if v.count > 120 {
			w.Header().Set("Retry-After", "60")
			jsonError(w, 429, "try again later")
			return
		}
		fn(q)
	})
}

func (q *request) decode(dst any) bool {
	if q.r.Header.Get("Content-Type") != "application/json" {
		jsonError(q.w, 400, "invalid request")
		return false
	}
	d := json.NewDecoder(q.r.Body)
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		jsonError(q.w, 400, "invalid request")
		return false
	}
	if err := d.Decode(new(any)); !errors.Is(err, io.EOF) {
		jsonError(q.w, 400, "invalid request")
		return false
	}
	return true
}
func (q *request) empty() bool { return q.decode(&struct{}{}) }
func jsonError(w http.ResponseWriter, status int, message string) {
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"error": message})
}
func jsonOK(w http.ResponseWriter, v any) { _ = json.NewEncoder(w).Encode(v) }
func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return "127.0.0.1"
	}
	return host
}

// IPv6 privacy addresses share their /64 budget. Audit retains the full IP.
func clientKey(r *http.Request) string {
	ip, err := netip.ParseAddr(clientIP(r))
	if err != nil {
		return clientIP(r)
	}
	ip = ip.Unmap()
	if ip.Is6() {
		return netip.PrefixFrom(ip, 64).Masked().String()
	}
	return ip.String()
}

func (s *Service) getUser(ctx context.Context, where string, arg any) (*user, error) {
	u := &user{}
	err := s.pool.QueryRow(ctx, "SELECT id, username, COALESCE(password_hash,''), auth_mode FROM tt.users WHERE "+where, arg).Scan(&u.id, &u.username, &u.password, &u.mode)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return nil, err
	}
	lookupErr := err
	// Unknown usernames do the same credential query with the unused id 0.
	rows, err := s.pool.Query(ctx, "SELECT record FROM tt.webauthn_credentials WHERE user_id=$1 ORDER BY id", u.id)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	for rows.Next() {
		var raw []byte
		if err = rows.Scan(&raw); err != nil {
			return nil, err
		}
		var c webauthn.Credential
		if err = json.Unmarshal(raw, &c); err != nil {
			return nil, err
		}
		u.credentials = append(u.credentials, c)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if lookupErr != nil {
		return nil, lookupErr
	}
	return u, nil
}

func audit(ctx context.Context, tx pgx.Tx, r *http.Request, uid int64, action, reason string) error {
	var id any
	if uid != 0 {
		id = uid
	}
	detail := map[string]any{}
	if reason != "" {
		switch reason {
		case "account_locked_bypassed":
			detail[reason] = true
		case "enrolment":
			detail["stage"] = reason
		default:
			detail["reason"] = reason
		}
	}
	raw, err := json.Marshal(detail)
	if err != nil {
		return err
	}
	_, err = tx.Exec(ctx, "INSERT INTO tt.audit_log(user_id,action,detail_json,ip) VALUES($1,$2,$3,$4)", id, action, raw, clientIP(r))
	return err
}
func (q *request) transaction(fn func(pgx.Tx) error) bool {
	tx, err := q.s.pool.Begin(q.r.Context())
	if err == nil {
		defer func() { _ = tx.Rollback(q.r.Context()) }()
		err = fn(tx)
		if err == nil {
			err = tx.Commit(q.r.Context())
		}
	}
	if err != nil {
		jsonError(q.w, 400, "request refused")
		return false
	}
	return true
}
func (q *request) audit(action, reason string, uid int64) bool {
	return q.transaction(func(tx pgx.Tx) error { return audit(q.r.Context(), tx, q.r, uid, action, reason) })
}

// auditOnly never writes a response: useful after an error has already been sent.
func (q *request) auditOnly(action, reason string, uid int64) {
	tx, err := q.s.pool.Begin(q.r.Context())
	if err == nil {
		defer func() { _ = tx.Rollback(q.r.Context()) }()
		err = audit(q.r.Context(), tx, q.r, uid, action, reason)
		if err == nil {
			err = tx.Commit(q.r.Context())
		}
	}
	if err != nil {
		q.s.logger.Warn("authentication audit unavailable")
	}
}
