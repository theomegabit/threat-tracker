package auth

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
)

func setCookie(w http.ResponseWriter, name, value string, age int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteStrictMode, MaxAge: age})
}
func (q *request) loadSession() error {
	cookie, err := q.r.Cookie(sessionCookie)
	if err != nil || len(cookie.Value) != 43 {
		return nil
	}
	q.key = sha256.Sum256([]byte(cookie.Value))
	q.s.mu.Lock()
	v := q.s.sessions[q.key]
	q.s.mu.Unlock()
	if v != nil {
		v.mu.Lock()
	}
	loaded := false
	defer func() {
		if v != nil && !loaded {
			v.mu.Unlock()
		}
	}()
	var uid int64
	var reauth, expires, lastSeen time.Time
	err = q.s.pool.QueryRow(q.r.Context(), `SELECT user_id, COALESCE(reauth_at, '0001-01-01 00:00:00+00'::timestamptz), expires_at, last_seen_at FROM tt.sessions WHERE id_hash=$1 AND expires_at>now()`, q.key[:]).Scan(&uid, &reauth, &expires, &lastSeen)
	if errors.Is(err, pgx.ErrNoRows) {
		q.s.mu.Lock()
		delete(q.s.sessions, q.key)
		q.s.sessionOrder.remove(q.key)
		q.s.mu.Unlock()
		setCookie(q.w, sessionCookie, "", -1)
		return nil
	}
	if err != nil {
		return err
	}
	now := time.Now()
	// SQL activity is sampled once a minute. Keep precise activity in memory
	// so short idle limits do not expire active sessions before the next write.
	activity := lastSeen
	if v != nil {
		activity = v.seenAt
	}
	if now.Sub(activity) >= time.Duration(q.s.policy.SessionIdleTimeout) {
		q.s.mu.Lock()
		delete(q.s.sessions, q.key)
		q.s.sessionOrder.remove(q.key)
		q.s.mu.Unlock()
		if _, err = q.s.pool.Exec(q.r.Context(), "DELETE FROM tt.sessions WHERE id_hash=$1", q.key[:]); err != nil {
			return err
		}
		setCookie(q.w, sessionCookie, "", -1)
		return nil
	}
	q.user, err = q.s.getUser(q.r.Context(), "id=$1", uid)
	if err != nil {
		return err
	}
	if v == nil {

		// SQL sessions survive a restart; the next GET /api/session issues a new
		// CSRF token. In-flight ceremonies deliberately do not survive a restart.
		// seenAt starts from SQL last-seen: a passive (event stream) request that
		// arrives first after a restart must not look idle and end the session.
		v = &session{csrf: randomToken(), enrolment: len(q.user.credentials) == 0, expires: expires, seenAt: lastSeen}
		v.mu.Lock()
		q.s.mu.Lock()
		if existing := q.s.sessions[q.key]; existing != nil {
			q.s.mu.Unlock()
			v.mu.Unlock()
			v = existing
			v.mu.Lock()
		} else {
			if len(q.s.sessions) >= stateLimit {
				delete(q.s.sessions, q.s.sessionOrder.pop())
			}
			q.s.sessions[q.key] = v
			q.s.sessionOrder.set(q.key, v.expires)
			q.s.mu.Unlock()
		}
	}
	v.reauth = reauth
	if !q.passive {
		v.seenAt = now
	}
	// A password-only enrolment session can never become full merely because a
	// different session has enrolled a credential.
	v.enrolment = v.enrolment || len(q.user.credentials) == 0
	q.session = v
	loaded = true
	if q.passive {
		return nil
	}
	_, err = q.s.pool.Exec(q.r.Context(), "UPDATE tt.sessions SET last_seen_at=now() WHERE id_hash=$1 AND last_seen_at < now()-interval '1 minute'", q.key[:])
	if err != nil {
		v.mu.Unlock()
		q.session = nil
	}
	return err
}

// Pre-session CSRF is a nonce and expiry authenticated by a per-process key.
// GET /api/session allocates no map entries, even with no cookies.
func (q *request) loadPre() {
	cookie, err := q.r.Cookie(preCookie)
	if err != nil {
		return
	}
	parts := strings.Split(cookie.Value, ".")
	if len(parts) != 3 || len(parts[0]) != 43 {
		return
	}
	expiry, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || time.Now().Unix() >= expiry || expiry > time.Now().Add(10*time.Minute).Unix() {
		return
	}
	mac := hmac.New(sha256.New, q.s.preKey)
	_, _ = mac.Write([]byte(parts[0] + "." + parts[1]))
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil || !hmac.Equal(signature, mac.Sum(nil)) {
		return
	}
	key := sha256.Sum256([]byte(cookie.Value))
	q.s.mu.Lock()
	q.pre = q.s.pres[key]
	q.s.mu.Unlock()
	if q.pre == nil {
		q.pre = &preSession{csrf: cookie.Value, expires: time.Unix(expiry, 0)}
	}
}
func (q *request) ensurePre() bool {
	if q.pre != nil {
		return true
	}
	expiry := time.Now().Add(10 * time.Minute).Unix()
	payload := randomToken() + "." + strconv.FormatInt(expiry, 10)
	mac := hmac.New(sha256.New, q.s.preKey)
	_, _ = mac.Write([]byte(payload))
	token := payload + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	q.pre = &preSession{csrf: token, expires: time.Unix(expiry, 0)}
	setCookie(q.w, preCookie, token, 600)
	return true
}
func (q *request) storePre() {
	key := sha256.Sum256([]byte(q.pre.csrf))
	q.s.mu.Lock()
	defer q.s.mu.Unlock()
	if len(q.s.pres) >= stateLimit {
		delete(q.s.pres, q.s.preOrder.pop())
	}
	q.s.pres[key] = q.pre
	q.s.preOrder.set(key, q.pre.expires)
}

type issuedSession struct {
	token string
	key   [32]byte
	entry *session
}

func (q *request) issue(tx pgx.Tx, uid int64, enrolment bool, reauthAt time.Time) (*issuedSession, error) {
	token := randomToken()
	key := sha256.Sum256([]byte(token))
	expires := time.Now().Add(time.Duration(q.s.policy.SessionMaxAge))
	_, err := tx.Exec(q.r.Context(), "INSERT INTO tt.sessions(id_hash,user_id,expires_at,ip,user_agent,reauth_at) VALUES($1,$2,$3,$4,$5,$6)", key[:], uid, expires, clientIP(q.r), truncateAgent(q.r.UserAgent()), reauthAt)
	if err != nil {
		return nil, err
	}
	if q.session != nil {
		_, err = tx.Exec(q.r.Context(), "DELETE FROM tt.sessions WHERE id_hash=$1", q.key[:])
		if err != nil {
			return nil, err
		}
	}
	return &issuedSession{token: token, key: key, entry: &session{seenAt: time.Now(), csrf: randomToken(), reauth: reauthAt, enrolment: enrolment, expires: expires}}, nil
}
func (q *request) activate(v *issuedSession) {
	q.s.mu.Lock()
	delete(q.s.sessions, q.key)
	q.s.sessionOrder.remove(q.key)
	q.s.mu.Unlock()
	q.s.mu.Lock()
	if len(q.s.sessions) >= stateLimit {
		delete(q.s.sessions, q.s.sessionOrder.pop())
	}
	q.s.sessions[v.key] = v.entry
	q.s.sessionOrder.set(v.key, v.entry.expires)
	q.s.mu.Unlock()
	q.key = v.key
	q.session = v.entry
	setCookie(q.w, sessionCookie, v.token, int(time.Duration(q.s.policy.SessionMaxAge).Seconds()))
	if cookie, err := q.r.Cookie(preCookie); err == nil {
		q.s.mu.Lock()
		key := sha256.Sum256([]byte(cookie.Value))
		delete(q.s.pres, key)
		q.s.preOrder.remove(key)
		q.s.mu.Unlock()
	}
	setCookie(q.w, preCookie, "", -1)
}
func (q *request) sessionInfo() {
	if q.session == nil {
		if !q.ensurePre() {
			return
		}
		q.s.stateMu.Lock()
		setup := q.s.setup
		q.s.stateMu.Unlock()
		jsonOK(q.w, map[string]any{"authenticated": false, "setup": setup, "csrf": q.pre.csrf, "defaultMode": q.s.policy.DefaultMode})
		return
	}
	q.s.stateMu.Lock()
	setup := q.s.setup
	q.s.stateMu.Unlock()
	jsonOK(q.w, map[string]any{"setup": setup, "authenticated": true, "username": q.user.username, "mode": q.user.mode, "enrolment": q.session.enrolment, "csrf": q.session.csrf, "reauthenticated": time.Since(q.session.reauth) < 5*time.Minute})
}
func (q *request) fresh() bool {
	if time.Since(q.session.reauth) > 5*time.Minute {
		jsonError(q.w, 403, "re-authentication required")
		return false
	}
	return true
}
func (q *request) locked(account string, uid int64) bool {
	now := time.Now()
	delay := time.Duration(0)
	q.s.mu.Lock()
	if account != "" && uid != 0 {
		delay = q.s.accountFailures[account].until.Sub(now)
	}
	ip := clientKey(q.r)
	if d := q.s.ipFailures[ip].until.Sub(now); d > delay {
		delay = d
	}
	// A full map (10,000 actively locked keys) refuses new untracked IPs until
	// the earliest lock expires. Filling it needs about 10k IPv4 addresses or
	// an IPv6 block of /50 or wider, since IPv6 keys are grouped by /64.
	if _, exists := q.s.ipFailures[ip]; !exists && len(q.s.ipFailures) >= stateLimit {
		if until, ok := q.s.ipOrder.first(); ok && until.After(now) && until.Sub(now) > delay {
			delay = until.Sub(now)
		}
	}
	q.s.mu.Unlock()
	if delay <= 0 {
		return false
	}
	tx, err := q.s.pool.Begin(q.r.Context())
	if err == nil {
		defer func() { _ = tx.Rollback(q.r.Context()) }()
		err = audit(q.r.Context(), tx, q.r, uid, "auth.signin.failure", "locked")
		if err == nil {
			err = audit(q.r.Context(), tx, q.r, uid, "auth.lockout", "locked")
		}
		if err == nil {
			err = tx.Commit(q.r.Context())
		}
	}
	if err != nil {
		q.s.logger.Warn("authentication lockout audit unavailable")
	}
	q.w.Header().Set("Retry-After", strconv.Itoa(int(delay.Seconds())+1))
	jsonError(q.w, 429, "try again later")
	return true
}
func (q *request) failed(account, reason string, uid int64) {
	now := time.Now()
	q.s.mu.Lock()
	if account != "" && uid != 0 {
		q.s.accountFailures[account] = q.nextFailure(q.s.accountFailures[account], now)
	}
	ip := clientKey(q.r)
	_, exists := q.s.ipFailures[ip]
	if !exists && len(q.s.ipFailures) >= stateLimit {
		if until, ok := q.s.ipOrder.first(); ok && !until.After(now) {
			delete(q.s.ipFailures, q.s.ipOrder.pop())
		}
	}
	if exists || len(q.s.ipFailures) < stateLimit {
		v := q.nextFailure(q.s.ipFailures[ip], now)
		q.s.ipFailures[ip] = v
		// Unlocked entries sort before all active locks and can be evicted.
		priority := v.touched
		if v.until.After(priority) {
			priority = v.until
		}
		q.s.ipOrder.set(ip, priority)
	}
	q.s.mu.Unlock()
	if !q.audit("auth.signin.failure", reason, uid) {
		return
	}
	jsonError(q.w, 401, "authentication failed")
}

func (q *request) refreshReauth() {
	if _, err := q.s.pool.Exec(q.r.Context(), "UPDATE tt.sessions SET reauth_at=now() WHERE id_hash=$1", q.key[:]); err != nil {
		jsonError(q.w, 503, "authentication unavailable")
		return
	}
	q.session.reauth = time.Now()
	q.sessionInfo()
}

func truncateAgent(agent string) string {
	if len(agent) > 512 {
		agent = agent[:512]
		for !utf8.ValidString(agent) && len(agent) > 0 {
			agent = agent[:len(agent)-1]
		}
	}
	return agent
}
func (q *request) resetFailure(account string) {
	q.s.mu.Lock()
	delete(q.s.accountFailures, account)
	q.s.mu.Unlock()
}

// Account locks apply to passwords. Passkeys record a bypass on success and
// still count failures against both the resolved account and the sender's IP.
func (q *request) passkeySuccessDetail(account string) string {
	q.s.mu.Lock()
	locked := time.Now().Before(q.s.accountFailures[account].until)
	q.s.mu.Unlock()
	if locked {
		return "account_locked_bypassed"
	}
	return ""
}

func (q *request) nextFailure(v failure, now time.Time) failure {
	if v.count < q.s.policy.Lockout.MaxAttempts+16 {
		v.count++
	}
	v.touched = now
	if v.count >= q.s.policy.Lockout.MaxAttempts {
		delay := time.Duration(q.s.policy.Lockout.BaseDelay)
		for i := q.s.policy.Lockout.MaxAttempts; i < v.count && delay < time.Hour; i++ {
			delay *= 2
		}
		if delay > time.Hour {
			delay = time.Hour
		}
		v.until = now.Add(delay)
	}
	return v
}
