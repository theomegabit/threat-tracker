package integrations

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
)

// This file is the only place a discussion client puts a credential into a
// request. A client asks here for the headers to send and never builds an
// authorization header, a token request or a session itself. Credentials are
// resolved through Call.Secret for each pass, never logged, never put in an
// error, and tokens obtained with them are kept in memory only, under a hash
// of the credentials that made them (a changed credential starts afresh).

// The token and session endpoints. They are variables only so the e2e build
// can point them at its fixture (discuss_auth_e2e.go); a real build never
// changes them.
var (
	redditTokenURL    = "https://www.reddit.com/api/v1/access_token" // #nosec G101 -- an endpoint URL, not a credential
	blueskySessionURL = "https://bsky.social/xrpc/com.atproto.server.createSession"
)

// BlueskyAuthBase is the host that serves search for a signed-in Bluesky
// session; the session's token is only ever sent there.
var BlueskyAuthBase = "https://bsky.social"

var (
	// ErrNoCredential is a required credential that is not set or cannot be
	// resolved by this worker.
	ErrNoCredential = errors.New("a credential is not set or cannot be read")
	// ErrCredentialRefused is a token or session request the service refused.
	ErrCredentialRefused = errors.New("the service refused the credentials")
	// ErrNoAllowance is a token or session request the day's allowance does not
	// cover (or the integration was switched off meanwhile).
	ErrNoAllowance = errors.New("no allowance left for a token request")
)

const (
	tokenMaxBody = 16 << 10
	tokenSlack   = time.Minute    // renew this long before the service's expiry
	tokenMaxLife = 24 * time.Hour // never trust a longer lifetime than this
	tokenMinLife = time.Minute    // a shorter one is treated as this (and renewed next time)
)

type cachedToken struct {
	key     [32]byte
	token   string
	expires time.Time
}

var tokens = struct {
	sync.Mutex
	m map[string]cachedToken
}{m: map[string]cachedToken{}}

func credKey(parts ...string) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	var k [32]byte
	copy(k[:], h.Sum(nil))
	return k
}

func cached(id string, key [32]byte, now time.Time) (string, bool) {
	tokens.Lock()
	defer tokens.Unlock()
	t, ok := tokens.m[id]
	if !ok || t.key != key || !now.Before(t.expires) {
		return "", false
	}
	return t.token, true
}

func store(id string, key [32]byte, token string, life time.Duration, now time.Time) {
	life = min(max(life, tokenMinLife), tokenMaxLife)
	tokens.Lock()
	tokens.m[id] = cachedToken{key: key, token: token, expires: now.Add(life - tokenSlack)}
	tokens.Unlock()
}

// forget drops a cached token, for a request the service answered 401.
func forget(id string) {
	tokens.Lock()
	delete(tokens.m, id)
	tokens.Unlock()
}

// ForgetToken drops the cached token of integration id (reddit or bluesky)
// after the service refused it (401), so the next pass asks for a new one.
func ForgetToken(id string) { forget(id) }

func resolve(c *Call, ref config.SecretRef) (string, bool) {
	if c == nil || c.Secret == nil || ref == "" {
		return "", false
	}
	v, ok := c.Secret(ref)
	if !ok || v == "" || strings.ContainsAny(v, "\r\n") {
		return "", false
	}
	return v, true
}

// BearerHeaders returns the Authorization header for a token secret (X bearer
// token, Mastodon access token).
func BearerHeaders(c *Call, ref config.SecretRef) (map[string]string, error) {
	tok, ok := resolve(c, ref)
	if !ok {
		return nil, ErrNoCredential
	}
	return map[string]string{"Authorization": "Bearer " + tok}, nil
}

// RedditHeaders returns the headers for a request to oauth.reddit.com: an
// application-only OAuth token (client credentials grant) and the user agent
// Reddit asks for. The token is requested once and reused until shortly
// before it expires; the token request counts against the day's allowance.
func RedditHeaders(ctx context.Context, c *Call) (map[string]string, error) {
	r := c.Cfg.Integrations.Reddit
	ua := strings.TrimSpace(r.UserAgent)
	if ua == "" || strings.ContainsAny(ua, "\r\n") {
		return nil, ErrNoCredential
	}
	id, ok1 := resolve(c, r.ClientID)
	secret, ok2 := resolve(c, r.ClientSecret)
	if !ok1 || !ok2 {
		return nil, ErrNoCredential
	}
	key := credKey("reddit", id, secret, redditTokenURL)
	now := time.Now()
	headers := func(tok string) map[string]string {
		return map[string]string{"Authorization": "Bearer " + tok, "User-Agent": ua}
	}
	if tok, ok := cached("reddit", key, now); ok {
		return headers(tok), nil
	}
	if !c.Reserve(ctx) {
		return nil, ErrNoAllowance
	}
	basic := base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(id) + ":" + url.QueryEscape(secret)))
	resp, err := c.HTTP.Do(ctx, egress.Request{
		URL:     redditTokenURL,
		Accept:  []string{"application/json"},
		Headers: map[string]string{"Authorization": "Basic " + basic, "User-Agent": ua},
		MaxBody: tokenMaxBody,
		Post:    &egress.Post{ContentType: "application/x-www-form-urlencoded", Body: []byte("grant_type=client_credentials")},
	})
	if err != nil {
		return nil, tokenErr(err)
	}
	var out struct {
		AccessToken string `json:"access_token"`
		TokenType   string `json:"token_type"`
		ExpiresIn   int64  `json:"expires_in"`
		Error       string `json:"error"`
	}
	if json.Unmarshal(resp.Body, &out) != nil || out.Error != "" || !validToken(out.AccessToken) || !strings.EqualFold(out.TokenType, "bearer") {
		return nil, ErrCredentialRefused
	}
	store("reddit", key, out.AccessToken, time.Duration(out.ExpiresIn)*time.Second, now)
	return headers(out.AccessToken), nil
}

// BlueskyHeaders returns the Authorization header of a signed-in session when
// both the handle and the app password are set, and ok=false when neither is
// (search then goes to the public host without credentials). One of the two
// alone is ErrNoCredential. A session is created once and reused until shortly
// before its access token expires (about two hours); creating it counts
// against the day's allowance.
func BlueskyHeaders(ctx context.Context, c *Call) (map[string]string, bool, error) {
	b := c.Cfg.Integrations.Bluesky
	handle := strings.TrimSpace(b.Handle)
	if handle == "" && b.AppPassword == "" {
		return nil, false, nil
	}
	pass, ok := resolve(c, b.AppPassword)
	if handle == "" || !ok || strings.ContainsAny(handle, "\r\n") {
		return nil, false, ErrNoCredential
	}
	key := credKey("bluesky", handle, pass, blueskySessionURL)
	now := time.Now()
	if tok, ok := cached("bluesky", key, now); ok {
		return map[string]string{"Authorization": "Bearer " + tok}, true, nil
	}
	if !c.Reserve(ctx) {
		return nil, false, ErrNoAllowance
	}
	body, err := json.Marshal(map[string]string{"identifier": handle, "password": pass})
	if err != nil {
		return nil, false, ErrNoCredential
	}
	resp, err := c.HTTP.Do(ctx, egress.Request{
		URL:     blueskySessionURL,
		Accept:  []string{"application/json"},
		MaxBody: tokenMaxBody,
		Post:    &egress.Post{ContentType: "application/json", Body: body},
	})
	if err != nil {
		return nil, false, tokenErr(err)
	}
	var out struct {
		AccessJwt string `json:"accessJwt"`
	}
	if json.Unmarshal(resp.Body, &out) != nil || !validToken(out.AccessJwt) {
		return nil, false, ErrCredentialRefused
	}
	store("bluesky", key, out.AccessJwt, jwtLife(out.AccessJwt, now), now)
	return map[string]string{"Authorization": "Bearer " + out.AccessJwt}, true, nil
}

// validToken accepts a token that can go into a header as it is.
func validToken(t string) bool {
	if t == "" || len(t) > 8192 {
		return false
	}
	for i := 0; i < len(t); i++ {
		if t[i] <= ' ' || t[i] >= 0x7f {
			return false
		}
	}
	return true
}

// jwtLife reads the exp claim of a JWT without trusting it for anything but
// when to renew; an unreadable token gets a short life.
func jwtLife(tok string, now time.Time) time.Duration {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return tokenMinLife
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return tokenMinLife
	}
	var claims struct {
		Exp int64 `json:"exp"`
	}
	if json.Unmarshal(raw, &claims) != nil || claims.Exp == 0 {
		return tokenMinLife
	}
	return time.Unix(claims.Exp, 0).Sub(now)
}

// tokenErr maps a failed token or session request without quoting anything
// the service sent back (it could echo a credential).
func tokenErr(err error) error {
	var se *egress.StatusError
	if errors.As(err, &se) && (se.Code == 400 || se.Code == 401 || se.Code == 403) {
		return ErrCredentialRefused
	}
	return err
}
