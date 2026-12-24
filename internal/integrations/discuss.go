package integrations

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"html"
	"io"
	"math"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// The discussion clients (design §10): Hacker News, Bluesky, Mastodon, Reddit,
// X and web search (discuss_web.go). Each is a small file with the platform's search request and the
// mapping of its answer to Post; everything they share is here: the pass over
// the candidates and the social queries, the one place a request is counted
// and sent, Retry-After, and the cleaning of what comes back before it is
// stored.
//
// What a platform sends is untrusted. A client decodes only the fields it
// stores, and the Manager's Store cleans them again (see cleanPost): the URL
// must be http or https, text is plain and length-capped.

// Limits of what is stored or read.
const (
	discMaxBody    = 1 << 20 // one search answer
	discMaxPosts   = 25      // posts kept from one search
	discMaxTitle   = 300     // runes
	discMaxSnippet = 500     // runes
	discMaxAuthor  = 100     // runes
	discMaxURL     = 2048    // bytes
	discMaxQuery   = 200     // runes of one query
	discMaxSocial  = 10      // social queries per integration and pass
	discMaxSubs    = 10      // subreddits searched per candidate
	discCandidates = 100     // candidates per pass (the cap stops it sooner)
	discKeepFor    = 90 * 24 * time.Hour
	socialPrefix   = "social:"
	testQuery      = "CVE-2021-44228"
)

// Post is one discussion, normalised to the columns of tt.discussions.
type Post struct {
	Platform string
	URL      string
	Title    string
	Author   string
	Score    *float64
	PostedAt time.Time // the zero time is "unknown"
	Snippet  string    // web search results only
}

// getFn makes one counted search request and returns the answer's body. It is a
// GET, or with jsonBody a POST of that JSON.
type getFn func(ctx context.Context, rawURL string, headers map[string]string, jsonBody ...[]byte) ([]byte, error)

// searchFn looks one query up. since limits a social query to recent posts
// (the zero time: no limit).
type searchFn func(ctx context.Context, c *Call, get getFn, query string, since time.Time) ([]Post, error)

// errStop ends a pass without a failure: the integration was switched off, or
// the day's allowance is used up.
var errStop = errors.New("integrations: stop")

// errParse is an answer that is not what the platform documents. Its text is
// ours and never quotes the answer.
var errParse = errors.New("the answer could not be read")

// errStoreFailed is a database error while storing posts (its text is ours).
var errStoreFailed = errors.New("discussions could not be stored")

// errRateLimited is a pass skipped because the platform asked for a pause
// (Retry-After on a 429 or 503); no request is made, so none is counted.
var errRateLimited = errors.New("the service asked for a pause")

// discussionRunner is the Runner of one discussion platform.
type discussionRunner struct {
	id     string
	social func(*config.Config) []string
	search searchFn
	// scrub, when set, replaces every request error before anything else sees
	// it (web search: the URL may hold the key).
	scrub func(rawURL string, err error) error
	// forbidden403 reports a 403 as a refused credential, like a 401.
	forbidden403 bool
}

var backoff = struct {
	sync.Mutex
	until map[string]time.Time
}{until: map[string]time.Time{}}

func backedOff(id string) bool {
	backoff.Lock()
	defer backoff.Unlock()
	return time.Now().Before(backoff.until[id])
}

func setBackoff(id string, d time.Duration) {
	if d <= 0 {
		d = 15 * time.Minute
	}
	backoff.Lock()
	backoff.until[id] = time.Now().Add(min(d, egress.MaxRetryAfter))
	backoff.Unlock()
}

// getter returns the request function of one pass or test. A pass counts every
// request against the day's allowance before it is sent; a test's one request
// was counted by the framework before the runner was called.
func (r discussionRunner) getter(c *Call, reserve bool) getFn {
	return func(ctx context.Context, rawURL string, headers map[string]string, jsonBody ...[]byte) ([]byte, error) {
		if reserve && !sources.Broken("disc-noreserve") && !c.Reserve(ctx) {
			return nil, errStop
		}
		req := egress.Request{
			URL: rawURL, Accept: []string{"application/json"}, Headers: headers, MaxBody: discMaxBody,
			// Each request is counted before it is sent: a redirect would be a
			// second request nobody counted, so it is refused.
			NoRedirect: r.scrub == nil || !sources.Broken("web-redirect"),
		}
		if len(jsonBody) > 0 {
			req.Post = &egress.Post{ContentType: "application/json", Body: jsonBody[0]}
		}
		resp, err := c.HTTP.Do(ctx, req)
		if err != nil {
			if r.scrub != nil {
				err = r.scrub(rawURL, err)
			}
			return nil, r.requestErr(err)
		}
		return resp.Body, nil
	}
}

// requestErr maps a failed search. A 401 is a refused credential (and drops a
// cached token); a 429 or a 503 with Retry-After pauses the integration.
func (r discussionRunner) requestErr(err error) error {
	var se *egress.StatusError
	if !errors.As(err, &se) {
		return err
	}
	code := se.Code
	if code == 403 && r.forbidden403 {
		code = 401
	}
	switch code {
	case 401:
		ForgetToken(r.id)
		return ErrCredentialRefused
	case 429, 503:
		setBackoff(r.id, se.RetryAfter)
	}
	return err
}

// Run is one pass: the social queries first (a handful the user wrote), then
// the candidates, newest and highest ranked first, until they or the day's
// allowance run out.
func (r discussionRunner) Run(ctx context.Context, c *Call) error {
	if backedOff(r.id) {
		return errRateLimited
	}
	get := r.getter(c, true)
	var first error
	note := func(err error) (stop bool) {
		switch {
		case err == nil:
		case errors.Is(err, errStop), errors.Is(err, ErrNoAllowance):
			return true
		case errors.Is(err, errParse):
			if first == nil {
				first = err
			}
		default:
			first = err
			return true
		}
		return false
	}
	queries := r.socialQueries(c.Cfg)
	since := time.Now().Add(-c.Lookback)
	// A search can fail after some of its requests succeeded (Reddit searches
	// several places): what it found is stored before the failure is weighed.
	// Errors from the token or session request back off like search errors.
	for _, q := range queries {
		posts, err := r.search(ctx, c, get, q, since)
		err = r.requestErr(err)
		if (err == nil || len(posts) > 0) && note(c.Store(ctx, socialPrefix+q, posts)) {
			return first
		}
		if note(err) {
			return first
		}
	}
	cands, err := c.Candidates(ctx, discCandidates)
	if err != nil {
		return err
	}
	for _, cand := range cands {
		posts, err := r.search(ctx, c, get, candidateQuery(cand), time.Time{})
		err = r.requestErr(err)
		if (err == nil || len(posts) > 0) && note(c.Store(ctx, cand.Query, posts)) {
			return first
		}
		if note(err) {
			return first
		}
	}
	return first
}

// Test makes one real search for a well-known CVE.
func (r discussionRunner) Test(ctx context.Context, c *Call) error {
	if r.id == "reddit" {
		// One request was counted for the test: search the whole site only, not
		// the configured subreddits as well.
		cfg := *c.Cfg
		cfg.Integrations.Reddit.Subreddits = nil
		cc := *c
		cc.Cfg = &cfg
		c = &cc
	}
	_, err := r.search(ctx, c, r.getter(c, false), testQuery, time.Time{})
	if errors.Is(err, errStop) {
		return ErrNoAllowance
	}
	return err
}

func (r discussionRunner) socialQueries(cfg *config.Config) []string {
	if r.social == nil {
		return nil
	}
	return SocialQueries(r.social(cfg))
}

// SocialQueries normalizes configured social queries the way the worker
// searches and stores them (group key "social:<query>"): cleaned, deduplicated,
// at most discMaxSocial. Readers that match stored posts to the configuration
// must use it too, or a query that cleaning changes never matches.
func SocialQueries(raw []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, q := range raw {
		q = cleanText(q, discMaxQuery)
		if q == "" || seen[q] {
			continue
		}
		seen[q] = true
		if out = append(out, q); len(out) == discMaxSocial {
			break
		}
	}
	return out
}

// ── The query ─────────────────────────────────────────────────────────────

var cveRe = regexp.MustCompile(`^CVE-[0-9]{4}-[0-9]{4,7}$`)

var stopwords = map[string]bool{
	"about": true, "after": true, "against": true, "attack": true, "attacks": true, "being": true, "critical": true,
	"exploit": true, "exploited": true, "from": true, "have": true, "into": true, "security": true, "that": true,
	"their": true, "there": true, "these": true, "this": true, "vulnerability": true, "which": true, "with": true,
}

// candidateQuery is the search text of a candidate (design §10): its CVE ID,
// or its canonical URL (without the scheme) plus a few key words of the title.
func candidateQuery(c Candidate) string {
	if cveRe.MatchString(c.Query) {
		return c.Query
	}
	u := c.Query
	if i := strings.Index(u, "://"); i >= 0 {
		u = u[i+3:]
	}
	var terms []string
	seen := map[string]bool{}
	for _, w := range strings.FieldsFunc(strings.ToLower(c.Title), func(r rune) bool { return !unicode.IsLetter(r) && !unicode.IsDigit(r) }) {
		if len(w) < 5 || stopwords[w] || seen[w] {
			continue
		}
		seen[w] = true
		if terms = append(terms, w); len(terms) == 3 {
			break
		}
	}
	return cleanText(strings.Join(append([]string{u}, terms...), " "), discMaxQuery)
}

// ── Cleaning what a platform sent ─────────────────────────────────────────

var tagRe = regexp.MustCompile(`<[^>]*>`)

// cleanText makes untrusted text plain: tags removed, entities decoded,
// control and format characters dropped, white space collapsed, at most max
// runes. It is the only text that is ever stored.
func cleanText(s string, limit int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "")
	}
	if len(s) > 8*limit {
		s = s[:8*limit] // bound the work on a huge field
		s = strings.ToValidUTF8(s, "")
	}
	s = tagRe.ReplaceAllString(s, " ")
	s = html.UnescapeString(s)
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if sources.Broken("disc-nolimit") {
		return s
	}
	if utf8.RuneCountInString(s) > limit {
		r := []rune(s)
		s = strings.TrimSpace(string(r[:limit]))
	}
	return s
}

// webURL accepts only an absolute http or https URL without credentials.
func webURL(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > discMaxURL || strings.ContainsAny(s, " \t\r\n\x00") {
		return "", false
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", false
	}
	if !sources.Broken("disc-nourl") && ((u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil) {
		return "", false
	}
	return u.String(), true
}

// cleanPost returns the post as it may be stored, or false when it must not be.
func cleanPost(p Post, now time.Time) (Post, bool) {
	u, ok := webURL(p.URL)
	if !ok || p.Platform == "" {
		return Post{}, false
	}
	p.URL = u
	p.Title = cleanText(p.Title, discMaxTitle)
	p.Author = cleanText(p.Author, discMaxAuthor)
	p.Snippet = cleanText(p.Snippet, discMaxSnippet)
	if p.Score != nil && (math.IsNaN(*p.Score) || math.IsInf(*p.Score, 0) || math.Abs(*p.Score) > 1e12) {
		p.Score = nil
	}
	if !p.PostedAt.IsZero() && (p.PostedAt.After(now.Add(24*time.Hour)) || p.PostedAt.Year() < 2000) {
		p.PostedAt = time.Time{}
	}
	return p, true
}

// decode reads one JSON object into v. The answer must be that object and
// nothing else; the text of a failure never quotes it.
func decode(body []byte, v any) error {
	body = bytes.TrimSpace(body)
	if len(body) == 0 || body[0] != '{' {
		return errParse
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return errParse
	}
	if _, err := dec.Token(); err != io.EOF { // nothing may follow the object
		return errParse
	}
	return nil
}

func parseTime(s string) time.Time {
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t
		}
	}
	return time.Time{}
}

func baseURL(raw, defaultBase string) (string, error) {
	if raw == "" {
		raw = defaultBase
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
		return "", ErrNoCredential
	}
	return strings.TrimRight(u.Scheme+"://"+u.Host+u.Path, "/"), nil
}

func capPosts(p []Post) []Post {
	if len(p) > discMaxPosts {
		return p[:discMaxPosts]
	}
	return p
}

// ── Storage (the Manager's side) ──────────────────────────────────────────

// store writes the posts found for a group key: cleaned again, one row per
// platform and URL (a post found twice updates its row), at most discMaxPosts.
func (m *Manager) store(ctx context.Context, groupKey string, posts []Post) error {
	if len(groupKey) == 0 || len(groupKey) > 2100 {
		return errParse
	}
	now := m.Now()
	seen := map[string]bool{}
	var plat, urls, titles, authors, snippets []string
	var scores []*float64
	var posted []*time.Time
	for _, p := range posts {
		p, ok := cleanPost(p, now)
		if !ok || seen[p.Platform+"\x00"+p.URL] {
			continue
		}
		seen[p.Platform+"\x00"+p.URL] = true
		plat, urls, titles, authors = append(plat, p.Platform), append(urls, p.URL), append(titles, p.Title), append(authors, p.Author)
		scores = append(scores, p.Score)
		snippets = append(snippets, p.Snippet)
		var at *time.Time
		if !p.PostedAt.IsZero() {
			t := p.PostedAt.UTC()
			at = &t
		}
		posted = append(posted, at)
		if len(urls) == discMaxPosts {
			break
		}
	}
	if len(urls) == 0 {
		return nil
	}
	_, err := m.Pool.Exec(ctx, `INSERT INTO tt.discussions (group_key, platform, url, title, author, score, posted_at, fetched_at, snippet)
		SELECT $1::text, p, u, nullif(t, ''), nullif(a, ''), s, d, $7::timestamptz, nullif(n, '')
		  FROM unnest($2::text[], $3::text[], $4::text[], $5::text[], $6::float8[], $8::timestamptz[], $9::text[]) AS x(p, u, t, a, s, d, n)
		ON CONFLICT (group_key, platform, url) DO UPDATE
		   SET title = excluded.title, author = excluded.author, score = excluded.score,
		       posted_at = coalesce(excluded.posted_at, tt.discussions.posted_at), fetched_at = excluded.fetched_at,
		       snippet = excluded.snippet`,
		groupKey, plat, urls, titles, authors, scores, now, posted, snippets)
	if err != nil {
		if ctx.Err() == nil {
			m.Logger.Warn("discussions could not be stored", "integration", firstOf(plat))
		}
		return errStoreFailed
	}
	return nil
}

func firstOf(s []string) string {
	if len(s) == 0 {
		return ""
	}
	return s[0]
}

// prune removes a platform's posts that were last seen long ago.
func (m *Manager) prune(ctx context.Context, platform string) {
	if _, err := m.Pool.Exec(ctx, `DELETE FROM tt.discussions WHERE platform = $1 AND fetched_at < $2`, platform, m.Now().Add(-discKeepFor)); err != nil && ctx.Err() == nil {
		m.Logger.Warn("old discussions could not be removed", "integration", platform)
	}
}
