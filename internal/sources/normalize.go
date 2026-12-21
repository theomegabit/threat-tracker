package sources

import (
	"crypto/sha256"
	"html"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/microcosm-cc/bluemonday"

	"github.com/theomegabit/threat-tracker/internal/egress"
)

// Limits that keep hostile or broken content from growing without bound. The
// response size itself is already capped by the egress client (10 MiB).
const (
	// MaxItemsPerFetch is how many entries one fetch may turn into items. A
	// feed or API that returns more is cut to its newest MaxItemsPerFetch.
	MaxItemsPerFetch = 200
	maxTitleRunes    = 500
	maxAuthorRunes   = 200
	maxURLBytes      = 2048
	// maxSummaryInput is how much of an entry's body is read before sanitizing.
	maxSummaryInput = 64 << 10
	// maxSummaryOutput is the most the sanitized body may take; a longer one
	// falls back to its plain text, cut.
	maxSummaryOutput = 32 << 10
	maxSummaryText   = 8000
	// earliestDate and the 24-hour future margin bound a believable
	// published time; anything else is treated as "no date".
	earliestDate = "1990-01-01T00:00:00Z"
	futureMargin = 24 * time.Hour
)

// Item is one entry as a connector read it. Every field is untrusted text:
// Normalize is what makes it safe to store.
type Item struct {
	// GUID is the source's own identifier for the entry, when it has one.
	GUID string
	// URL may be relative to the source URL.
	URL    string
	Title  string
	Author string
	// Summary is plain text or HTML.
	Summary   string
	Published time.Time
}

// Entry is a normalized item, ready to be deduped and stored.
type Entry struct {
	CanonicalURL string // empty when the item has no usable link
	URLHash      []byte
	ContentHash  []byte
	Title        string
	TitleNorm    string
	Author       string
	Published    *time.Time
	// Text is the sanitized summary: text plus links, no scripts, styles,
	// event handlers or images (design §4.5).
	Text string
}

// summaryPolicy is the one sanitizer for feed and API text: paragraphs, line
// breaks, lists, emphasis, code and quotes, and links with an http(s) address.
// Scripts and styles (and their content), event handlers, images, forms,
// frames and every other element are removed. Links get rel="nofollow
// noreferrer" and never a target (without a target, noopener has nothing to
// guard against).
var summaryPolicy = newSummaryPolicy()

func newSummaryPolicy() *bluemonday.Policy {
	p := bluemonday.NewPolicy()
	p.AllowElements("p", "br", "ul", "ol", "li", "strong", "em", "b", "i", "code", "pre", "blockquote")
	p.AllowAttrs("href").OnElements("a")
	p.AllowURLSchemes("http", "https")
	p.RequireParseableURLs(true)
	p.AllowRelativeURLs(false)
	p.RequireNoFollowOnLinks(true)
	p.RequireNoReferrerOnLinks(true)
	p.AddTargetBlankToFullyQualifiedLinks(false)
	return p
}

var textPolicy = bluemonday.StrictPolicy()

// trackingParams are the query parameters (besides the utm_ and hsa_ prefixes)
// that only identify a campaign, an email click or an ad click, and so are
// dropped from a canonical URL. The list is deliberately short and documented
// (config/README.md): any other parameter, such as rss, feedname or feedtype,
// can select different content on a site and is kept.
var trackingParams = map[string]bool{
	"fbclid": true, "gclid": true, "dclid": true, "gbraid": true, "wbraid": true, "msclkid": true,
	"yclid": true, "twclid": true, "igshid": true, "mc_cid": true, "mc_eid": true, "mkt_tok": true,
	"_hsenc": true, "_hsmi": true, "__hssc": true, "__hstc": true, "__hsfp": true, "hsctatracking": true,
	"vero_id": true, "vero_conv": true, "oly_enc_id": true, "oly_anon_id": true, "ref_src": true,
	"_ga": true, "_gl": true,
}

// CanonicalURL returns the canonical form of a link: http or https only, host
// in lower case without a default port, no credentials, no fragment, tracking
// parameters removed (trackingParams) and the rest of the query sorted. base resolves a
// relative link. ok is false for a link that is unusable (another scheme, no
// host, too long).
func CanonicalURL(raw, base string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if raw == "" || len(raw) > maxURLBytes {
		return "", false
	}
	u, err := url.Parse(raw)
	if err != nil {
		return "", false
	}
	if !u.IsAbs() && base != "" {
		b, berr := url.Parse(base)
		if berr != nil {
			return "", false
		}
		u = b.ResolveReference(u)
	}
	scheme := strings.ToLower(u.Scheme)
	if scheme != "http" && scheme != "https" {
		return "", false
	}
	// The host the client would put on the wire (IDNA before case folding, one
	// trailing dot dropped), so the stored link and the fetch agree.
	host, port, err := egress.CanonHostPort(u)
	if err != nil {
		return "", false
	}
	if broken("itemhost") {
		host = strings.ToLower(u.Hostname()) // the old behaviour, broken build only
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if strings.Contains(host, ":") { // IPv6 literal
		host = "[" + host + "]"
	}
	if port != "" {
		host += ":" + port
	}
	out := url.URL{Scheme: scheme, Host: host, Path: u.Path, RawPath: u.RawPath}
	if out.Path == "" {
		out.Path = "/"
	}
	if broken("oldquery") {
		out.RawQuery = oldQuery(u)
	} else {
		out.RawQuery = canonicalQuery(u.RawQuery)
	}
	s := out.String()
	if len(s) > maxURLBytes {
		return "", false
	}
	return s, true
}

// isTracking reports whether a query key only identifies a campaign or click.
func isTracking(key string) bool {
	lk := strings.ToLower(key)
	semantic := broken("trackall") && (lk == "rss" || lk == "feedname" || lk == "feedtype")
	return !broken("canon") && (semantic || strings.HasPrefix(lk, "utm_") || strings.HasPrefix(lk, "hsa_") || trackingParams[lk])
}

// canonicalQuery works on the raw query: it splits on "&" only, keeps every
// component byte for byte (";" and malformed "%" escapes included), drops only
// the components whose key (the text before the first "=") is a tracking
// parameter, and sorts the rest by the DECODED key (so x, %78 and x+ / x%20
// spellings sort together and keep their written order, which a server that
// takes the first of a repeated key can tell apart; a key that does not decode
// sorts after, by its raw text). Nothing is ever dropped for being
// unparseable, so two links that differ only in such a component stay different.
func canonicalQuery(raw string) string {
	if raw == "" {
		return ""
	}
	var parts []string
	for _, c := range strings.Split(raw, "&") {
		key, _, _ := strings.Cut(c, "=")
		if isTracking(key) {
			continue
		}
		parts = append(parts, c)
	}
	if broken("rawsort") {
		sort.SliceStable(parts, func(i, j int) bool {
			ki, _, _ := strings.Cut(parts[i], "=")
			kj, _, _ := strings.Cut(parts[j], "=")
			return ki < kj
		})
		return strings.Join(parts, "&")
	}
	keys := make([]sortKey, len(parts))
	for i, c := range parts {
		k, _, _ := strings.Cut(c, "=")
		keys[i] = decodedKey(k)
	}
	idx := make([]int, len(parts))
	for i := range idx {
		idx[i] = i
	}
	sort.SliceStable(idx, func(a, b int) bool { return keys[idx[a]].less(keys[idx[b]]) })
	sorted := make([]string, len(parts))
	for i, j := range idx {
		sorted[i] = parts[j]
	}
	parts = sorted
	return strings.Join(parts, "&")
}

// sortKey is a query key as the sort sees it: the decoded text (+ as a space,
// percent escapes resolved) when the key decodes, otherwise the raw text, which
// sorts after every decodable key.
type sortKey struct {
	text string
	raw  bool
}

func decodedKey(k string) sortKey {
	d, err := url.QueryUnescape(k)
	if err != nil {
		return sortKey{k, true}
	}
	return sortKey{d, false}
}

func (a sortKey) less(b sortKey) bool {
	if a.raw != b.raw {
		return !a.raw
	}
	return a.text < b.text
}

// oldQuery is the first version, which went through u.Query() and so lost every
// component that did not parse. Only the broken build uses it.
func oldQuery(u *url.URL) string {
	q := u.Query()
	keys := make([]string, 0, len(q))
	for k := range q {
		if isTracking(k) {
			continue
		}
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var parts []string
	for _, k := range keys {
		for _, v := range q[k] {
			parts = append(parts, url.QueryEscape(k)+"="+url.QueryEscape(v))
		}
	}
	return strings.Join(parts, "&")
}

// plainText strips every tag and returns decoded, whitespace-collapsed text
// with control characters removed, cut to max runes.
func plainText(s string, maxRunes int) string {
	if len(s) > maxSummaryInput {
		s = cutRunes(s, maxSummaryInput)
	}
	s = html.UnescapeString(textPolicy.Sanitize(s))
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), r == utf8.RuneError, unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if utf8.RuneCountInString(s) > maxRunes {
		r := []rune(s)
		s = string(r[:maxRunes])
	}
	return s
}

// foldText is the plain text of s in full: tags stripped, entities decoded,
// whitespace collapsed, control characters removed. Unlike plainText it never
// cuts, so a hash over it covers the whole entry.
func foldText(s string) string {
	s = html.UnescapeString(textPolicy.Sanitize(strings.ToValidUTF8(s, "")))
	s = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case unicode.IsControl(r), r == utf8.RuneError, unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// cutRunes shortens s to at most n bytes without splitting a character.
func cutRunes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// SanitizeSummary makes an entry's body safe to store and, later, to render.
func SanitizeSummary(s string) string {
	if s == "" {
		return ""
	}
	if broken("sanitize") {
		return s
	}
	s = strings.ToValidUTF8(strings.ReplaceAll(cutRunes(s, maxSummaryInput), "\x00", ""), "")
	out := strings.TrimSpace(summaryPolicy.Sanitize(s))
	if len(out) > maxSummaryOutput {
		out = html.EscapeString(plainText(s, maxSummaryText))
	}
	return out
}

// titleNorm folds a title for comparison: lower case, letters and digits only,
// single spaces.
func titleNorm(title string) string {
	var b strings.Builder
	space := true
	for _, r := range strings.ToLower(title) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
			space = false
		} else if !space {
			b.WriteByte(' ')
			space = true
		}
	}
	return strings.TrimSpace(b.String())
}

// Normalize turns a raw item into an Entry. sourceID and sourceURL feed the
// hash of an item that has no link; now bounds a believable date. ok is false
// when the item has nothing usable (no title and no link).
func Normalize(sourceID, sourceURL string, it Item, now time.Time) (Entry, bool) {
	var e Entry
	e.Title = strings.ReplaceAll(plainText(it.Title, maxTitleRunes), "\x00", "")
	if canonical, ok := CanonicalURL(it.URL, sourceURL); ok {
		e.CanonicalURL = canonical
	}
	if e.Title == "" {
		if e.CanonicalURL == "" {
			return Entry{}, false
		}
		e.Title = e.CanonicalURL
	}
	e.TitleNorm = titleNorm(e.Title)
	e.Author = plainText(it.Author, maxAuthorRunes)
	e.Text = SanitizeSummary(it.Summary)

	if !it.Published.IsZero() {
		lo, _ := time.Parse(time.RFC3339, earliestDate)
		if broken("date") || it.Published.After(lo) && it.Published.Before(now.Add(futureMargin)) {
			t := it.Published.UTC()
			e.Published = &t
		}
	}

	// URL hash: of the canonical link. An item without one is identified by
	// its source and its own id (or title), so the same entry is not stored
	// again on every poll.
	if e.CanonicalURL != "" {
		sum := sha256.Sum256([]byte(e.CanonicalURL))
		e.URLHash = sum[:]
	} else {
		id := strings.TrimSpace(it.GUID)
		if id == "" {
			id = e.Title
		}
		sum := sha256.Sum256([]byte("noid\x00" + sourceID + "\x00" + id))
		e.URLHash = sum[:]
	}
	// Content hash: the whole folded title and the whole folded body text, so
	// the same story under another URL matches and two entries that differ
	// anywhere in their text do not. With no body at all the link is part of
	// it, so two different short entries that share a generic title are not
	// merged.
	body := strings.ToLower(foldText(it.Summary))
	title := titleNorm(foldText(it.Title))
	if title == "" {
		title = e.TitleNorm
	}
	basis := title + "\x00" + body
	if body == "" {
		basis += "\x00" + e.CanonicalURL
	}
	if broken("hash2000") {
		basis = e.TitleNorm + "\x00" + strings.ToLower(plainText(it.Summary, 2000))
	}
	sum := sha256.Sum256([]byte(basis))
	e.ContentHash = sum[:]
	return e, true
}
