package extract

import (
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"
)

// Version identifies the extractor. It is stored in tt.items.extracted_version;
// raising it makes the backfill job extract every item again. Raise it whenever
// a rule changes or the bundled reference data does.
const Version = 1

// Caps (design §4.5: hostile input, bounded work).
const (
	// MaxIOCs is the most IOCs kept per item. When there are more, the ones with
	// the highest confidence (then the earliest in the text) are kept.
	MaxIOCs       = 500
	MaxCVEs       = 200
	MaxTechniques = 100
	// Budget is the wall-clock time one item may use; what was found by then is
	// returned and the result is marked Truncated.
	Budget = 2 * time.Second
)

// Input is one item as extraction sees it.
type Input struct {
	Title string
	// HTML is the item's text_sanitized (restricted HTML).
	HTML string
	// CanonicalURL is the item's own address; it is never an IOC.
	CanonicalURL string
	// SourceURL is the address of the source that delivered it; its domain is
	// dropped like the item's own.
	SourceURL string
}

// Options tune one extraction.
type Options struct {
	// BenignDomains are extra domains (and their subdomains) that are never IOCs.
	BenignDomains []string
	// Budget overrides the default time budget (tests).
	Budget time.Duration
}

// IOC is one extracted indicator.
type IOC struct {
	Type       string
	Value      string // normalized (value_norm)
	Confidence float32
}

// ActorHit is a threat actor or campaign named in the text.
type ActorHit struct {
	Name    string
	Kind    string
	Aliases []string
}

// Result is everything found in one item.
type Result struct {
	CVEs       []string
	Techniques []string
	Actors     []ActorHit
	IOCs       []IOC
	// Truncated is true when a cap or the time budget cut the work short.
	Truncated bool
}

var (
	reCVE       = regexp.MustCompile(`(?i)\bCVE[-\x{2010}\x{2011}\x{2012}\x{2013}\x{2014}\x{2212}](\d{4})[-\x{2010}\x{2011}\x{2012}\x{2013}\x{2014}\x{2212}](\d{4,12})\b`)
	reTechnique = regexp.MustCompile(`\bT(\d{4})(?:\.(\d{3}))?\b`)
	reTechURL   = regexp.MustCompile(`(?i)techniques/(T\d{4})(?:/(\d{3}))?\b`)
)

// Extract finds CVEs, techniques, actors and IOCs in an item. It never returns
// an error for odd content; the error is for unusable reference data only.
func Extract(in Input, ref *RefData, opt Options) (Result, error) {
	var res Result
	budget := opt.Budget
	if budget <= 0 {
		budget = Budget
	}
	deadline := time.Now().Add(budget)
	expired := func() bool { return time.Now().After(deadline) }
	// The reference data is prepared when it is loaded (Validate); this
	// call only returns that work. If a dataset was never prepared, the work is
	// counted against this item's budget, not done outside it.
	ps, err := ref.prepare()
	if err != nil {
		return res, err
	}

	body, hrefs, cut := plainText(in.HTML)
	text := in.Title + "\n" + body
	if len(text) > MaxInputBytes {
		text = cutUTF8(text, MaxInputBytes)
		cut = true
	}
	res.Truncated = cut
	refanged := Refang(text)

	// CVE ids, on the refanged text and the link targets. Collection stops at
	// the cap: a hostile text with a million ids costs no more than 200.
	haystack := []string{refanged}
	haystack = append(haystack, hrefs...)
	polls := 0 // candidates seen; the clock is read every 64
	cves := map[string]bool{}
	var cveList []string
cveLoop:
	for _, h := range haystack {
		if expired() {
			res.Truncated = true
			break
		}
		for _, m := range reCVE.FindAllStringSubmatch(h, maxMatches) {
			if polls++; polls%64 == 0 && expired() {
				res.Truncated = true
				break cveLoop
			}
			id := "CVE-" + m[1] + "-" + m[2]
			if y := m[1]; y < "1999" || y > "2099" || cves[id] {
				continue
			}
			if len(cveList) >= MaxCVEs {
				res.Truncated = true
				break cveLoop
			}
			cves[id] = true
			cveList = append(cveList, id)
		}
	}
	res.CVEs = cveList

	// ATT&CK techniques, validated against the reference data. Collection stops
	// at the cap here too.
	techs := map[string]bool{}
techLoop:
	for _, h := range haystack {
		if expired() {
			res.Truncated = true
			break
		}
		for _, m := range reTechnique.FindAllStringSubmatch(h, maxMatches) {
			if polls++; polls%64 == 0 && expired() {
				res.Truncated = true
				break techLoop
			}
			id := "T" + m[1]
			if m[2] != "" {
				id += "." + m[2]
			}
			if _, ok := ps.tech[id]; ok || broken("tech-unvalidated") {
				if !techs[id] && len(techs) >= MaxTechniques {
					res.Truncated = true
					break techLoop
				}
				techs[id] = true
			}
		}
		for _, m := range reTechURL.FindAllStringSubmatch(h, maxMatches) {
			if polls++; polls%64 == 0 && expired() {
				res.Truncated = true
				break techLoop
			}
			id := strings.ToUpper(m[1])
			if m[2] != "" {
				id += "." + m[2]
			}
			if _, ok := ps.tech[id]; ok {
				if !techs[id] && len(techs) >= MaxTechniques {
					res.Truncated = true
					break techLoop
				}
				techs[id] = true
			}
		}
	}
	for id := range techs {
		res.Techniques = append(res.Techniques, id)
	}
	sort.Strings(res.Techniques)

	// Actors and campaigns.
	if !expired() {
		for _, i := range ps.actors.match(refanged, expired) {
			a := ref.Actors[i]
			res.Actors = append(res.Actors, ActorHit{Name: a.Name, Kind: a.Kind, Aliases: a.Aliases})
		}
	}

	// IOCs.
	s := &scanner{
		ps:        ps,
		origLower: strings.ToLower(text),
		own:       map[string]bool{},
		extra:     map[string]bool{},
		expired:   expired,
		cands:     map[candKey]*cand{},
	}
	for _, d := range opt.BenignDomains {
		if d = strings.ToLower(strings.TrimSpace(d)); d != "" {
			s.extra[d] = true
		}
	}
	for _, raw := range []string{in.SourceURL, in.CanonicalURL} {
		if h := hostOf(raw); h != "" {
			if reg, ok := ps.registered(h); ok && !broken("own-domain") {
				s.own[reg] = true
			}
		}
	}
	s.canonical = canonicalNorm(in.CanonicalURL)
	s.scan(refanged, flagPlain)
	for _, h := range hrefs {
		if expired() {
			break
		}
		s.scan(h, flagLink)
	}
	if !expired() {
		s.scanPlaces(refanged)
	}
	res.IOCs = s.finish(refanged != text)
	if expired() || s.hitLimit {
		res.Truncated = true
	}
	if len(res.IOCs) > maxIOCsEffective() {
		res.IOCs, res.Truncated = res.IOCs[:maxIOCsEffective()], true
	}
	return res, nil
}

func maxIOCsEffective() int {
	if broken("nocap") {
		return 1 << 30
	}
	return MaxIOCs
}

func hostOf(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	h := strings.ToLower(u.Hostname())
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	return h
}

// canonicalNorm normalizes the item's own URL the way addURL normalizes a found
// one, so the two compare equal.
func canonicalNorm(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	out := scheme + "://" + host + path
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

func (s *scanner) scanPlaces(text string) {
	g := theGazetteer()
	for _, i := range g.ix.match(text, s.expired) {
		p := g.places[i]
		s.add(TypeLocation, p.name, flagPlain, p.conf < 0.3)
	}
}

// ── Confidence ────────────────────────────────────────────────────────────

// baseConfidence is the starting confidence of each IOC type: how often a match
// of that shape in a security report is really an indicator.
var baseConfidence = map[string]float32{
	TypeSHA512: 0.95, TypeSHA256: 0.95, TypeSHA1: 0.90, TypeMD5: 0.85,
	TypeURL: 0.85, TypeIPv4: 0.80, TypeIPv6: 0.80,
	TypeRegistry: 0.75, TypeBTC: 0.75, TypeETH: 0.75, TypeXMR: 0.75,
	TypeDomain: 0.70, TypeEmail: 0.70,
	TypeASN: 0.60, TypeFilename: 0.50, TypeFilepath: 0.50, TypeLocation: 0.40,
}

// Confidence adjustments.
const (
	bonusDefanged   = 0.10 // the author defanged it: a deliberate indicator
	penaltyLinkOnly = 0.25 // found only in a link target, never in the text
	penaltyAmbig    = 0.20 // could be something else (see the rules below)
)

// finish turns the candidates into scored IOCs, most confident first (ties:
// earliest in the text). The rules, per candidate:
//
//	confidence = base(type)
//	           + 0.10 if it appears only in defanged form in the source
//	           - 0.25 if it appears only in link targets, never in the text
//	           - 0.20 if every occurrence was ambiguous:
//	                  a domain ending in a file-like TLD (".zip", ".sh", ".md"),
//	                  a file name whose extension is also a TLD (".sh", ".py"),
//	                  a hash directly after a "/" (a commit id in a URL),
//	                  a location that is also an ordinary word (Turkey, Jordan)
//	clamped to [0.05, 0.99] and rounded to two decimals.
func (s *scanner) finish(anyDefanged bool) []IOC {
	out := make([]IOC, 0, len(s.order))
	for n, c := range s.order {
		// Scoring a candidate may scan the whole text (plainIn); look at the clock
		// as often as that could matter.
		if n%32 == 0 && s.expired() {
			break
		}
		flags := c.flags
		if anyDefanged && flags&flagPlain != 0 {
			switch c.typ {
			case TypeDomain, TypeIPv4, TypeIPv6, TypeEmail:
				if !s.plainIn(c.norm) {
					flags = flags&^flagPlain | flagDefang
				}
			case TypeURL:
				if !s.plainIn(c.norm[strings.Index(c.norm, "://")+3:]) {
					flags = flags&^flagPlain | flagDefang
				}
			}
		}
		conf := baseConfidence[c.typ]
		if broken("confidence") {
			conf = 0.9
		} else {
			if flags&flagPlain == 0 && flags&flagDefang != 0 {
				conf += bonusDefanged
			}
			if flags&(flagPlain|flagDefang) == 0 {
				conf -= penaltyLinkOnly
			}
			if c.ambig {
				conf -= penaltyAmbig
			}
		}
		conf = min(max(conf, 0.05), 0.99)
		out = append(out, IOC{Type: c.typ, Value: c.norm, Confidence: float32(int(conf*100+0.5)) / 100})
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Confidence > out[j].Confidence })
	return out
}
