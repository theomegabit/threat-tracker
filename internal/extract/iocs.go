package extract

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
)

// IOC types, as stored in tt.iocs.type.
const (
	TypeIPv4     = "ipv4"
	TypeIPv6     = "ipv6"
	TypeDomain   = "domain"
	TypeURL      = "url"
	TypeMD5      = "md5"
	TypeSHA1     = "sha1"
	TypeSHA256   = "sha256"
	TypeSHA512   = "sha512"
	TypeFilename = "filename"
	TypeFilepath = "filepath"
	TypeRegistry = "registry"
	TypeEmail    = "email"
	TypeBTC      = "btc"
	TypeETH      = "eth"
	TypeXMR      = "xmr"
	TypeASN      = "asn"
	TypeLocation = "location"
)

// AllTypes lists every IOC type, in the order the UI shows them.
var AllTypes = []string{TypeIPv4, TypeIPv6, TypeDomain, TypeURL, TypeMD5, TypeSHA1, TypeSHA256, TypeSHA512,
	TypeFilename, TypeFilepath, TypeRegistry, TypeEmail, TypeBTC, TypeETH, TypeXMR, TypeASN, TypeLocation}

const (
	maxValueBytes = 2048 // longest stored value_norm
	maxMatches    = 3000 // matches examined per pattern
	maxCands      = 4000 // distinct candidates collected per item before caps
)

type srcFlag uint8

const (
	flagPlain  srcFlag = 1 << iota // in the item's text
	flagDefang                     // in the text, but only in defanged form
	flagLink                       // in a link target
)

type cand struct {
	typ, norm string
	flags     srcFlag
	ambig     bool // every occurrence was ambiguous
	order     int
}

type candKey struct{ typ, norm string }

// scanner collects candidates from text.
type scanner struct {
	ps        *prepared
	origLower string // the original (not refanged) text, lower-cased
	own       map[string]bool
	extra     map[string]bool
	canonical string // normalized canonical URL of the item
	expired   func() bool
	ticks     int  // candidates seen, for tick
	timedOut  bool // the deadline passed inside a candidate loop
	cands     map[candKey]*cand
	order     []*cand
	hitLimit  bool
}

func (s *scanner) add(typ, norm string, flag srcFlag, ambig bool) {
	if norm == "" || len(norm) > maxValueBytes {
		return
	}
	k := candKey{typ, norm}
	if c, ok := s.cands[k]; ok {
		c.flags |= flag
		c.ambig = c.ambig && ambig
		return
	}
	if len(s.cands) >= maxCands {
		s.hitLimit = true
		return
	}
	c := &cand{typ: typ, norm: norm, flags: flag, ambig: ambig, order: len(s.order)}
	s.cands[k] = c
	s.order = append(s.order, c)
}

// plainIn reports whether needle (lower-case) occurs in the original text, that
// is, was written without defanging.
func (s *scanner) plainIn(needle string) bool { return strings.Contains(s.origLower, needle) }

// winKnown are the Windows directory names that contain a space; a path may run
// through them. Any other space ends a path (so a path with a space in a name of
// someone's choosing is cut there).
const winKnown = `Program Files(?: \(x86\))?|Documents and Settings|All Users|Application Data|Local Settings|Common Files|Microsoft Office|Windows Defender|Start Menu|Internet Explorer|Windows NT|Windows Mail|Windows Kits|Exchange Server|Microsoft SQL Server|Microsoft Visual Studio|System Volume Information`

var (
	reURL      = regexp.MustCompile(`(?i)\b(?:https?|ftps?|sftp|wss?)://[^\s<>"'` + "`" + `\\^{}|]+`)
	reIPv4     = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	reV6Run    = regexp.MustCompile(`[0-9A-Fa-f:.]{3,45}`)
	reDomain   = regexp.MustCompile(`(?i)\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\b`)
	reEmail    = regexp.MustCompile(`(?i)\b[a-z0-9][a-z0-9._%+\-]{0,63}@(?:[a-z0-9](?:[a-z0-9\-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9\-]{0,61}[a-z0-9]\b`)
	reCodeHost = regexp.MustCompile(`(?i)(?:github|gitlab|bitbucket|gist)\\.[a-z.]+/[^\\s]*$`)
	reHex      = regexp.MustCompile(`\b[0-9A-Fa-f]{32,128}\b`)
	reFile     = regexp.MustCompile(`(?i)\b[A-Za-z0-9_][A-Za-z0-9_.\-]{0,100}\.(?:` + strings.Join(sortedKeys(execExt), "|") + `)\b`)
	reWinAbs   = regexp.MustCompile(`(?i)\b[a-z]:\\{1,2}(?:` + winKnown + `|[^\s"'<>|*?]){2,}`)
	reWinEnv   = regexp.MustCompile(`(?i)%[a-z_][a-z0-9_]{1,30}%(?:\\{1,2}[^\s"'<>|*?]+)+`)
	reUNC      = regexp.MustCompile(`(?i)\\\\[a-z0-9_.\-]{1,63}\\[^\s"'<>|*?]+`)
	reUnix     = regexp.MustCompile(`(?:^|[\s"'(=:\[,;>])(/(?:etc|tmp|var|usr|opt|bin|sbin|home|root|dev|proc|lib|lib64|srv|mnt|run|boot|Users|Library|Applications|private)(?:/[A-Za-z0-9._@+~=,%:-]+)+)`)
	reReg      = regexp.MustCompile(`(?i)\b(?:HKEY_(?:LOCAL_MACHINE|CURRENT_USER|CLASSES_ROOT|USERS|CURRENT_CONFIG)|HKLM|HKCU|HKCR|HKU|HKCC):?\\{1,2}[^\s"'<>|*?]+`)
	reASN      = regexp.MustCompile(`\bAS(?:N[ :]?)?(\d{1,10})\b`)
	reBTC1     = regexp.MustCompile(`\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b`)
	reBTC3     = regexp.MustCompile(`\bbc1[02-9ac-hj-np-z]{11,71}\b`)
	reETH      = regexp.MustCompile(`\b0x[0-9a-fA-F]{40}\b`)
	reXMR      = regexp.MustCompile(`\b[48][0-9AB][1-9A-HJ-NP-Za-km-z]{93}\b|\b4[0-9AB][1-9A-HJ-NP-Za-km-z]{104}\b`)
)

func sortedKeys(m map[string]bool) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	// Longer first so "ps1" is tried before "ps" style prefixes; order within
	// equal length is irrelevant.
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && (len(out[j]) > len(out[j-1]) || (len(out[j]) == len(out[j-1]) && out[j] < out[j-1])); j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// tick is called once per candidate. Every 64 candidates it looks at the clock,
// so a text full of candidates stops at the deadline inside a pattern's loop,
// not only between patterns. It reports whether the time is up.
func (s *scanner) tick() bool {
	s.ticks++
	if s.ticks%64 == 0 && s.expired() {
		s.timedOut = true
	}
	return s.timedOut
}

// scan runs every IOC pattern over text.
func (s *scanner) scan(text string, flag srcFlag) {
	steps := []func(string, srcFlag){
		s.scanURLs, s.scanIPv4, s.scanIPv6, s.scanDomains, s.scanEmails, s.scanHashes, s.scanFilenames,
		s.scanPaths, s.scanRegistry, s.scanWallets, s.scanASN,
	}
	for _, step := range steps {
		if s.expired() || s.timedOut || s.hitLimit { // at the candidate cap nothing more is collected
			return
		}
		step(text, flag)
	}
}

func at(text string, i int) byte {
	if i < 0 || i >= len(text) {
		return 0
	}
	return text[i]
}

func isWord(c byte) bool {
	return c == '_' || (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
}

// ── URLs ──────────────────────────────────────────────────────────────────

// maxURLCandidate is the longest raw URL candidate that is examined. The
// stored URL is at most maxHrefBytes; a longer candidate is dropped whole,
// before any trimming, so a run of a million closing brackets after a URL costs
// one pass of the pattern and nothing more.
const maxURLCandidate = maxHrefBytes + 256

// trimURL removes the punctuation that ends a sentence rather than a URL, and an
// unbalanced closing parenthesis or bracket. It makes one pass to count the
// brackets and one to trim, so its cost is linear in len(u).
func trimURL(u string) string {
	if broken("url-trim-quadratic") {
		return trimURLSlow(u)
	}
	openP, closeP := strings.Count(u, "("), strings.Count(u, ")")
	openB, closeB := strings.Count(u, "["), strings.Count(u, "]")
	for len(u) > 0 {
		c := u[len(u)-1]
		switch {
		case strings.IndexByte(".,;:!?'\">", c) >= 0:
		case c == ')' && openP < closeP:
			closeP--
		case c == ']' && openB < closeB:
			closeB--
		default:
			return u
		}
		u = u[:len(u)-1]
	}
	return u
}

// trimURLSlow is trimURL as it was before the budget fix: it counts the whole
// string again for every character it removes (quadratic). Kept only for the
// negative proof of the end-to-end suite.
func trimURLSlow(u string) string {
	for len(u) > 0 {
		c := u[len(u)-1]
		switch {
		case strings.IndexByte(".,;:!?'\">", c) >= 0:
			u = u[:len(u)-1]
		case c == ')' && strings.Count(u, "(") < strings.Count(u, ")"):
			u = u[:len(u)-1]
		case c == ']' && strings.Count(u, "[") < strings.Count(u, "]"):
			u = u[:len(u)-1]
		default:
			return u
		}
	}
	return u
}

func (s *scanner) scanURLs(text string, flag srcFlag) {
	for _, m := range reURL.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		if m[1]-m[0] > maxURLCandidate && !broken("url-trim-quadratic") {
			continue
		}
		s.addURL(trimURL(text[m[0]:m[1]]), flag)
	}
}

// domainOK validates host (lower-case) as a domain name with a valid public
// suffix and returns its registered domain.
func (s *scanner) domainOK(host string) (string, bool) {
	if len(host) > 253 || strings.HasSuffix(host, ".") {
		return "", false
	}
	for _, l := range strings.Split(host, ".") {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return "", false
		}
		for i := 0; i < len(l); i++ {
			c := l[i]
			if c != '-' && (c < '0' || c > '9') && (c < 'a' || c > 'z') {
				return "", false
			}
		}
	}
	return s.ps.registered(host)
}

// dropHost reports whether a domain (its registered domain reg) is the item's
// own, or on the benign list, and so never an indicator.
func (s *scanner) dropHost(host, reg string) hostClass {
	if reg != "" && s.own[reg] {
		return hostBenign
	}
	if broken("benign") {
		return hostNormal
	}
	return classify(host, s.extra)
}

func (s *scanner) addURL(raw string, flag srcFlag) {
	if len(raw) < 8 || len(raw) > maxHrefBytes {
		return
	}
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" {
		return
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return
	}
	var hostType string
	if ip, err := netip.ParseAddr(host); err == nil {
		if !publicIP(ip) && !broken("private-ip") {
			return
		}
		host = ip.Unmap().String()
		hostType = TypeIPv4
		if ip.Unmap().Is6() {
			hostType = TypeIPv6
		}
	} else {
		reg, ok := s.domainOK(host)
		if !ok {
			return
		}
		if s.dropHost(host, reg) == hostBenign {
			return
		}
		hostType = TypeDomain
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	hp := host
	if hostType == TypeIPv6 {
		hp = "[" + host + "]"
	}
	if port != "" {
		hp += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	norm := scheme + "://" + hp + path
	if u.RawQuery != "" {
		norm += "?" + u.RawQuery
	}
	if norm == s.canonical {
		return
	}
	s.add(TypeURL, norm, flag, false)
	if hostType == TypeDomain {
		if classify(host, s.extra) != hostHosting || broken("benign") {
			s.add(TypeDomain, host, flag, false)
		}
		return
	}
	s.add(hostType, host, flag, false)
}

// ── IP addresses ──────────────────────────────────────────────────────────

var versionWords = []string{"v", "ver", "version", "versions", "build", "release", "rev", "revision", "patch", "update", "sp", "firmware", "fw", "windows", "ios", "android", "kb", "before", "through", "since", "until", "kernel", "than"}

// versionAfter are the phrases that, right after a dotted number, make it a version.
var versionAfter = []string{" and below", " or below", " and earlier", " or earlier", " and later", " or later", " and above", " or above", " and newer", " or newer"}

func (s *scanner) scanIPv4(text string, flag srcFlag) {
	for _, m := range reIPv4.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		start, end := m[0], m[1]
		// A longer dotted number ("1.2.3.4.5", "5.1.2.3.4") is a version or an id.
		if (at(text, end) == '.' && at(text, end+1) >= '0' && at(text, end+1) <= '9') ||
			(at(text, start-1) == '.' && at(text, start-2) >= '0' && at(text, start-2) <= '9') {
			continue
		}
		if c := at(text, start-1); c == 'v' || c == 'V' {
			continue
		}
		if looksLikeVersion(text[max(0, start-14):start]) || followedByVersionPhrase(text[end:min(len(text), end+12)]) {
			continue
		}
		ip, err := netip.ParseAddr(text[start:end])
		if err != nil || (!publicIP(ip) && !broken("private-ip")) {
			continue
		}
		if b := ip.As4(); b[1] == 0 && b[2] == 0 && b[3] == 0 {
			continue // "1.0.0.0": a file version in a table, or a network address
		}
		s.add(TypeIPv4, ip.String(), flag, false)
	}
}

func followedByVersionPhrase(after string) bool {
	a := strings.ToLower(after)
	for _, p := range versionAfter {
		if strings.HasPrefix(a, p) {
			return true
		}
	}
	return false
}

func looksLikeVersion(before string) bool {
	b := strings.ToLower(strings.TrimRight(before, " \t:=#"))
	for _, w := range versionWords {
		if strings.HasSuffix(b, w) {
			// the word must stand alone ("version", not "conversion")
			rest := b[:len(b)-len(w)]
			if rest == "" || !isWord(rest[len(rest)-1]) {
				return true
			}
		}
	}
	return false
}

func (s *scanner) scanIPv6(text string, flag srcFlag) {
	for _, m := range reV6Run.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		run := text[m[0]:m[1]]
		if isWord(at(text, m[0]-1)) || isWord(at(text, m[1])) || strings.Count(run, ":") < 2 {
			continue
		}
		var addr netip.Addr
		ok := false
		for tries := 0; tries < 3 && !ok; tries++ {
			a, err := netip.ParseAddr(run)
			if err == nil {
				addr, ok = a, true
				break
			}
			switch {
			case strings.HasSuffix(run, ".") || (strings.HasSuffix(run, ":") && !strings.HasSuffix(run, "::")):
				run = run[:len(run)-1]
			case strings.HasPrefix(run, ":") && !strings.HasPrefix(run, "::"):
				run = run[1:]
			default:
				tries = 3
			}
		}
		if !ok || !addr.Is6() || addr.Is4In6() || (!publicIP(addr) && !broken("private-ip")) {
			continue
		}
		s.add(TypeIPv6, addr.String(), flag, false)
	}
}

// ── Domains and emails ────────────────────────────────────────────────────

// codeLike reports a name written like a code namespace (System.Net,
// Microsoft.Win32): every label capitalised, or a label with a capital inside it.
func codeLike(tok string) bool {
	labels := strings.Split(tok, ".")
	allTitle := true
	for _, l := range labels {
		if l == "" {
			return false
		}
		hasUpperInside := false
		for i := 1; i < len(l); i++ {
			if l[i] >= 'A' && l[i] <= 'Z' {
				hasUpperInside = true
			}
		}
		hasLower := l != strings.ToUpper(l)
		if hasUpperInside && hasLower {
			return true
		}
		if l[0] < 'A' || l[0] > 'Z' || !hasLower {
			allTitle = false
		}
	}
	return allTitle
}

func (s *scanner) scanDomains(text string, flag srcFlag) {
	for _, m := range reDomain.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		start, end := m[0], m[1]
		prev, next := at(text, start-1), at(text, end)
		if prev == '/' || prev == '\\' || next == '@' || next == '(' {
			continue // part of a path or URL (handled there), a mail user name, or code
		}
		tok := text[start:end]
		host := strings.ToLower(tok)
		reg, ok := s.domainOK(host)
		if !ok {
			continue
		}
		if prev != '@' && flag&flagLink == 0 && codeLike(tok) && s.plainIn(host) {
			continue // System.Net, Microsoft.Win32: a code name written as is
		}
		if s.dropHost(host, reg) != hostNormal {
			continue
		}
		labels := strings.Split(host, ".")
		tld := labels[len(labels)-1]
		ambig := false
		if fileLikeTLDs[tld] {
			defanged := !s.plainIn(host)
			switch {
			case len(labels) == 2 && !defanged && prev != '@' && flag&flagLink == 0:
				continue // "readme.md", "update.zip", "setup.sh": a file name
			case len(labels) >= 3 || len(labels) == 2:
				ambig = !defanged
			}
		}
		s.add(TypeDomain, host, flag, ambig)
	}
}

func (s *scanner) scanEmails(text string, flag srcFlag) {
	for _, m := range reEmail.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		addr := strings.ToLower(text[m[0]:m[1]])
		host := addr[strings.LastIndexByte(addr, '@')+1:]
		reg, ok := s.domainOK(host)
		if !ok {
			continue
		}
		if cl := s.dropHost(host, reg); cl == hostBenign {
			continue
		}
		s.add(TypeEmail, addr, flag, false)
	}
}

// ── Hashes ────────────────────────────────────────────────────────────────

func (s *scanner) scanHashes(text string, flag srcFlag) {
	for _, m := range reHex.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		h := text[m[0]:m[1]]
		var typ string
		switch len(h) {
		case 32:
			typ = TypeMD5
		case 40:
			typ = TypeSHA1
		case 64:
			typ = TypeSHA256
		case 128:
			typ = TypeSHA512
		default:
			continue
		}
		if !plausibleHex(h) {
			continue
		}
		if strings.Contains(strings.ToLower(text[max(0, m[0]-16):m[0]]), "commit") {
			continue // a git commit id
		}
		afterSlash := at(text, m[0]-1) == '/'
		if afterSlash && reCodeHost.MatchString(text[max(0, m[0]-120):m[0]]) {
			continue // a commit or gist id in a code-hosting URL
		}
		s.add(typ, strings.ToLower(h), flag, afterSlash)
	}
}

// plausibleHex rejects a run that is not a digest: one repeated character, a
// handful of distinct characters, all digits, or all letters.
func plausibleHex(h string) bool {
	var seen [256]bool
	distinct, digit, letter := 0, false, false
	for i := 0; i < len(h); i++ {
		c := h[i] | 0x20
		if !seen[c] {
			seen[c] = true
			distinct++
		}
		if c >= '0' && c <= '9' {
			digit = true
		} else {
			letter = true
		}
	}
	return distinct >= 4 && digit && letter
}

// ── File names, paths, registry keys ──────────────────────────────────────

func (s *scanner) scanFilenames(text string, flag srcFlag) {
	for _, m := range reFile.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		start, end := m[0], m[1]
		next := at(text, end)
		if (next == '.' || next == '-' || next == '_') && isWord(at(text, end+1)) {
			continue // "evil.sh.example.com", "a.js.map"
		}
		if next == '@' || (next == ':' && at(text, end+1) >= '0' && at(text, end+1) <= '9') {
			continue
		}
		if c := at(text, start-1); c == '@' || c == '%' { // an address's host, or a percent-escape ("%3f.php")
			continue
		}
		name := strings.ToLower(text[start:end])
		dot := strings.LastIndexByte(name, '.')
		stem, ext := name[:dot], name[dot+1:]
		if ext == "js" && frameworkJS[stem] {
			continue
		}
		if next == '/' && fileExtCollidesTLD[ext] {
			continue // "evil.sh/payload": the host of a URL
		}
		s.add(TypeFilename, name, flag, fileExtCollidesTLD[ext])
	}
}

func collapseBackslashes(p string) string {
	for strings.Contains(p, `\\`) {
		p = strings.ReplaceAll(p, `\\`, `\`)
	}
	return p
}

func trimPath(p string) string {
	// Cut at a ")" that closes a parenthesis opened before the path.
	depth := 0
	for i := 0; i < len(p); i++ {
		switch p[i] {
		case '(':
			depth++
		case ')':
			if depth == 0 {
				p = p[:i]
			} else {
				depth--
			}
		}
	}
	return strings.TrimRight(p, ".,;:)]}'\"")
}

func (s *scanner) scanPaths(text string, flag srcFlag) {
	for _, re := range []*regexp.Regexp{reWinAbs, reWinEnv, reUNC} {
		for _, m := range re.FindAllStringIndex(text, maxMatches) {
			if s.tick() {
				return
			}
			if s.tick() {
				return
			}
			if at(text, m[1]) == '<' {
				continue // a placeholder ("C:\\Users\\<USER>\\"), not a path
			}
			p := collapseBackslashes(trimPath(text[m[0]:m[1]]))
			if strings.HasPrefix(text[m[0]:m[1]], `\\`) {
				p = `\` + p // a UNC path keeps its two leading backslashes
			}
			if len(p) < 4 || len(p) > 400 {
				continue
			}
			if len(p) > 3 {
				p = strings.TrimRight(p, `\`) // "c:\temp\" and "c:\temp" are one directory
			}
			s.add(TypeFilepath, strings.ToLower(p), flag, false)
		}
	}
	for _, m := range reUnix.FindAllStringSubmatchIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		p := strings.TrimRight(trimPath(text[m[2]:m[3]]), "/")
		if len(p) < 5 || len(p) > 400 {
			continue
		}
		s.add(TypeFilepath, p, flag, false)
	}
}

var hiveFull = map[string]string{
	"hklm": "hkey_local_machine", "hkcu": "hkey_current_user", "hkcr": "hkey_classes_root",
	"hku": "hkey_users", "hkcc": "hkey_current_config",
}

func (s *scanner) scanRegistry(text string, flag srcFlag) {
	for _, m := range reReg.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		k := collapseBackslashes(trimPath(strings.ToLower(text[m[0]:m[1]])))
		i := strings.IndexByte(k, '\\')
		if i < 0 {
			continue
		}
		hive := strings.TrimSuffix(k[:i], ":")
		if full, ok := hiveFull[hive]; ok {
			hive = full
		}
		rest := strings.Trim(k[i+1:], `\`)
		if rest == "" || len(rest) > 512 {
			continue
		}
		s.add(TypeRegistry, hive+`\`+rest, flag, false)
	}
}

// ── Wallets and ASNs ──────────────────────────────────────────────────────

func (s *scanner) scanWallets(text string, flag srcFlag) {
	for _, m := range reBTC1.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		if a := text[m[0]:m[1]]; validBase58Check(a) {
			s.add(TypeBTC, a, flag, false)
		}
	}
	for _, m := range reBTC3.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		if a := text[m[0]:m[1]]; validBech32(a) {
			s.add(TypeBTC, a, flag, false)
		}
	}
	for _, m := range reETH.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		a := strings.ToLower(text[m[0]:m[1]])
		if distinctChars(a[2:]) >= 4 {
			s.add(TypeETH, a, flag, false)
		}
	}
	for _, m := range reXMR.FindAllStringIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		if a := text[m[0]:m[1]]; validMonero(a) {
			s.add(TypeXMR, a, flag, false)
		}
	}
}

func distinctChars(s string) int {
	var seen [256]bool
	n := 0
	for i := 0; i < len(s); i++ {
		if !seen[s[i]] {
			seen[s[i]] = true
			n++
		}
	}
	return n
}

// reservedASN reports the AS numbers that are never real indicators: AS0,
// AS_TRANS (23456), documentation, private-use and reserved ranges (RFC 5398,
// 6996, 7300, 7607).
func reservedASN(n uint64) bool {
	switch {
	case n == 0, n == 23456, n == 65535, n == 4294967295:
		return true
	case n >= 64496 && n <= 64511, n >= 64512 && n <= 65534, n >= 65536 && n <= 65551:
		return true
	case n >= 4200000000 && n <= 4294967294:
		return true
	}
	return n > 4294967295
}

func (s *scanner) scanASN(text string, flag srcFlag) {
	for _, m := range reASN.FindAllStringSubmatchIndex(text, maxMatches) {
		if s.tick() {
			return
		}
		n, err := strconv.ParseUint(text[m[2]:m[3]], 10, 64)
		if err != nil || reservedASN(n) {
			continue
		}
		s.add(TypeASN, "AS"+strconv.FormatUint(n, 10), flag, false)
	}
}
