package extract

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"unicode"
)

// The review of a new reference data snapshot (design §6.1). The reference data
// changes only with a release: `make refdata` builds a candidate snapshot from
// the upstream files, Review compares it with the snapshot that is committed
// now, and the person who runs it puts the report in the pull request. The
// reviewer reads the report before the new snapshot is merged, like code.
//
// Two kinds of finding:
//
//   - A failure is a defect no real upstream update has: the candidate does not
//     parse or is out of bounds (Build/Validate), it shrank by a fifth or more
//     against the committed snapshot, or a canary host lost its registrable
//     domain (a list that says every ".com" name is a public suffix is not the
//     public suffix list). `make refdata` then exits non-zero and writes nothing.
//   - A warning is something a reviewer must look at and decide: a new name that
//     fails the quality rules (it is made only of ordinary words, names a common
//     product, vendor or advisory phrase, contains a digit, is a short name or a
//     lone lower-case word), a change bigger than a normal update, a new wildcard
//     directly under a one-label suffix, a rule that moved between sections of
//     the list. The snapshot is still written; the report says what to look at.
//
// Names already in the committed snapshot are never checked again (15 of them
// would fail the ordinary-words rule: "Equation Group", "Cobalt Group", ...);
// only what is new is. Nothing here needs the network: the inputs are two
// snapshots.

// Churn bounds: the most a single update normally adds or removes. A real
// update (a quarterly ATT&CK release, a few dozen new actor names, a few weeks
// of suffix list edits) stays below them; a larger change is flagged.
const (
	maxTechChange   = 25  // techniques added plus removed (or 10% of the current count, if more)
	maxActorsNew    = 60  // actors added (or 10% of the current count)
	maxAliasesNew   = 200 // names added (or 15% of the current names)
	maxAliasesGone  = 200 // names removed (or 15% of the current names)
	maxPSLRuleDelta = 100 // list rules added plus removed (or 5% of the current rules)
	minAliasRunes   = 3   // a new name shorter than this (letters and digits) is flagged
	pslChurnPercent = 5   // see maxPSLRuleDelta
	techChurnPct    = 10  // see maxTechChange
	actorsNewPct    = 10  // see maxActorsNew
	aliasesPct      = 15  // see maxAliasesNew
	listCap         = 40  // entries printed per list in the report
)

// pslCanaries are hosts whose registrable domain must be the same in every
// list we accept. A list that breaks one of them is not the public suffix list.
var pslCanaries = []struct{ host, want string }{
	{"evil.com", "evil.com"},
	{"www.evil.net", "evil.net"},
	{"a.b.example.org", "example.org"},
	{"example.co.uk", "example.co.uk"},
	{"shop.example.com.au", "example.com.au"},
	{"www.example.de", "example.de"},
	{"foo.github.io", "foo.github.io"},
	{"www.example.jp", "example.jp"},
}

func atLeast(floor, pct, of int) int { return max(floor, of*pct/100) }

// Review is the result of comparing a candidate snapshot with the committed one.
type Review struct {
	Failures []string
	Warnings []string
	lines    []string
}

func (rv *Review) line(format string, a ...any) {
	rv.lines = append(rv.lines, fmt.Sprintf(format, a...))
}
func (rv *Review) fail(format string, a ...any) {
	m := fmt.Sprintf(format, a...)
	rv.Failures = append(rv.Failures, m)
	rv.lines = append(rv.lines, "  FAIL "+m)
}
func (rv *Review) warn(format string, a ...any) {
	m := fmt.Sprintf(format, a...)
	rv.Warnings = append(rv.Warnings, m)
	rv.lines = append(rv.lines, "  WARN "+m)
}

// list prints up to listCap sorted entries, quoted (the values come from
// downloaded files and may hold control characters).
func (rv *Review) list(title string, items []string) {
	if len(items) == 0 {
		return
	}
	sort.Strings(items)
	rv.line("%s (%d):", title, len(items))
	for i, it := range items {
		if i == listCap {
			rv.line("    ... and %d more", len(items)-listCap)
			break
		}
		rv.line("    %q", it)
	}
}

// Clean reports whether the review has no failure and no warning.
func (rv *Review) Clean() bool { return len(rv.Failures) == 0 && len(rv.Warnings) == 0 }

// Write prints the report.
func (rv *Review) Write(w io.Writer) {
	for _, l := range rv.lines {
		_, _ = fmt.Fprintln(w, l)
	}
	_, _ = fmt.Fprintf(w, "review result: %d failures, %d warnings\n", len(rv.Failures), len(rv.Warnings))
}

// ReviewSnapshot compares the candidate with the committed snapshot cur (nil
// when there is none yet) and builds the report. The candidate has already
// passed Build (and so Validate).
func ReviewSnapshot(cand, cur *RefData) *Review {
	rv := &Review{}
	rv.line("== reference data review: candidate %s ==", cand.Label)
	rv.checkCanaries(cand)
	if cur == nil {
		rv.line("no committed snapshot to compare with; the shape checks and canaries above are all that ran")
		return rv
	}
	rv.line("compared with the committed snapshot %s", cur.Label)
	rv.compareTechniques(cand, cur)
	rv.compareActors(cand, cur)
	rv.comparePSL(cand, cur)
	return rv
}

func (rv *Review) checkCanaries(r *RefData) {
	ps, err := r.prepare()
	rv.line("canaries (each host must keep its registrable domain):")
	for _, c := range pslCanaries {
		got, ok := "", false
		if err == nil {
			got, ok = ps.psl.Registered(c.host)
		}
		if broken("no-review-canary") { // negative proof only
			got, ok = c.want, true
		}
		if ok && got == c.want {
			rv.line("  PASS %s -> %s", c.host, got)
		} else {
			rv.fail("canary %s should have the registrable domain %s, got %q", c.host, c.want, got)
		}
	}
}

func (rv *Review) compareTechniques(cand, cur *RefData) {
	have := map[string]bool{}
	for _, t := range cur.Techniques {
		have[t.ID] = true
	}
	want := map[string]bool{}
	var added, removed []string
	for _, t := range cand.Techniques {
		want[t.ID] = true
		if !have[t.ID] {
			added = append(added, t.ID+" "+t.Name)
		}
	}
	for _, t := range cur.Techniques {
		if !want[t.ID] {
			removed = append(removed, t.ID+" "+t.Name)
		}
	}
	rv.line("techniques: %d -> %d (+%d / -%d)", len(cur.Techniques), len(cand.Techniques), len(added), len(removed))
	rv.list("  added techniques", added)
	rv.list("  removed techniques", removed)
	if len(cand.Techniques)*10 < len(cur.Techniques)*8 {
		rv.fail("the technique list shrank by a fifth or more")
	}
	if n := len(added) + len(removed); n > atLeast(maxTechChange, techChurnPct, len(cur.Techniques)) {
		rv.warn("technique churn %d is more than a normal update (%d)", n, atLeast(maxTechChange, techChurnPct, len(cur.Techniques)))
	}
}

// nameMap maps the folded form of every name (canonical and aliases) of a
// dataset to a spelling.
func nameMap(actors []ActorRef) map[string]string {
	m := make(map[string]string, len(actors)*3)
	for _, a := range actors {
		m[foldKey(a.Name)] = a.Name
		for _, al := range a.Aliases {
			if k := foldKey(al); m[k] == "" {
				m[k] = al
			}
		}
	}
	return m
}

func (rv *Review) compareActors(cand, cur *RefData) {
	old, now := nameMap(cur.Actors), nameMap(cand.Actors)
	oldActors, nowActors := map[string]string{}, map[string]string{}
	for _, a := range cur.Actors {
		oldActors[foldKey(a.Name)] = a.Name
	}
	for _, a := range cand.Actors {
		nowActors[foldKey(a.Name)] = a.Name
	}
	var newActors, goneActors, newNames, goneNames []string
	for k, n := range nowActors {
		if _, ok := oldActors[k]; !ok {
			newActors = append(newActors, n)
		}
	}
	for k, n := range oldActors {
		if _, ok := nowActors[k]; !ok {
			goneActors = append(goneActors, n)
		}
	}
	for k, n := range now {
		if _, ok := old[k]; !ok {
			newNames = append(newNames, n)
		}
	}
	for k, n := range old {
		if _, ok := now[k]; !ok {
			goneNames = append(goneNames, n)
		}
	}
	rv.line("actors and campaigns: %d -> %d (+%d / -%d)", len(cur.Actors), len(cand.Actors), len(newActors), len(goneActors))
	rv.line("names (actor names and aliases): %d -> %d (+%d / -%d)", len(old), len(now), len(newNames), len(goneNames))
	rv.list("  new actors", newActors)
	rv.list("  removed actors", goneActors)
	rv.list("  new names (actors and aliases)", append([]string(nil), newNames...))
	rv.list("  removed names", goneNames)
	if len(cand.Actors)*10 < len(cur.Actors)*8 {
		rv.fail("the actor list shrank by a fifth or more")
	}
	if len(newActors) > atLeast(maxActorsNew, actorsNewPct, len(cur.Actors)) {
		rv.warn("%d new actors is more than a normal update (%d)", len(newActors), atLeast(maxActorsNew, actorsNewPct, len(cur.Actors)))
	}
	if len(newNames) > atLeast(maxAliasesNew, aliasesPct, len(old)) {
		rv.warn("%d new names is more than a normal update (%d)", len(newNames), atLeast(maxAliasesNew, aliasesPct, len(old)))
	}
	if len(goneNames) > atLeast(maxAliasesGone, aliasesPct, len(old)) {
		rv.warn("%d removed names is more than a normal update (%d)", len(goneNames), atLeast(maxAliasesGone, aliasesPct, len(old)))
	}
	if broken("no-review-quality") { // negative proof only
		return
	}
	sort.Strings(newNames)
	for _, n := range newNames {
		if why := poorName(n); why != "" {
			rv.warn("new name %q: %s", n, why)
		}
	}
}

// poorName says why a name that is new to the dataset needs a reviewer's
// attention as a threat actor's name, or "" when it does not. Each rule exists
// because attribution matches names in ordinary text (actors.go): a name that
// is an everyday phrase attributes every advisory containing it.
func poorName(n string) string {
	toks := tokenize(n, 16)
	letters, digits := 0, 0
	for _, r := range n {
		switch {
		case unicode.IsLetter(r):
			letters++
		case unicode.IsDigit(r):
			digits++
		}
	}
	switch {
	case letters == 0 || letters+digits < minAliasRunes:
		return "too short, or no letters"
	case len(toks) == 0:
		return "no usable words"
	}
	for _, t := range toks {
		if vendorWords[t.lower] {
			return "contains a common product, vendor or advisory word (" + t.lower + ")"
		}
	}
	if digits > 0 {
		return "contains a digit (check it is not a version, year or CVE number)"
	}
	allOrdinary := true
	for _, t := range toks {
		if !ordinaryWord(t.lower) {
			allOrdinary = false
			break
		}
	}
	if allOrdinary {
		return "made only of ordinary words"
	}
	if len(toks) == 1 && toks[0].surface == toks[0].lower && strings.IndexFunc(toks[0].lower, unicode.IsLower) >= 0 {
		return "one word in lower case"
	}
	return ""
}

func ordinaryWord(w string) bool {
	return plainWords[w] || commonWords[w] || tooCommonWords[w] || genericWords[w]
}

// pslSections maps every rule of a list to whether it is in the ICANN section
// (a rule in both sections counts as ICANN, as in ParsePSL).
func pslSections(psl string) map[string]bool {
	m := map[string]bool{}
	icann := true
	for _, l := range strings.Split(psl, "\n") {
		l = strings.TrimSpace(l)
		switch {
		case l == "":
		case strings.HasPrefix(l, "//"):
			switch {
			case strings.Contains(l, "===BEGIN PRIVATE DOMAINS==="):
				icann = false
			case strings.Contains(l, "===BEGIN ICANN DOMAINS==="):
				icann = true
			}
		default:
			l = strings.ToLower(l)
			m[l] = icann || m[l]
		}
	}
	return m
}

func (rv *Review) comparePSL(cand, cur *RefData) {
	old, now := pslSections(cur.PSL), pslSections(cand.PSL)
	var added, removed, moved, special []string
	for rule, icann := range now {
		was, had := old[rule]
		switch {
		case !had:
			added = append(added, rule)
			if strings.HasPrefix(rule, "*.") || strings.HasPrefix(rule, "!") {
				special = append(special, rule)
			}
			if base, ok := strings.CutPrefix(rule, "*."); ok && !strings.Contains(base, ".") {
				rv.warn("new wildcard %q directly under a one-label suffix makes every name under .%s a public suffix", rule, base)
			}
		case was != icann:
			moved = append(moved, fmt.Sprintf("%s: %s -> %s", rule, sectionName(was), sectionName(icann)))
		}
	}
	for rule := range old {
		if _, ok := now[rule]; !ok {
			removed = append(removed, rule)
		}
	}
	rv.line("public suffix rules: %d -> %d (+%d / -%d, %d changed section)", len(old), len(now), len(added), len(removed), len(moved))
	rv.list("  added rules", added)
	rv.list("  removed rules", removed)
	rv.list("  rules that changed section", moved)
	rv.list("  new wildcard and exception rules", special)
	if len(moved) > 0 {
		rv.warn("%d list rules moved between the ICANN and private sections", len(moved))
	}
	if n := len(added) + len(removed); n > atLeast(maxPSLRuleDelta, pslChurnPercent, len(old)) {
		rv.warn("suffix list churn %d is more than a normal update (%d)", n, atLeast(maxPSLRuleDelta, pslChurnPercent, len(old)))
	}
}

func sectionName(icann bool) string {
	if icann {
		return "icann"
	}
	return "private"
}
