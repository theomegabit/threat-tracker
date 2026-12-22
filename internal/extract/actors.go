package extract

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// prepared is the matching form of a RefData: built once, then read-only.
type prepared struct {
	psl    *PSL              // the dataset's public suffix list
	tech   map[string]string // technique id -> name
	actors *actorIndex
}

func (r *RefData) prepare() (*prepared, error) {
	var err error
	r.once.Do(func() {
		var psl *PSL
		psl, err = ParsePSL([]byte(r.PSL))
		if err != nil {
			return
		}
		p := &prepared{psl: psl, tech: make(map[string]string, len(r.Techniques))}
		for _, t := range r.Techniques {
			p.tech[t.ID] = t.Name
		}
		p.actors = buildActorIndex(r.Actors)
		r.prep = p
	})
	if err != nil {
		return nil, err
	}
	if r.prep == nil {
		return nil, errNotPrepared
	}
	return r.prep, nil
}

// registered returns the registered domain of host, and whether host is a valid
// domain at all (its top-level domain is in the ICANN section of the dataset's
// list and it is not itself a public suffix). The list is the bundled snapshot's,
// reviewed when the snapshot was built (cmd/gen-refdata).
func (p *prepared) registered(host string) (string, bool) {
	return p.psl.Registered(host)
}

type prepError string

func (e prepError) Error() string { return string(e) }

const errNotPrepared = prepError("reference data could not be prepared")

// Actor matching (design §6.1).
//
// Text and names are cut into tokens (a run of letters, or a run of digits;
// "APT-28", "APT 28" and "APT28" are all [apt 28]). A name matches when its
// tokens appear in the text one after the other, separated only by spaces,
// hyphens or underscores (no newline, no punctuation), and when the match is
// not glued to other letters or digits. Rules that keep ordinary words from
// matching:
//
//  1. A name shorter than 3 letters and digits is dropped.
//  2. A name with no letters is dropped.
//  3. A name made only of generic words ("Group", "Team", "Unit", "Cluster",
//     "Actor", "Threat", "APT" ...) is dropped unless it also carries a number of
//     two or more digits ("Group 3" is dropped; "APT 28" and "Threat Group-3390"
//     are kept).
//  4. A name that is one word of up to 4 letters ("Wolf") must match with the
//     exact capitalisation of the reference data.
//  5. A name that is one ordinary English word ("Silence", "Inception",
//     "Dragonfly": the commonWords list) must match with the exact
//     capitalisation (Title case, or ALL CAPS of 4+ letters) and is dropped
//     when the reference spells it in lower case. Words in tooCommonWords
//     ("Mercury", "Lead", "Play") match only in their ALL CAPS spelling.
//  6. A name whose every word is an ordinary English word must match with the
//     exact capitalisation.
//
// Every other name matches in any case. Where several names match at one place
// the longest one wins. At most maxActors actors are reported per item.
type actorIndex struct {
	byFirst map[string][]*aliasEntry
	gap     string // the characters allowed between two words of one name
	// overflow is true when more than maxAliasesPerFirstToken names started with
	// the same word. Validate refuses such a dataset; an index built from one
	// anyway (never validated) keeps only the first maxAliasesPerFirstToken of
	// each bucket.
	overflow bool
}

// Bounds on hostile reference data (design §4.5). The work to match one input
// token is the number of names that start with it, so that number is capped;
// the real data's largest group ("Storm") has 74.
const (
	maxAliasesPerFirstToken = 200
	// checkEvery is how many name comparisons pass between two looks at the clock.
	checkEvery = 64
)

type aliasEntry struct {
	toks      []string // lower-case tokens
	surf      []string // tokens as spelled in the reference data
	caseExact bool
	actor     int // index into RefData.Actors
}

type token struct {
	start, end int
	lower      string
	surface    string
}

// tokenize cuts s into letter runs and digit runs. It stops after limit tokens.
func tokenize(s string, limit int) []token {
	var out []token
	start := -1
	kind := 0 // 1 letters, 2 digits
	flush := func(end int) {
		if start >= 0 {
			surf := s[start:end]
			out = append(out, token{start: start, end: end, lower: strings.ToLower(surf), surface: surf})
		}
		start = -1
	}
	for i, r := range s {
		k := 0
		switch {
		case unicode.IsLetter(r):
			k = 1
		case unicode.IsDigit(r):
			k = 2
		}
		if k == 0 {
			flush(i)
			kind = 0
			continue
		}
		if start >= 0 && k != kind {
			flush(i)
		}
		if start < 0 {
			start = i
			kind = k
		}
		if len(out) >= limit {
			return out
		}
	}
	flush(len(s))
	return out
}

var genericWords = map[string]bool{
	"group": true, "team": true, "unit": true, "cluster": true, "set": true, "actor": true, "actors": true,
	"threat": true, "apt": true, "the": true, "of": true, "and": true, "operation": true, "campaign": true,
	"ta": true, "unc": true, "dev": true, "temp": true, "storm": true, "fin": true,
}

func buildActorIndex(actors []ActorRef) *actorIndex {
	ix := &actorIndex{byFirst: map[string][]*aliasEntry{}, gap: " -_\u00a0\u2013\u2014'\u2019"}
	capped := !broken("no-bucket-cap")
	for i, a := range actors {
		names := append([]string{a.Name}, a.Aliases...)
		for _, n := range names {
			e := compileAlias(n)
			if e == nil {
				continue
			}
			e.actor = i
			if capped && len(ix.byFirst[e.toks[0]]) >= maxAliasesPerFirstToken {
				ix.overflow = true
				continue
			}
			ix.byFirst[e.toks[0]] = append(ix.byFirst[e.toks[0]], e)
		}
	}
	return ix
}

func compileAlias(name string) *aliasEntry {
	toks := tokenize(name, 16)
	if len(toks) == 0 || len(toks) > 8 {
		return nil
	}
	e := &aliasEntry{}
	letters, digits := 0, 0
	alpha, nonGeneric, bigNumber := 0, 0, false
	allCommon := true
	for _, t := range toks {
		e.toks = append(e.toks, t.lower)
		e.surf = append(e.surf, t.surface)
		r, _ := utf8.DecodeRuneInString(t.surface)
		if unicode.IsDigit(r) {
			digits += len(t.surface)
			if utf8.RuneCountInString(t.surface) >= 2 {
				bigNumber = true
			}
			allCommon = false
			continue
		}
		n := utf8.RuneCountInString(t.surface)
		letters += n
		alpha++
		if !genericWords[t.lower] {
			nonGeneric++
		}
		if !commonWords[t.lower] {
			allCommon = false
		}
	}
	if letters+digits < 3 || alpha == 0 { // rules 1 and 2
		return nil
	}
	if nonGeneric == 0 && !bigNumber { // rule 3
		return nil
	}
	switch {
	case len(toks) == 1 && digits == 0 && commonWords[toks[0].lower]: // rule 5
		s := toks[0].surface
		allCaps := s == strings.ToUpper(s) && letters >= 4
		first, _ := utf8.DecodeRuneInString(s)
		title := unicode.IsUpper(first) && s[len(string(first)):] == strings.ToLower(s[len(string(first)):])
		switch {
		case allCaps:
		case title && !tooCommonWords[toks[0].lower]:
		default:
			return nil
		}
		e.caseExact = true
	case len(toks) == 1 && letters <= 4: // rule 4
		e.caseExact = true
	case allCommon: // rule 6
		e.caseExact = true
	}
	return e
}

const maxActorsPerItem = 50

// match returns the indexes (into RefData.Actors) of the actors named in text,
// in order of first appearance. expired is polled inside the loop over the names
// that share a first word (every checkEvery comparisons) and every 2048 input
// tokens, so neither a long text nor a crowded bucket can hold the matcher past
// the caller's time budget.
func (ix *actorIndex) match(text string, expired func() bool) []int {
	toks := tokenize(text, maxTokens)
	var found []int
	seen := map[int]bool{}
	work := 0
	inLoop := !broken("no-inloop-deadline")
	for i := 0; i < len(toks); i++ {
		if i%2048 == 0 && expired() {
			break
		}
		cands := ix.byFirst[toks[i].lower]
		if len(cands) == 0 {
			continue
		}
		if i > 0 && toks[i-1].end == toks[i].start {
			continue // glued to the token before it
		}
		var best *aliasEntry
		for _, c := range cands {
			if work++; inLoop && work%checkEvery == 0 && expired() {
				return found
			}
			if !matchAt(toks, i, c, text, ix.gap) {
				continue
			}
			if best == nil || len(c.toks) > len(best.toks) {
				best = c
			}
		}
		if best == nil {
			continue
		}
		last := toks[i+len(best.toks)-1]
		if i+len(best.toks) < len(toks) && toks[i+len(best.toks)].start == last.end {
			continue // glued to the token after it
		}
		if !seen[best.actor] {
			seen[best.actor] = true
			found = append(found, best.actor)
			if len(found) >= maxActorsPerItem {
				break
			}
		}
		i += len(best.toks) - 1
	}
	return found
}

func matchAt(toks []token, i int, c *aliasEntry, text, gap string) bool {
	if i+len(c.toks) > len(toks) {
		return false
	}
	for k, want := range c.toks {
		t := toks[i+k]
		if t.lower != want {
			return false
		}
		if c.caseExact && t.surface != c.surf[k] {
			return false
		}
		if k > 0 {
			g := text[toks[i+k-1].end:t.start]
			if len(g) > 3 || strings.Trim(g, gap) != "" {
				return false
			}
		}
	}
	return true
}
