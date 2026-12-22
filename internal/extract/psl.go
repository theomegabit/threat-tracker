package extract

import (
	"bufio"
	"bytes"
	"errors"
	"strings"

	"golang.org/x/net/idna"
)

// PSL is a public suffix list parsed from the reference data snapshot. The
// standard library's neighbour, golang.org/x/net/publicsuffix, compiles its own
// fixed copy of the list and cannot load another, so the snapshot's list (one
// source for the whole dataset, built by `make refdata`) needs this small parser
// instead. It implements the algorithm at https://publicsuffix.org/list/ : exception
// rules win, then the longest matching rule; a name whose last label is not a
// listed ICANN suffix has no valid public suffix at all (we do not apply the
// "unlisted TLD is a suffix" default rule, because "foo.notatld" is not a
// domain).
type PSL struct {
	exact  map[string]bool // "co.uk" -> true (value: ICANN section)
	wild   map[string]bool // "*.ck" is stored as "ck"
	except map[string]bool // "!www.ck" is stored as "www.ck"
	rules  int
}

// Sentinels every real list has; a file missing them is not the list.
var pslRequired = []string{"com", "net", "org", "co.uk", "de"}

// ParsePSL parses the public_suffix_list.dat format. Rules in the ICANN section
// define which top-level domains exist; rules from the PRIVATE section
// (github.io and the like) only extend what counts as a public suffix.
func ParsePSL(data []byte) (*PSL, error) {
	p := &PSL{exact: map[string]bool{}, wild: map[string]bool{}, except: map[string]bool{}}
	icann := true
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 0, 4096), 1<<16)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "":
			continue
		case strings.HasPrefix(line, "//"):
			switch {
			case strings.Contains(line, "===BEGIN PRIVATE DOMAINS==="):
				icann = false
			case strings.Contains(line, "===BEGIN ICANN DOMAINS==="):
				icann = true
			}
			continue
		}
		// A rule ends at the first whitespace.
		if i := strings.IndexAny(line, " \t"); i >= 0 {
			line = line[:i]
		}
		line = strings.ToLower(line)
		kind := 0
		switch {
		case strings.HasPrefix(line, "!"):
			line, kind = line[1:], 1
		case strings.HasPrefix(line, "*."):
			line, kind = line[2:], 2
		}
		if line == "" || strings.ContainsAny(line, "*!/ ") {
			continue
		}
		if !isASCII(line) {
			a, err := idna.Lookup.ToASCII(line)
			if err != nil {
				continue
			}
			line = a
		}
		switch kind {
		case 1:
			p.except[line] = true
		case 2:
			p.wild[line] = true
		default:
			// A rule seen in the ICANN section keeps that status: repeating it
			// in the private section must not turn a top-level domain into a
			// private suffix (which would make it no longer a TLD).
			p.exact[line] = icann || p.exact[line]
		}
		p.rules++
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	for _, r := range pslRequired {
		if _, ok := p.exact[r]; !ok {
			return nil, errors.New("public suffix list lacks a rule every real list has")
		}
	}
	return p, nil
}

// Rules is how many rules the list holds.
func (p *PSL) Rules() int { return p.rules }

func isASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return false
		}
	}
	return true
}

// ValidTLD reports whether label is a top-level domain of the ICANN section.
func (p *PSL) ValidTLD(label string) bool {
	icann, ok := p.exact[label]
	return ok && icann
}

// Suffix returns the number of trailing labels of host that form its public
// suffix, and false when host's last label is not a listed top-level domain.
// host must be lower-case ASCII without a trailing dot.
func (p *PSL) Suffix(labels []string) (int, bool) {
	n := len(labels)
	if n == 0 || !p.ValidTLD(labels[n-1]) {
		return 0, false
	}
	best := 1
	for i := 0; i < n; i++ {
		s := strings.Join(labels[i:], ".")
		if p.except[s] {
			return n - i - 1, true
		}
		if _, ok := p.exact[s]; ok && n-i > best {
			best = n - i
		}
		if i+1 < n && p.wild[strings.Join(labels[i+1:], ".")] && n-i > best {
			best = n - i
		}
	}
	return best, true
}

// Registered returns the registered domain (public suffix plus one label) of
// host. ok is false when host has no valid public suffix, or is itself a public
// suffix (and so is not something anyone registered).
func (p *PSL) Registered(host string) (string, bool) {
	labels := strings.Split(host, ".")
	n, ok := p.Suffix(labels)
	if !ok || n >= len(labels) {
		return "", false
	}
	return strings.Join(labels[len(labels)-n-1:], "."), true
}
