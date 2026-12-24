// Package ioc turns text, CSV rows and STIX patterns into the indicators the IOC
// Tracker (design §8.6) tracks. It is shared by web (the submit API) and the
// worker, and makes no request: detection is the extractor's, refanging
// included, and nothing here ever resolves or contacts an indicator.
package ioc

import (
	"errors"
	"html"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"unicode"

	"github.com/theomegabit/threat-tracker/internal/extract"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// Types are the indicator types the tracker supports, in display order. They are
// the extractor's type names.
var Types = []string{
	extract.TypeIPv4, extract.TypeIPv6, extract.TypeDomain, extract.TypeURL, extract.TypeEmail,
	extract.TypeMD5, extract.TypeSHA1, extract.TypeSHA256, extract.TypeSHA512,
	extract.TypeASN, extract.TypeBTC, extract.TypeETH, extract.TypeXMR,
}

// Supported reports whether the tracker tracks indicators of the type.
func Supported(typ string) bool {
	for _, t := range Types {
		if t == typ {
			return true
		}
	}
	return false
}

// Bounds of what one request may hand over (design §4.5: hostile input).
const (
	// MaxValueBytes is the longest value, the same as the stored limit.
	MaxValueBytes = 2048
	// MaxRows is the most rows a preview shows and a save or import takes.
	MaxRows = 200
)

// Candidate is one indicator found in some text.
type Candidate struct {
	Type       string
	Value      string // normalized (value_norm)
	Confidence float32
}

// Parsed is what Parse found.
type Parsed struct {
	Candidates []Candidate
	// Unsupported counts the indicators found that are not a tracked type (file
	// names, file paths, registry keys, locations).
	Unsupported int
	// Truncated is true when a limit of the extractor or MaxRows cut it short.
	Truncated bool
}

// Parse finds the supported indicators in text: it refangs, detects each type,
// drops private and reserved addresses, well-known sites and everything of a
// type the tracker does not track, and removes duplicates. The most confident
// come first. text is plain text, not markup.
func Parse(ref *extract.RefData, text string, benign []string) (Parsed, error) {
	var out Parsed
	// The extractor reads markup: escape the text so it is read as it is.
	res, err := extract.Extract(extract.Input{HTML: "<pre>" + html.EscapeString(text) + "</pre>"}, ref, extract.Options{BenignDomains: benign})
	if err != nil {
		return out, err
	}
	out.Truncated = res.Truncated
	seen := map[[2]string]bool{}
	for _, c := range res.IOCs {
		if !Supported(c.Type) {
			out.Unsupported++
			continue
		}
		if !routable(c.Type, c.Value) {
			continue
		}
		k := [2]string{c.Type, c.Value}
		if seen[k] {
			continue
		}
		seen[k] = true
		if len(out.Candidates) >= MaxRows {
			out.Truncated = true
			break
		}
		out.Candidates = append(out.Candidates, Candidate{Type: c.Type, Value: c.Value, Confidence: c.Confidence})
	}
	return out, nil
}

// routable is the second check on addresses (the extractor has its own): an
// indicator that is not a public address, or a URL whose host is not one, is
// never tracked, so no lookup can name an internal address.
func routable(typ, value string) bool {
	if sources.Broken("ioc-private") { // fault for the end-to-end suite: the filter is not applied
		return true
	}
	switch typ {
	case extract.TypeIPv4, extract.TypeIPv6:
		a, err := netip.ParseAddr(value)
		return err == nil && extract.PublicIP(a)
	case extract.TypeURL:
		u, err := url.Parse(value)
		if err != nil {
			return false
		}
		if a, err := netip.ParseAddr(u.Hostname()); err == nil {
			return extract.PublicIP(a)
		}
	}
	return true
}

// Errors of Normalize. Their text is fixed and safe to show.
var (
	ErrEmpty  = errors.New("no value")
	ErrFormat = errors.New("not a single indicator of the stated type")
	ErrType   = errors.New("unsupported type")
)

// Normalize checks that value is one indicator of the given type and returns its
// normalized form. The value is read exactly as bulk paste reads text, so every
// rule (refang, public addresses only, well-known sites dropped) is the same.
func Normalize(ref *extract.RefData, typ, value string, benign []string) (string, error) {
	if !Supported(typ) {
		return "", ErrType
	}
	value = strings.TrimSpace(value)
	if value == "" {
		return "", ErrEmpty
	}
	if len(value) > MaxValueBytes || strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return "", ErrFormat
	}
	p, err := Parse(ref, value, benign)
	if err != nil {
		return "", err
	}
	// A URL also yields its host and an email address its domain: a value that
	// is a URL or an email address is that, not the host or the domain.
	if typ != extract.TypeURL && has(p.Candidates, extract.TypeURL) || typ != extract.TypeURL && typ != extract.TypeEmail && has(p.Candidates, extract.TypeEmail) {
		return "", ErrFormat
	}
	var found []string
	for _, c := range p.Candidates {
		if c.Type == typ {
			found = append(found, c.Value)
		}
	}
	if len(found) != 1 || !whole(typ, value, found[0]) {
		return "", ErrFormat
	}
	return found[0], nil
}

// whole reports whether norm, the one indicator the extractor found in value,
// is all of value: the extractor reads running text, so it stops at characters
// that cannot be part of an indicator ("https://host/a'b" yields
// "https://host/a", "8.8.8.8;AS13335" yields "8.8.8.8"). A single submitted
// value must be one indicator exactly; anything left over is refused, never
// silently dropped. value is normalized here the way the extractor normalizes
// a match, after the same refanging.
func whole(typ, value, norm string) bool {
	r := extract.Refang(value)
	switch typ {
	case extract.TypeIPv4, extract.TypeIPv6:
		a, err := netip.ParseAddr(r)
		return err == nil && a.String() == norm
	case extract.TypeDomain:
		return strings.TrimSuffix(strings.ToLower(r), ".") == norm
	case extract.TypeEmail, extract.TypeMD5, extract.TypeSHA1, extract.TypeSHA256, extract.TypeSHA512, extract.TypeETH:
		return strings.ToLower(r) == norm
	case extract.TypeBTC, extract.TypeXMR:
		return r == norm
	case extract.TypeASN:
		u := strings.ToUpper(r)
		if d, ok := strings.CutPrefix(u, "ASN"); ok {
			u = d
		} else if d, ok := strings.CutPrefix(u, "AS"); ok {
			u = d
		} else {
			return false
		}
		n, err := strconv.ParseUint(u, 10, 64)
		return err == nil && strings.TrimLeft(u, "0123456789") == "" && "AS"+strconv.FormatUint(n, 10) == norm
	case extract.TypeURL:
		return wholeURL(r) == norm
	}
	return false
}

// wholeURL is the extractor's normal form of a URL (extract addURL), or "" when
// value has parts that form leaves out (user info, a fragment), which a single
// submitted URL may not carry.
func wholeURL(value string) string {
	u, err := url.Parse(value)
	if err != nil || u.Opaque != "" || u.User != nil || u.Fragment != "" || strings.Contains(value, "#") {
		return ""
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	if host == "" {
		return ""
	}
	hp := host
	if a, err := netip.ParseAddr(host); err == nil {
		hp = a.Unmap().String()
		if a.Unmap().Is6() {
			hp = "[" + hp + "]"
		}
	}
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		hp += ":" + port
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	out := scheme + "://" + hp + path
	if u.RawQuery != "" {
		out += "?" + u.RawQuery
	}
	return out
}

// Detect finds the one indicator in a single submitted value, whatever its
// type. A value that holds several indicators is refused (bulk paste is for
// those).
func Detect(ref *extract.RefData, value string, benign []string) (Candidate, error) {
	value = strings.TrimSpace(value)
	if value == "" {
		return Candidate{}, ErrEmpty
	}
	if len(value) > MaxValueBytes || strings.IndexFunc(value, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		return Candidate{}, ErrFormat
	}
	p, err := Parse(ref, value, benign)
	if err != nil {
		return Candidate{}, err
	}
	// A URL also yields its host and an email address its domain: when there is
	// a URL (or an email address) it is the indicator.
	list := p.Candidates
	for _, parent := range []string{extract.TypeURL, extract.TypeEmail} {
		if has(list, parent) {
			var only []Candidate
			for _, c := range list {
				if c.Type == parent {
					only = append(only, c)
				}
			}
			list = only
			break
		}
	}
	if len(list) != 1 || !whole(list[0].Type, value, list[0].Value) {
		return Candidate{}, ErrFormat
	}
	return list[0], nil
}

func has(list []Candidate, typ string) bool {
	for _, c := range list {
		if c.Type == typ {
			return true
		}
	}
	return false
}
