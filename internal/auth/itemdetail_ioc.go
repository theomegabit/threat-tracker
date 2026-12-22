package auth

import (
	"crypto/sha1" // #nosec G505 -- RFC 4122 version 5 UUIDs are defined over SHA-1; this is an identifier, not a security control
	"fmt"
	"strings"
	"unicode"
)

// iocGroup is one line of the collapsed IOC summary (design §6.2): the order of
// this list is the fixed display order, and a group may hold several extractor
// types (all hash types are "hashes").
type iocGroup struct {
	key, one, other string
	types           []string
}

var iocGroups = []iocGroup{
	{"ips", "IP", "IPs", []string{"ipv4", "ipv6"}},
	{"domains", "domain", "domains", []string{"domain"}},
	{"urls", "URL", "URLs", []string{"url"}},
	{"hashes", "hash", "hashes", []string{"md5", "sha1", "sha256", "sha512"}},
	{"files", "file name", "file names", []string{"filename"}},
	{"paths", "file path", "file paths", []string{"filepath"}},
	{"registry", "registry key", "registry keys", []string{"registry"}},
	{"emails", "email", "emails", []string{"email"}},
	{"wallets", "wallet", "wallets", []string{"btc", "eth", "xmr"}},
	{"asns", "ASN", "ASNs", []string{"asn"}},
	{"locations", "location", "locations", []string{"location"}},
}

func groupOf(typ string) int {
	for i, g := range iocGroups {
		for _, t := range g.types {
			if t == typ {
				return i
			}
		}
	}
	return -1
}

// defang writes an indicator the way reports do, so that no client turns it
// into a link: dots become [.], the scheme of a URL hxxp, "@" [@] and the colons
// of an IPv6 address [:]. Types that cannot be linked (hashes, paths, registry
// keys, wallets, ASNs, locations) are shown as they are.
func defang(typ, v string) string {
	switch typ {
	case "ipv4", "domain", "filename":
		return strings.ReplaceAll(v, ".", "[.]")
	case "email":
		return strings.ReplaceAll(strings.ReplaceAll(v, ".", "[.]"), "@", "[@]")
	case "ipv6":
		return strings.ReplaceAll(v, ":", "[:]")
	case "url":
		lower := strings.ToLower(v)
		switch {
		case strings.HasPrefix(lower, "https://"):
			v = "hxxps://" + v[len("https://"):]
		case strings.HasPrefix(lower, "http://"):
			v = "hxxp://" + v[len("http://"):]
		default:
			v = strings.Replace(v, "://", "[://]", 1)
		}
		return strings.ReplaceAll(v, ".", "[.]")
	}
	return v
}

// csvSafe stops a spreadsheet from running a value as a formula. It looks at
// the first significant character, past any leading whitespace or control
// characters (some importers strip those), and also treats the fullwidth
// forms of the formula characters as dangerous. A dangerous value gets a
// leading apostrophe; the value itself is otherwise kept as it was.
func csvSafe(v string) string {
	for _, r := range v {
		if unicode.IsSpace(r) || unicode.IsControl(r) {
			if r == '\t' || r == '\r' {
				return "'" + v // a leading tab or CR is itself a known trigger
			}
			continue
		}
		if strings.ContainsRune("=+-@\uFF1D\uFF0B\uFF0D\uFF20", r) {
			return "'" + v
		}
		return v
	}
	return v
}

// stixPatternFor returns the STIX 2.1 pattern of an indicator, or "" when the
// type has no standard cyber-observable (wallets, locations): those are in the
// CSV only. The value is the normalized one, never defanged.
func stixPatternFor(typ, v string) string {
	q := func(s string) string {
		return "'" + strings.NewReplacer(`\`, `\\`, `'`, `\'`).Replace(s) + "'"
	}
	switch typ {
	case "ipv4":
		return "[ipv4-addr:value = " + q(v) + "]"
	case "ipv6":
		return "[ipv6-addr:value = " + q(v) + "]"
	case "domain":
		return "[domain-name:value = " + q(v) + "]"
	case "url":
		return "[url:value = " + q(v) + "]"
	case "md5":
		return "[file:hashes.MD5 = " + q(v) + "]"
	case "sha1":
		return "[file:hashes.'SHA-1' = " + q(v) + "]"
	case "sha256":
		return "[file:hashes.'SHA-256' = " + q(v) + "]"
	case "sha512":
		return "[file:hashes.'SHA-512' = " + q(v) + "]"
	case "filename":
		return "[file:name = " + q(v) + "]"
	case "filepath":
		return "[directory:path = " + q(v) + "]"
	case "registry":
		return "[windows-registry-key:key = " + q(v) + "]"
	case "email":
		return "[email-addr:value = " + q(v) + "]"
	case "asn":
		n := strings.TrimPrefix(strings.ToUpper(v), "AS")
		if n == "" || strings.Trim(n, "0123456789") != "" || len(n) > 10 {
			return ""
		}
		return "[autonomous-system:number = " + strings.TrimLeft(n, "0") + "]"
	}
	return ""
}

// stixNamespace is the fixed namespace of the identifiers this application
// makes (a random UUID chosen once), so an indicator keeps its id across
// exports.
var stixNamespace = [16]byte{0x5b, 0x0c, 0x4a, 0x2e, 0x71, 0x0d, 0x4e, 0x3a, 0x9f, 0x55, 0x2a, 0xd1, 0x7c, 0x33, 0x80, 0x1b}

// uuid5 is an RFC 4122 name-based (SHA-1) UUID.
func uuid5(name string) string {
	h := sha1.New() // #nosec G401 nosemgrep: use-of-sha1 -- RFC 4122 v5 UUIDs are defined over SHA-1; a stable identifier, not a security control
	_, _ = h.Write(stixNamespace[:])
	_, _ = h.Write([]byte(name))
	s := h.Sum(nil)
	s[6] = s[6]&0x0f | 0x50
	s[8] = s[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", s[0:4], s[4:6], s[6:8], s[8:10], s[10:16])
}
