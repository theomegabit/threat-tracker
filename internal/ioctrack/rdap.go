package ioctrack

import (
	"context"
	"embed"
	"encoding/json"
	"net/netip"
	"net/url"
	"strconv"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/extract"
)

// A snapshot of IANA's RDAP bootstrap files (RFC 9224), refreshed with
// `make rdap-bootstrap`. A lookup makes one request, so nothing is fetched to
// find the server.
//
//go:embed rdapdata/*.json
var rdapFiles embed.FS

// rdapData reads one bootstrap file. It is a variable only so the e2e build can
// give the fixture's servers; a real build never changes it.
var rdapData = func(name string) ([]byte, error) { return rdapFiles.ReadFile("rdapdata/" + name) }

// rdapWire rewrites the chosen https URL just before it is sent. The e2e build
// points it at the fixture; a real build leaves it alone.
var rdapWire = func(u string) string { return u }

type bootstrap struct {
	Services [][2][]string `json:"services"`
}

// rdapServer is the https RDAP base of the registry that holds the indicator:
// the longest matching domain suffix or address prefix, or the number range.
// Servers without https are skipped.
func rdapServer(typ, value string) string {
	name := map[string]string{extract.TypeDomain: "dns.json", extract.TypeIPv4: "ipv4.json",
		extract.TypeIPv6: "ipv6.json", extract.TypeASN: "asn.json"}[typ]
	if name == "" {
		return ""
	}
	raw, err := rdapData(name)
	if err != nil {
		return ""
	}
	var b bootstrap
	if json.Unmarshal(raw, &b) != nil {
		return ""
	}
	best, base := -1, ""
	for _, s := range b.Services {
		for _, entry := range s[0] {
			n := rdapMatch(typ, value, entry)
			if n <= best {
				continue
			}
			for _, u := range s[1] {
				if strings.HasPrefix(u, "https://") {
					best, base = n, u
					break
				}
			}
		}
	}
	return base
}

// rdapMatch is how well a bootstrap entry matches (-1: not at all).
func rdapMatch(typ, value, entry string) int {
	switch typ {
	case extract.TypeDomain:
		v, e := strings.ToLower(value), strings.ToLower(entry)
		if v == e || strings.HasSuffix(v, "."+e) {
			return len(e)
		}
	case extract.TypeIPv4, extract.TypeIPv6:
		a, aerr := netip.ParseAddr(value)
		p, perr := netip.ParsePrefix(entry)
		if aerr == nil && perr == nil && p.Contains(a) {
			return p.Bits()
		}
	case extract.TypeASN:
		n, err := strconv.ParseUint(strings.TrimPrefix(value, "AS"), 10, 32)
		lo, hi, _ := strings.Cut(entry, "-")
		if hi == "" {
			hi = lo
		}
		l, lerr := strconv.ParseUint(lo, 10, 32)
		h, herr := strconv.ParseUint(hi, 10, 32)
		if err == nil && lerr == nil && herr == nil && n >= l && n <= h {
			return 1
		}
	}
	return -1
}

type rdapEntity struct {
	Roles []string          `json:"roles"`
	VCard []json.RawMessage `json:"vcardArray"`
}

// fn is the formatted name in a jCard (RFC 7095): ["vcard", [["fn", {}, "text",
// "name"], ...]].
func (e rdapEntity) fn() string {
	if len(e.VCard) != 2 {
		return ""
	}
	var props [][]any
	if json.Unmarshal(e.VCard[1], &props) != nil {
		return ""
	}
	for _, p := range props {
		if len(p) >= 4 && p[0] == "fn" {
			s, _ := p[3].(string)
			return s
		}
	}
	return ""
}

// RDAP, registration data: always unknown (registration is not a verdict).
// Tags are the status and the registrar or network owner, related the name
// servers, first and last seen the registration and last-changed dates.
var rdap = provider{
	id:    "rdap",
	types: []string{extract.TypeDomain, extract.TypeIPv4, extract.TypeIPv6, extract.TypeASN},
	lookup: func(ctx context.Context, c *Call, _ Auth, ioc IOC) (Result, error) {
		base := rdapServer(ioc.Type, ioc.Value)
		if base == "" {
			return Result{Verdict: VerdictUnknown, Tags: []string{"no RDAP server"}}, nil
		}
		object, key := "ip", ioc.Value
		switch ioc.Type {
		case extract.TypeDomain:
			object = "domain"
		case extract.TypeASN:
			object, key = "autnum", strings.TrimPrefix(ioc.Value, "AS")
		}
		link, err := Auth{Base: base}.URL(nil, object, key)
		if err != nil {
			return Result{}, err
		}
		if u, perr := url.Parse(link); perr != nil || u.Scheme != "https" {
			return Result{}, ErrLookupFailed
		}
		body, found, err := ask(ctx, c, Auth{}, rdapWire(link), nil, "application/rdap+json", "application/json")
		if err != nil || !found {
			return result(link, nil), err
		}
		var out struct {
			Class   string   `json:"objectClassName"`
			Name    string   `json:"name"`
			Status  []string `json:"status"`
			Country string   `json:"country"`
			Events  []struct {
				Action string `json:"eventAction"`
				Date   string `json:"eventDate"`
			} `json:"events"`
			Entities []rdapEntity `json:"entities"`
			NS       []struct {
				Name string `json:"ldhName"`
			} `json:"nameservers"`
		}
		if err := decode(body, &out); err != nil {
			return Result{}, err
		}
		if out.Class == "" {
			return Result{}, errAnswer
		}
		r := result(link, body)
		r.Tags = append([]string{out.Name, out.Country}, out.Status...)
		for _, e := range first(out.Entities, 20) {
			for _, role := range e.Roles {
				if n := e.fn(); n != "" && (role == "registrar" || role == "registrant") {
					r.Tags = append(r.Tags, role+": "+n)
				}
			}
		}
		for _, n := range first(out.NS, 20) {
			r.Related = append(r.Related, strings.ToLower(n.Name))
		}
		for _, e := range out.Events {
			switch e.Action {
			case "registration":
				r.FirstSeen = date(e.Date)
			case "last changed":
				r.LastSeen = date(e.Date)
			}
		}
		return r, nil
	},
}
