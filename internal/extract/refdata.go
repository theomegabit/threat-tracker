package extract

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	_ "embed" // the bundled snapshot
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// RefData is the compact reference data the extractor needs: ATT&CK technique
// ids, threat actors and campaigns with their aliases, and the public suffix
// list. It is the unit that is bundled with the binary and validated.
type RefData struct {
	Format     int         `json:"format"`
	Label      string      `json:"label"` // the day it was built, e.g. 2026-12-21
	Sources    []RefSource `json:"sources"`
	Techniques []Technique `json:"techniques"`
	Actors     []ActorRef  `json:"actors"`
	// PSL is the public suffix list, rules only (comments and blank lines
	// removed, the section markers kept).
	PSL string `json:"psl"`

	once sync.Once
	prep *prepared
}

// RefSource records where a part of the data came from.
type RefSource struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Version string `json:"version"`
	License string `json:"license"`
}

// Technique is one ATT&CK enterprise technique or sub-technique.
type Technique struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// ActorRef is a threat actor or campaign with the names it is known by.
type ActorRef struct {
	Name    string   `json:"name"`
	Kind    string   `json:"kind"` // group | campaign
	Ref     string   `json:"ref,omitempty"`
	Aliases []string `json:"aliases,omitempty"`
}

//go:embed data/refdata.json.gz
var bundledGz []byte

const refFormat = 1

// Bounds a dataset must satisfy. They are sanity checks (a truncated or wrong
// file must not become the bundled snapshot), wide enough that real growth never
// trips them.
const (
	minTechniques = 400
	maxTechniques = 5000
	minActors     = 150
	maxActors     = 20000
	maxAliases    = 100 // per actor; the bundled data's most is 28
	minPSLRules   = 5000
	maxPSLRules   = 100000
	maxRefBytes   = 8 << 20 // decompressed snapshot
)

var techniqueID = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)

// Validate checks a dataset against the bounds above. The error is a fixed
// category; it never repeats content from the data.
func (r *RefData) Validate() error {
	if r.Format != refFormat {
		return errors.New("unsupported reference data format")
	}
	if n := len(r.Techniques); n < minTechniques || n > maxTechniques {
		return errors.New("technique count out of bounds")
	}
	seen := map[string]bool{}
	for _, t := range r.Techniques {
		if !techniqueID.MatchString(t.ID) || t.Name == "" || len(t.Name) > 200 || seen[t.ID] {
			return errors.New("bad technique entry")
		}
		seen[t.ID] = true
	}
	if !seen["T1059"] || !seen["T1059.001"] {
		return errors.New("technique list lacks a technique every ATT&CK release has")
	}
	if n := len(r.Actors); n < minActors || n > maxActors {
		return errors.New("actor count out of bounds")
	}
	names := map[string]bool{}
	for _, a := range r.Actors {
		if a.Name == "" || len(a.Name) > 120 || (a.Kind != "group" && a.Kind != "campaign") || len(a.Aliases) > maxAliases {
			return errors.New("bad actor entry")
		}
		for _, al := range a.Aliases {
			if al == "" || len(al) > 120 {
				return errors.New("bad actor alias")
			}
		}
		if names[strings.ToLower(a.Name)] {
			return errors.New("duplicate actor name")
		}
		names[strings.ToLower(a.Name)] = true
	}
	// Preparing the dataset (parsing the list, indexing the names) is part of
	// validation, so it happens once, when the data is loaded, and never while an
	// item is being extracted.
	ps, err := r.prepare()
	if err != nil {
		return errors.New("bad public suffix list")
	}
	if ps.actors.overflow {
		return errors.New("too many actor names start with the same word")
	}
	if n := ps.psl.Rules(); n < minPSLRules || n > maxPSLRules {
		return errors.New("public suffix rule count out of bounds")
	}
	return nil
}

// Counts summarises a dataset for logs and the review report.
func (r *RefData) Counts() map[string]int {
	return map[string]int{"techniques": len(r.Techniques), "actors": len(r.Actors), "psl_rules": strings.Count(r.PSL, "\n")}
}

// Marshal returns the gzip-compressed JSON form (what is bundled).
func (r *RefData) Marshal() ([]byte, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression)
	if _, err := zw.Write(raw); err != nil {
		return nil, err
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// Unmarshal reads and validates the gzip-compressed form. The decompressed size
// is capped (a damaged or malicious snapshot must not exhaust memory).
func Unmarshal(gz []byte) (*RefData, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, errors.New("reference data is not gzip")
	}
	raw, err := io.ReadAll(io.LimitReader(zr, maxRefBytes+1))
	if err != nil || len(raw) > maxRefBytes {
		return nil, errors.New("reference data is unreadable or too large")
	}
	r := &RefData{}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(r); err != nil {
		return nil, errors.New("reference data is not valid JSON of the expected shape")
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

// Digest is a fingerprint of the compressed form, for the review report.
func Digest(gz []byte) string {
	sum := sha256.Sum256(gz)
	return hex.EncodeToString(sum[:])
}

var (
	bundledOnce sync.Once
	bundled     *RefData
	bundledErr  error
)

// Bundled returns the snapshot compiled into the binary.
func Bundled() (*RefData, error) {
	bundledOnce.Do(func() { bundled, bundledErr = Unmarshal(bundledGz) })
	return bundled, bundledErr
}

// ── Building the snapshot from the upstream files ─────────────────────────

// Upstream holds the raw upstream files. The generator (cmd/gen-refdata) builds
// a snapshot from them with Build.
type Upstream struct {
	Techniques, Groups, Campaigns, Actors, PSL []byte
}

// The upstream files. MISP's galaxy files are a CC0 JSON mirror of MITRE's
// ATT&CK content; the official STIX bundle is 55 MB, so the mirror's per-kind
// files (each under 3 MB) are used.
const (
	mispBase       = "https://raw.githubusercontent.com/MISP/misp-galaxy/main/clusters/"
	URLTechniques  = mispBase + "mitre-attack-pattern.json"
	URLGroups      = mispBase + "mitre-intrusion-set.json"
	URLCampaigns   = mispBase + "mitre-campaign.json"
	URLActors      = mispBase + "threat-actor.json"
	URLPSL         = "https://publicsuffix.org/list/public_suffix_list.dat"
	mitreLicense   = "MITRE ATT&CK Terms of Use (royalty-free, keep MITRE's copyright and licence notice); mirror data CC0 1.0"
	mispLicense    = "CC0 1.0 Universal (the MISP galaxy JSON files are dual-licensed CC0 / BSD-2-Clause)"
	pslLicense     = "Mozilla Public License 2.0"
	maxUpstreamKey = 1 << 20
)

type cluster struct {
	Version int `json:"version"`
	Values  []struct {
		Value string `json:"value"`
		Meta  struct {
			ExternalID json.RawMessage `json:"external_id"`
			KillChain  []string        `json:"kill_chain"`
			Synonyms   []string        `json:"synonyms"`
		} `json:"meta"`
	} `json:"values"`
}

func parseCluster(data []byte) (*cluster, error) {
	c := &cluster{}
	if err := json.Unmarshal(data, c); err != nil {
		return nil, errors.New("upstream file is not valid JSON of the expected shape")
	}
	if len(c.Values) == 0 {
		return nil, errors.New("upstream file has no entries")
	}
	return c, nil
}

// firstString reads a JSON string or the first element of a JSON string list.
func firstString(raw json.RawMessage) string {
	var s string
	if json.Unmarshal(raw, &s) == nil {
		return s
	}
	var l []string
	if json.Unmarshal(raw, &l) == nil && len(l) > 0 {
		return l[0]
	}
	return ""
}

var (
	idSuffix  = regexp.MustCompile(`\s+-\s+[GCST]\d{4}(\.\d{3})?$`)
	bareIDRef = regexp.MustCompile(`^[GCST]\d{4}(\.\d{3})?$`)
)

// Build parses the upstream files into a snapshot and validates it.
func Build(up Upstream, now time.Time) (*RefData, error) {
	r := &RefData{Format: refFormat, Label: now.UTC().Format("2006-01-02")}

	tech, err := parseCluster(up.Techniques)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, v := range tech.Values {
		id := firstString(v.Meta.ExternalID)
		if !techniqueID.MatchString(id) || seen[id] {
			continue
		}
		enterprise := false
		for _, k := range v.Meta.KillChain {
			if strings.HasPrefix(k, "attack-") { // not mobile-attack-, ics-attack-, pre-attack
				enterprise = true
			}
		}
		if !enterprise {
			continue
		}
		seen[id] = true
		r.Techniques = append(r.Techniques, Technique{ID: id, Name: idSuffix.ReplaceAllString(v.Value, "")})
	}
	sort.Slice(r.Techniques, func(i, j int) bool { return r.Techniques[i].ID < r.Techniques[j].ID })

	groups, err := parseCluster(up.Groups)
	if err != nil {
		return nil, err
	}
	camps, err := parseCluster(up.Campaigns)
	if err != nil {
		return nil, err
	}
	misp, err := parseCluster(up.Actors)
	if err != nil {
		return nil, err
	}
	r.Actors = foldActors(groups, camps, misp)

	if _, err := ParsePSL(up.PSL); err != nil {
		return nil, err
	}
	r.PSL = compactPSL(up.PSL)

	r.Sources = []RefSource{
		{"ATT&CK enterprise techniques (MISP galaxy mitre-attack-pattern)", URLTechniques, fmt.Sprintf("galaxy version %d", tech.Version), mitreLicense},
		{"ATT&CK groups (MISP galaxy mitre-intrusion-set)", URLGroups, fmt.Sprintf("galaxy version %d", groups.Version), mitreLicense},
		{"ATT&CK campaigns (MISP galaxy mitre-campaign)", URLCampaigns, fmt.Sprintf("galaxy version %d", camps.Version), mitreLicense},
		{"MISP galaxy threat-actor", URLActors, fmt.Sprintf("galaxy version %d", misp.Version), mispLicense},
		{"Public Suffix List", URLPSL, pslVersion(up.PSL), pslLicense},
	}
	if err := r.Validate(); err != nil {
		return nil, err
	}
	return r, nil
}

func pslVersion(data []byte) string {
	for _, line := range strings.Split(string(data[:min(len(data), 2048)]), "\n") {
		if v, ok := strings.CutPrefix(strings.TrimSpace(line), "// VERSION:"); ok {
			return strings.TrimSpace(v)
		}
	}
	return "unknown"
}

// compactPSL drops comments and blank lines, keeping the section markers.
func compactPSL(data []byte) string {
	var b strings.Builder
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case strings.HasPrefix(line, "//"):
			if strings.Contains(line, "===BEGIN") || strings.Contains(line, "===END") {
				b.WriteString(line + "\n")
			}
		default:
			if i := strings.IndexAny(line, " \t"); i >= 0 {
				line = line[:i]
			}
			b.WriteString(line + "\n")
		}
	}
	return b.String()
}

// foldActors merges ATT&CK groups, ATT&CK campaigns and MISP threat actors into
// one list where every name belongs to exactly one entry:
//   - ATT&CK entries come first and keep their own name as the canonical one;
//   - a MISP entry that shares any name (its own or a synonym) with an entry
//     already in the list is folded into the first such entry, which gains its
//     synonyms; one that shares none is a new entry;
//   - a name claimed by two entries stays with the first, so an ambiguous alias
//     never points at two actors.
//
// Bare ids ("G0006") are not names and are dropped.
func foldActors(groups, camps, misp *cluster) []ActorRef {
	type entry struct {
		ActorRef
		names []string // every name offered for this entry, canonical first
	}
	var list []*entry
	owner := map[string]*entry{}
	claim := func(e *entry, names []string) {
		for _, n := range names {
			if k := foldKey(n); k != "" && owner[k] == nil {
				owner[k] = e
			}
		}
	}
	add := func(c *cluster, kind string, mitre bool) {
		for _, v := range c.Values {
			name := strings.TrimSpace(idSuffix.ReplaceAllString(v.Value, ""))
			if name == "" || bareIDRef.MatchString(name) {
				continue
			}
			names := append([]string{name}, v.Meta.Synonyms...)
			var target *entry
			if !mitre {
				for _, n := range names {
					if o := owner[foldKey(n)]; o != nil && foldKey(n) != "" {
						target = o
						break
					}
				}
			} else if o := owner[foldKey(name)]; o != nil {
				target = o // the same ATT&CK name twice: the first wins
			}
			if target != nil {
				target.names = append(target.names, names...)
				claim(target, names)
				continue
			}
			e := &entry{ActorRef: ActorRef{Name: name, Kind: kind}, names: names}
			if mitre {
				e.Ref = firstString(v.Meta.ExternalID)
			}
			list = append(list, e)
			claim(e, names)
		}
	}
	add(groups, "group", true)
	add(camps, "campaign", true)
	add(misp, "group", false)

	out := make([]ActorRef, 0, len(list))
	for _, e := range list {
		var aliases []string
		have := map[string]bool{foldKey(e.Name): true}
		for _, a := range e.names {
			a = strings.TrimSpace(a)
			k := foldKey(a)
			if k == "" || have[k] || bareIDRef.MatchString(a) || len(a) > 120 || owner[k] != e {
				continue
			}
			have[k] = true
			aliases = append(aliases, a)
		}
		sort.Strings(aliases)
		if len(aliases) > maxAliases {
			aliases = aliases[:maxAliases]
		}
		out = append(out, ActorRef{Name: e.Name, Kind: e.Kind, Ref: e.Ref, Aliases: aliases})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// foldKey is the comparison form of a name: letters and digits only, lower-case.
func foldKey(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		if unicode.IsLetter(r) || unicode.IsDigit(r) {
			b.WriteRune(r)
		}
	}
	return b.String()
}
