// Command extract-corpus runs the extractor over the golden corpus
// (testdata/extract-corpus) and prints precision and recall per IOC type and
// overall (design §14 item 3). It exits 1 when precision for IPv4, IPv6, any
// hash type, domains or CVEs is below 0.9.
//
//	go run ./cmd/extract-corpus [-dir testdata/extract-corpus] [-show ID] [-write]
//
// -show prints one document's extracted values next to its expectations;
// -write (a maintainer's aid, reviewed by hand afterwards) writes the current
// output as the expected file of every document that has none.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/extract"
)

// manifest lists the corpus documents.
type manifest struct {
	Documents []doc `json:"documents"`
}

type doc struct {
	ID        string `json:"id"`
	File      string `json:"file"`
	SourceURL string `json:"source_url"`
	Licence   string `json:"licence"`
	Kind      string `json:"kind"` // advisory | nvd
	Retrieved string `json:"retrieved"`
	Trimmed   string `json:"trimmed"`
}

// precisionGates are the types whose precision must stay at or above 0.9.
var precisionGates = []string{"ipv4", "ipv6", "md5", "sha1", "sha256", "sha512", "domain", "cve"}

type counts struct{ tp, fp, fn int }

func main() {
	dir := flag.String("dir", "testdata/extract-corpus", "corpus directory")
	show := flag.String("show", "", "print one document's output and expectations")
	write := flag.Bool("write", false, "write expected files for documents that have none")
	flag.Parse()
	if err := run(*dir, *show, *write); err != nil {
		fmt.Fprintln(os.Stderr, "extract-corpus:", err)
		os.Exit(1)
	}
}

func run(dir, show string, write bool) error {
	raw, err := os.ReadFile(filepath.Join(dir, "manifest.json")) // #nosec G304 -- developer-supplied directory
	if err != nil {
		return err
	}
	var m manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return err
	}
	ref, err := extract.Bundled()
	if err != nil {
		return err
	}
	per := map[string]*counts{}
	total := &counts{}
	for _, d := range m.Documents {
		text, err := os.ReadFile(filepath.Join(dir, d.File)) // #nosec G304 -- listed in the manifest
		if err != nil {
			return err
		}
		got, err := runDoc(d, string(text), ref)
		if err != nil {
			return err
		}
		expFile := filepath.Join(dir, strings.TrimSuffix(d.File, ".txt")+".expected.json")
		if _, err := os.Stat(expFile); err != nil && write {
			b, _ := json.MarshalIndent(got, "", "  ")
			if err := os.WriteFile(expFile, append(b, '\n'), 0o644); err != nil { // #nosec G306 -- public test data
				return err
			}
			fmt.Println("wrote", expFile)
			continue
		}
		want, err := readExpected(expFile)
		if err != nil {
			return fmt.Errorf("%s: %w", d.ID, err)
		}
		if show == d.ID {
			printDoc(d.ID, got, want)
		}
		for typ := range union(got, want) {
			c := per[typ]
			if c == nil {
				c = &counts{}
				per[typ] = c
			}
			g, w := toSet(got[typ]), toSet(want[typ])
			for v := range g {
				if w[v] {
					c.tp++
					total.tp++
				} else {
					c.fp++
					total.fp++
					if show == "" || show == d.ID {
						fmt.Printf("  FP %-12s %s  %s\n", d.ID, typ, v)
					}
				}
			}
			for v := range w {
				if !g[v] {
					c.fn++
					total.fn++
					if show == "" || show == d.ID {
						fmt.Printf("  FN %-12s %s  %s\n", d.ID, typ, v)
					}
				}
			}
		}
	}
	if write {
		return nil
	}
	return report(per, total)
}

func ratio(a, b int) string {
	if b == 0 {
		return "  n/a"
	}
	return fmt.Sprintf("%5.3f", float64(a)/float64(b))
}

func report(per map[string]*counts, total *counts) error {
	types := make([]string, 0, len(per))
	for t := range per {
		types = append(types, t)
	}
	sort.Strings(types)
	fmt.Printf("%-10s %6s %6s %6s %10s %10s\n", "type", "TP", "FP", "FN", "precision", "recall")
	for _, t := range types {
		c := per[t]
		fmt.Printf("%-10s %6d %6d %6d %10s %10s\n", t, c.tp, c.fp, c.fn, ratio(c.tp, c.tp+c.fp), ratio(c.tp, c.tp+c.fn))
	}
	fmt.Printf("%-10s %6d %6d %6d %10s %10s\n", "overall", total.tp, total.fp, total.fn, ratio(total.tp, total.tp+total.fp), ratio(total.tp, total.tp+total.fn))
	failed := false
	for _, t := range precisionGates {
		c := per[t]
		if c == nil || c.tp+c.fp == 0 {
			fmt.Printf("FAIL: no %s in the corpus to measure\n", t)
			failed = true
			continue
		}
		if p := float64(c.tp) / float64(c.tp+c.fp); p < 0.9 {
			fmt.Printf("FAIL: precision for %s is %.3f, below 0.9\n", t, p)
			failed = true
		}
	}
	if failed {
		return fmt.Errorf("the corpus gate failed")
	}
	fmt.Println("PASS: precision is at least 0.9 for ipv4, ipv6, md5, sha1, sha256, sha512, domain and cve")
	return nil
}

// result maps a type to its sorted values ("cve", "technique", "actor" and every IOC type).
type result map[string][]string

func runDoc(d doc, text string, ref *extract.RefData) (result, error) {
	var b strings.Builder
	for _, para := range strings.Split(text, "\n") {
		if strings.TrimSpace(para) != "" {
			b.WriteString("<p>" + html.EscapeString(para) + "</p>")
		}
	}
	title := d.ID
	res, err := extract.Extract(extract.Input{Title: title, HTML: b.String(), CanonicalURL: d.SourceURL, SourceURL: d.SourceURL}, ref, extract.Options{})
	if err != nil {
		return nil, err
	}
	out := result{"cve": res.CVEs, "technique": res.Techniques}
	for _, a := range res.Actors {
		out["actor"] = append(out["actor"], a.Name)
	}
	for _, i := range res.IOCs {
		out[i.Type] = append(out[i.Type], i.Value)
	}
	for k := range out {
		if len(out[k]) == 0 {
			delete(out, k)
			continue
		}
		sort.Strings(out[k])
	}
	return out, nil
}

func readExpected(path string) (result, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- derived from the manifest
	if err != nil {
		return nil, err
	}
	var r result
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, err
	}
	return r, nil
}

func union(a, b result) map[string]bool {
	out := map[string]bool{}
	for k := range a {
		out[k] = true
	}
	for k := range b {
		out[k] = true
	}
	return out
}

func toSet(l []string) map[string]bool {
	m := make(map[string]bool, len(l))
	for _, v := range l {
		m[v] = true
	}
	return m
}

func printDoc(id string, got, want result) {
	fmt.Printf("== %s\n", id)
	for typ := range union(got, want) {
		fmt.Printf("  %s: got %d want %d\n", typ, len(got[typ]), len(want[typ]))
	}
}
