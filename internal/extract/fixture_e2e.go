//go:build e2e

package extract

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// RunE2E runs the commands of the extraction end-to-end suite. It is compiled
// only with the e2e build tag and never exists in a real image. The second
// result is false when args is not one of its commands.
//
//	extract-fixture PUBLIC-IP
//
// is a public-looking feed server plus the wildcard DNS server of the sources
// suite. Content (port 80) is chosen by Host: feed.threatnews.org/extract.xml is
// an RSS feed with the suite's items. Control (port 9000): /ctl/ping,
// /ctl/log?host=H (the requests the content server saw for host H, so the suite
// can prove the worker made no request for reference data) and /ctl/reset.
//
//	extract-refdata DIR MODE
//
// writes the five upstream files of the reference data into DIR, built from the
// bundled snapshot, for `gen-refdata -check DIR` (see writeUpstream for the
// modes). It needs no network.
//
//	extract-hostile MODE
//
// is the time-bound harness (hostile_e2e.go).
func RunE2E(args []string, stdout, stderr io.Writer) (int, bool) {
	if len(args) > 0 && args[0] == "extract-hostile" {
		return runHostile(args[1:], stdout, stderr), true
	}
	if len(args) > 0 && args[0] == "extract-refdata" {
		if len(args) != 3 {
			_, _ = fmt.Fprintln(stderr, "usage: extract-refdata DIR MODE")
			return 2, true
		}
		if err := writeUpstream(args[1], args[2]); err != nil {
			_, _ = fmt.Fprintln(stderr, "extract-refdata:", err)
			return 1, true
		}
		return 0, true
	}
	if len(args) == 0 || args[0] != "extract-fixture" {
		return 0, false
	}
	if len(args) != 2 {
		_, _ = fmt.Fprintln(stderr, "usage: extract-fixture PUBLIC-IP")
		return 2, true
	}
	ip := net.ParseIP(args[1]).To4()
	if ip == nil {
		_, _ = fmt.Fprintln(stderr, "bad IP")
		return 2, true
	}
	f := &xfixture{}
	go sources.ServeWildcardDNS(ip)
	go func() {
		_ = (&http.Server{Addr: ":80", Handler: http.HandlerFunc(f.content), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe()
	}()
	go func() {
		_ = (&http.Server{Addr: ":9000", Handler: http.HandlerFunc(f.control), ReadHeaderTimeout: 5 * time.Second}).ListenAndServe()
	}()
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	<-stop
	return 0, true
}

type xfixture struct {
	mu  sync.Mutex
	log []string
}

func (f *xfixture) record(r *http.Request) {
	host := r.Host
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	f.mu.Lock()
	f.log = append(f.log, strings.ToLower(host)+" "+r.URL.Path)
	f.mu.Unlock()
}

func (f *xfixture) control(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/ctl/ping":
		_, _ = io.WriteString(w, "pong")
	case "/ctl/log":
		host := strings.ToLower(r.URL.Query().Get("host"))
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, l := range f.log {
			if host == "" || strings.HasPrefix(l, host+" ") {
				_, _ = io.WriteString(w, l+"\n") // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture control log (plain text, test build only)
			}
		}
	case "/ctl/reset":
		f.mu.Lock()
		f.log = nil
		f.mu.Unlock()
		_, _ = io.WriteString(w, "ok")
	default:
		http.NotFound(w, r)
	}
}

func (f *xfixture) content(w http.ResponseWriter, r *http.Request) {
	f.record(r)
	host := strings.ToLower(r.Host)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	switch {
	case host == "feed.threatnews.org" && r.URL.Path == "/extract.xml":
		w.Header().Set("Content-Type", "application/rss+xml; charset=utf-8")
		_, _ = io.WriteString(w, feedXML) // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture feed served to the worker (test build only)
	default:
		http.NotFound(w, r)
	}
}

// feedXML is the suite's feed. Item A carries every kind of indicator and every
// filter case; B shares some of A's values; C names an actor that the bundled
// reference data does not know.
const feedXML = `<?xml version="1.0" encoding="UTF-8"?>
<rss version="2.0"><channel><title>Threat news</title><link>http://feed.threatnews.org/</link><description>fixture</description>
<item><title>Advisory A: APT29 exploits CVE-2024-3400</title><link>http://feed.threatnews.org/a1</link><guid>a1</guid><pubDate>Mon, 21 Dec 2026 09:00:00 GMT</pubDate>
<description><![CDATA[
<p>APT29 (Cozy Bear) is exploiting CVE-2024-3400 and cve-2023-4966. Techniques: T1059.001 and T1566.002; T9999 is not a technique.</p>
<p>C2: hxxps://update[.]badhost[.]com/payload.exe and badhost[.]com (45.9.148[.]108). Also 45.9.148.109.</p>
<p>Private and reserved: 10.1.2.3, 192.168.0.7, 203.0.113.5, 127.0.0.1. Version v1.2.3.4 and build 5.6.7.8 are not addresses.</p>
<p>SHA256: ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad MD5: d41d8cd98f00b204e9800998ecf8427e</p>
<p>Files: C:\Windows\Temp\evil.dll and setup.sh; see readme.md and update.zip. Key HKLM\Software\Microsoft\Windows\CurrentVersion\Run\Updater.</p>
<p>Contact ops@badhost[.]com. BTC 1A1zP1eP5QGefi2DMPTfTL5SLmv7DivfNa. ETH 0x52908400098527886E0F7030069857D2E4169EE7. AS13335. Targets in Russia.</p>
<p>Our report: https://cdn.threatnews.org/report.pdf, threatnews.org, www.microsoft.com, vendor-internal.net.</p>
<p><a href="https://linkonly.example-bad.org/x">more</a></p>
]]></description></item>
<item><title>Advisory B: Fancy Bear again</title><link>http://feed.threatnews.org/b1</link><guid>b1</guid><pubDate>Mon, 21 Dec 2026 10:00:00 GMT</pubDate>
<description><![CDATA[<p>Fancy Bear reuses CVE-2024-3400, the hash ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad and badhost[.]com, plus 8.8.4.4.</p>]]></description></item>
<item><title>Advisory C: a new group</title><link>http://feed.threatnews.org/c1</link><guid>c1</guid><pubDate>Mon, 21 Dec 2026 11:00:00 GMT</pubDate>
<description><![CDATA[<p>Zebra Typhoon targets telecoms; see 45.9.150[.]1.</p>]]></description></item>
</channel></rss>`

// pslPoisons are the changes to the public suffix list that writeUpstream makes
// in the "poison-psl" mode: wildcards that would make every .com, .net and .org
// name a public suffix (and so hide every indicator under them).
const pslPoison = "*.com\n*.net\n*.org\n"

// aliasPoisons are the aliases of APT29 that the poison modes add.
var aliasPoisons = map[string]string{
	"poison-alias":    "article",
	"poison-exchange": "Microsoft Exchange",
}

// writeUpstream writes the five upstream files into dir, built from the bundled
// snapshot, in one of these modes:
//
//	clean            the bundled data plus one new group ("Zebra Typhoon", alias
//	                 "Zebra Fox"): what an ordinary update looks like
//	poison-psl       clean plus the wildcard rules *.com, *.net and *.org
//	poison-alias     clean plus the ordinary word "article" as an alias of APT29
//	poison-exchange  clean plus "Microsoft Exchange" as an alias of APT29
//	tiny             three techniques only (a truncated download)
func writeUpstream(dir, mode string) error {
	switch mode {
	case "clean", "poison-psl", "poison-alias", "poison-exchange", "tiny":
	default:
		return fmt.Errorf("unknown mode %q", mode)
	}
	b, err := Bundled()
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	psl := b.PSL
	if mode == "poison-psl" {
		psl += "\n" + pslPoison // after the last section marker: the private section
	}
	if err := os.WriteFile(filepath.Join(dir, "public_suffix_list.dat"), []byte(psl), 0o600); err != nil {
		return err
	}
	type val struct {
		Value string         `json:"value"`
		Meta  map[string]any `json:"meta"`
	}
	type cl struct {
		Version int   `json:"version"`
		Values  []val `json:"values"`
	}
	files := map[string]*cl{}
	for _, f := range []string{"mitre-attack-pattern.json", "mitre-intrusion-set.json", "mitre-campaign.json", "threat-actor.json"} {
		files[f] = &cl{Version: 99}
	}
	for i, t := range b.Techniques {
		if mode == "tiny" && i >= 3 {
			break
		}
		files["mitre-attack-pattern.json"].Values = append(files["mitre-attack-pattern.json"].Values,
			val{t.Name + " - " + t.ID, map[string]any{"external_id": []string{t.ID}, "kill_chain": []string{"attack-Windows:execution"}}})
	}
	for _, a := range b.Actors {
		switch {
		case a.Ref != "":
			syn := a.Aliases
			if add, ok := aliasPoisons[mode]; ok && a.Name == "APT29" {
				syn = append(append([]string{}, syn...), add)
			}
			f := "mitre-intrusion-set.json"
			if a.Kind == "campaign" {
				f = "mitre-campaign.json"
			}
			files[f].Values = append(files[f].Values, val{a.Name + " - " + a.Ref, map[string]any{"external_id": a.Ref, "synonyms": syn}})
		case a.Kind == "group":
			files["threat-actor.json"].Values = append(files["threat-actor.json"].Values, val{a.Name, map[string]any{"synonyms": a.Aliases}})
		}
	}
	if mode != "tiny" {
		g := files["mitre-intrusion-set.json"]
		g.Values = append(g.Values, val{"Zebra Typhoon - G9999", map[string]any{"external_id": "G9999", "synonyms": []string{"Zebra Fox"}}})
	}
	for name, c := range files {
		raw, err := json.Marshal(c)
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(dir, name), raw, 0o600); err != nil {
			return err
		}
	}
	return nil
}
