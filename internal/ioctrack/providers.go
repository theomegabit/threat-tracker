package ioctrack

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// maxAnswer is the largest answer a lookup reads.
const maxAnswer = 1 << 20

var (
	// errAnswer is an answer that is not what the provider documents.
	errAnswer = errors.New("parse: the answer could not be read")
	// errRefused is an answer in which the provider says it refused the query.
	errRefused = errors.New("refused: the provider refused the query")
)

// provider is one lookup provider of design §10.1. Every one is read only: it
// asks about an indicator and never submits, scans or downloads anything.
type provider struct {
	id     string
	types  []string
	lookup func(ctx context.Context, c *Call, a Auth, ioc IOC) (Result, error)
}

func (p provider) ID() string      { return p.id }
func (p provider) Types() []string { return append([]string(nil), p.types...) }

// Settings is enabled only when the provider is switched on and, when it cannot
// run without a key, has one.
func (p provider) Settings(cfg *config.Config) Settings {
	c := ProviderConfig(cfg, p.id)
	on := c.Enabled
	if KeyRequired(p.id) && keyRef(c) == "" {
		on = false
	}
	return Settings{Enabled: on, DailyCap: c.DailyCap, PerMinute: c.PerMinute}
}

func (p provider) Lookup(ctx context.Context, c *Call, ioc IOC) (Result, error) {
	var a Auth
	if p.id != "rdap" { // RDAP has no fixed base and no key (rdap.go)
		var err error
		if a, err = LookupAuth(c, p.id); err != nil {
			return Result{}, err
		}
	}
	return p.lookup(ctx, c, a, ioc)
}

func keyRef(c config.IOCProvider) config.SecretRef {
	if c.AuthKey != "" {
		return c.AuthKey
	}
	return c.APIKey
}

// ProviderConfig is the settings of one provider under cfg (zero for an id that
// is not a provider).
func ProviderConfig(cfg *config.Config, id string) config.IOCProvider {
	if cfg == nil {
		return config.IOCProvider{}
	}
	p := cfg.IOCTracker.Providers
	switch id {
	case "threatfox":
		return p.ThreatFox
	case "urlhaus":
		return p.URLHaus
	case "malwarebazaar":
		return p.MalwareBazaar
	case "otx":
		return p.OTX
	case "greynoise":
		return p.GreyNoise
	case "abuseipdb":
		return p.AbuseIPDB
	case "shodan_internetdb":
		return p.ShodanInternetDB
	case "shodan":
		return p.Shodan
	case "virustotal":
		return p.VirusTotal
	case "urlscan":
		return p.URLScan
	case "crtsh":
		return p.CrtSh
	case "rdap":
		return p.RDAP
	case "hibp":
		return p.HIBP
	case "pulsedive":
		return p.Pulsedive
	case "hybrid_analysis":
		return p.HybridAnalysis
	}
	return config.IOCProvider{}
}

// ── Requests and answers ──────────────────────────────────────────────────

// ask sends the one request of a lookup: a GET, or a POST when post is set. No
// redirect is followed, the answer is at most maxAnswer, and every error has
// been through LookupErr (nothing from the request is in it). A 404 is reported
// as found == false.
func ask(ctx context.Context, c *Call, a Auth, u string, post *egress.Post, accept ...string) (body []byte, found bool, err error) {
	if len(accept) == 0 {
		accept = []string{"application/json", "text/json"}
	}
	noRedirect := !sources.Broken("ioc-redirect") // fault for the end-to-end suite: redirects are followed
	req := egress.Request{URL: u, Accept: accept, Headers: a.Headers, Post: post, NoRedirect: noRedirect, MaxBody: maxAnswer}
	resp, err := c.HTTP.Do(ctx, req)
	if err != nil {
		var se *egress.StatusError
		if errors.As(err, &se) && se.Code == 404 {
			return nil, false, nil
		}
		if sources.Broken("ioc-rawerr") { // fault for the end-to-end suite: the error is kept with its URL, as net/http words it
			return nil, false, fmt.Errorf("request %s: %w", u, err)
		}
		return nil, false, LookupErr(err)
	}
	if a.Echoes(resp.Body) && !sources.Broken("ioc-echo") { // fault for the end-to-end suite: an echoed key is kept
		return nil, false, ErrAnswerHasCredential
	}
	return resp.Body, true, nil
}

// get builds the URL with the auth's base and asks for it.
func get(ctx context.Context, c *Call, a Auth, q url.Values, segments ...string) ([]byte, bool, error) {
	u, err := a.URL(q, segments...)
	if err != nil {
		return nil, false, err
	}
	return ask(ctx, c, a, u, nil)
}

// decode reads a JSON object or array, the whole of it and nothing after it.
func decode(body []byte, v any) error {
	t := bytes.TrimLeft(body, " \t\r\n")
	if len(t) == 0 || (t[0] != '{' && t[0] != '[') {
		return errAnswer
	}
	dec := json.NewDecoder(bytes.NewReader(body))
	if err := dec.Decode(v); err != nil {
		return errAnswer
	}
	if _, err := dec.Token(); err != io.EOF {
		return errAnswer
	}
	return nil
}

// result starts an answer with the provider's page and the raw answer.
func result(link string, body []byte) Result {
	r := Result{Verdict: VerdictUnknown, Link: link}
	if len(body) <= maxRaw && json.Valid(body) {
		r.Raw = json.RawMessage(body)
	}
	return r
}

// pageLink is the provider's own page: the link the answer gave when it is an
// https link to host with no user in it, else fallback. A provider's text is
// hostile, so nothing else is stored.
func pageLink(theirs, host, fallback string) string {
	if theirs == "" {
		return fallback
	}
	if sources.Broken("ioc-linkscheme") { // fault for the end-to-end suite: the link is taken as it comes
		return theirs
	}
	u, err := url.Parse(theirs)
	if err != nil || u.Scheme != "https" || u.Host != host || u.User != nil || len(theirs) > 500 {
		return fallback
	}
	return theirs
}

// page is an https link to path (each segment escaped) on the provider's site.
func page(host string, segments ...string) string {
	var b strings.Builder
	b.WriteString("https://" + host)
	for _, s := range segments {
		b.WriteString("/" + url.PathEscape(s))
	}
	return b.String()
}

var dateLayouts = []string{
	time.RFC3339Nano, "2006-01-02 15:04:05 UTC", "2006-01-02 15:04:05", "2006-01-02T15:04:05.999999",
	"2006-01-02T15:04:05", "2006-01-02",
}

// date parses a provider's date (UTC when it names no zone), or nil.
func date(s string) *time.Time {
	for _, l := range dateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			t = t.UTC()
			return &t
		}
	}
	return nil
}

func unix(sec int64) *time.Time {
	if sec <= 0 {
		return nil
	}
	t := time.Unix(sec, 0).UTC()
	return &t
}

// seen widens first and last with t.
func seen(first, last **time.Time, ts ...*time.Time) {
	for _, t := range ts {
		if t == nil {
			continue
		}
		if *first == nil || t.Before(**first) {
			*first = t
		}
		if *last == nil || t.After(**last) {
			*last = t
		}
	}
}

func num(v float64) *float64 { return &v }

// isHex reports whether s is n hex digits.
func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i] | 0x20
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// first limits a list to n entries.
func first[T any](in []T, n int) []T {
	if len(in) > n {
		return in[:n]
	}
	return in
}
