package ioctrack

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"html"
	"net/url"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
)

// This file is the only place an IOC lookup provider's key goes into a
// request (design §10.1). A provider asks LookupAuth for its API base, the
// headers that carry its key and, for the providers that take the key in the
// query string, the query values that carry it; it then builds every request
// URL with Auth.URL, so a key can only ever be sent to that provider's own
// API. Nothing else builds a credential. The key is resolved through
// Call.Secret for each lookup and is never logged or put in an error. Two
// providers (Shodan, Pulsedive) take the key in the query string, so an error
// from a request to them may hold the URL: LookupErr must replace every
// request error before it leaves the provider.

// The API bases. They are variables only so the e2e build can point them at
// its fixture; a real build never changes them. RDAP has no fixed base: its
// servers come from the IANA bootstrap files, and it sends no key.
var (
	threatFoxBase        = "https://threatfox-api.abuse.ch/api/v1/"
	urlhausBase          = "https://urlhaus-api.abuse.ch/v1/"
	malwareBazaarBase    = "https://mb-api.abuse.ch/api/v1/"
	otxBase              = "https://otx.alienvault.com/api/v1/"
	greyNoiseBase        = "https://api.greynoise.io/v3/community/"
	abuseIPDBBase        = "https://api.abuseipdb.com/api/v2/"
	shodanInternetDBBase = "https://internetdb.shodan.io/"
	shodanBase           = "https://api.shodan.io/"
	virusTotalBase       = "https://www.virustotal.com/api/v3/"
	urlscanBase          = "https://urlscan.io/api/v1/"
	crtshBase            = "https://crt.sh/"
	hibpBase             = "https://haveibeenpwned.com/api/v3/"
	pulsediveBase        = "https://pulsedive.com/api/"
	hybridAnalysisBase   = "https://hybrid-analysis.com/api/v2/"
)

var (
	// ErrUnknownLookupProvider is a provider id with no entry here.
	ErrUnknownLookupProvider = errors.New("unknown lookup provider")
	// ErrNoCredential is a required key that is not set or cannot be read, or
	// an optional key that is set but cannot be read or used.
	ErrNoCredential = errors.New("a credential is not set or cannot be read")
	// ErrLookupFailed is any request error from a lookup, with no detail that
	// could carry the key.
	ErrLookupFailed = errors.New("the lookup request failed")
	// ErrAnswerHasCredential is an answer that holds the key the request sent
	// (a provider that echoes its request): nothing of it may be kept.
	ErrAnswerHasCredential = errors.New("the provider's answer contained its credential; nothing of it was kept")
)

// Auth is one provider's API base and what carries its key.
type Auth struct {
	// Base is the provider's API base (scheme, host and path prefix, ending
	// in a slash).
	Base string
	// Headers carry the key for a provider that takes it in a header; send
	// them as given and only on a request whose URL came from Auth.URL.
	Headers map[string]string
	// Keyed is true when a key was found and placed (a required key, or an
	// optional one that is set).
	Keyed bool

	// query holds the key for a provider that takes it in the query string.
	query url.Values
	// key is the placed key, for Echoes.
	key string
}

// placement says where one provider's key goes.
type placement struct {
	base     *string
	ref      func(*config.IOCProviders) config.SecretRef
	header   string // the key goes in this header, or
	param    string // in this query parameter, or nowhere when both are empty
	optional bool   // keyless use is allowed (with the provider's lower limits)
}

func authKey(f func(*config.IOCProviders) *config.IOCProvider) func(*config.IOCProviders) config.SecretRef {
	return func(p *config.IOCProviders) config.SecretRef { return f(p).AuthKey }
}

func apiKey(f func(*config.IOCProviders) *config.IOCProvider) func(*config.IOCProviders) config.SecretRef {
	return func(p *config.IOCProviders) config.SecretRef { return f(p).APIKey }
}

// placements: abuse.ch takes one Auth-Key header for all three services;
// OTX X-OTX-API-KEY (optional); GreyNoise Community `key`; AbuseIPDB `Key`;
// Shodan the `key` query value; VirusTotal `x-apikey`; urlscan.io `api-key`
// (optional); Have I Been Pwned `hibp-api-key`; Pulsedive the `key` query value
// (optional); Hybrid Analysis `api-key`. Shodan InternetDB and crt.sh take no
// key.
var placements = map[string]placement{
	"threatfox":         {base: &threatFoxBase, ref: authKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.ThreatFox }), header: "Auth-Key"},
	"urlhaus":           {base: &urlhausBase, ref: authKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.URLHaus }), header: "Auth-Key"},
	"malwarebazaar":     {base: &malwareBazaarBase, ref: authKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.MalwareBazaar }), header: "Auth-Key"},
	"otx":               {base: &otxBase, ref: apiKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.OTX }), header: "X-OTX-API-KEY", optional: true},
	"greynoise":         {base: &greyNoiseBase, ref: apiKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.GreyNoise }), header: "key"},
	"abuseipdb":         {base: &abuseIPDBBase, ref: apiKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.AbuseIPDB }), header: "Key"},
	"shodan_internetdb": {base: &shodanInternetDBBase},
	"shodan":            {base: &shodanBase, ref: apiKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.Shodan }), param: "key"},
	"virustotal":        {base: &virusTotalBase, ref: apiKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.VirusTotal }), header: "x-apikey"},
	"urlscan":           {base: &urlscanBase, ref: apiKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.URLScan }), header: "api-key", optional: true},
	"crtsh":             {base: &crtshBase},
	"hibp":              {base: &hibpBase, ref: apiKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.HIBP }), header: "hibp-api-key"},
	"pulsedive":         {base: &pulsediveBase, ref: apiKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.Pulsedive }), param: "key", optional: true},
	"hybrid_analysis":   {base: &hybridAnalysisBase, ref: apiKey(func(p *config.IOCProviders) *config.IOCProvider { return &p.HybridAnalysis }), header: "api-key"},
}

// KeyRequired reports whether a provider cannot run without its key. It is
// false for the keyless providers and for those whose key is optional.
func KeyRequired(provider string) bool {
	pl, ok := placements[provider]
	return ok && pl.ref != nil && !pl.optional
}

// LookupAuth returns the provider's API base and its key placement under the
// call's configuration. A required key that is not set or cannot be read, and
// an optional key that is set but cannot be read, is ErrNoCredential: an
// optional key that cannot be read never falls back to keyless use.
func LookupAuth(c *Call, provider string) (Auth, error) {
	pl, ok := placements[provider]
	if !ok {
		return Auth{}, ErrUnknownLookupProvider
	}
	a := Auth{Base: *pl.base}
	if pl.ref == nil {
		return a, nil
	}
	if c == nil || c.Cfg == nil {
		return Auth{}, ErrNoCredential
	}
	ref := pl.ref(&c.Cfg.IOCTracker.Providers)
	if ref == "" {
		if pl.optional {
			return a, nil
		}
		return Auth{}, ErrNoCredential
	}
	if c.Secret == nil {
		return Auth{}, ErrNoCredential
	}
	key, ok := c.Secret(ref)
	if !ok || !printableASCII(key) {
		return Auth{}, ErrNoCredential
	}
	c.placed = append(c.placed, key)
	a.Keyed, a.key = true, key
	if pl.header != "" {
		a.Headers = map[string]string{pl.header: key}
	} else {
		a.query = url.Values{pl.param: {key}}
	}
	return a, nil
}

// URL is the provider's API base followed by the path segments, each escaped
// as one segment (an indicator in the path cannot add segments, a query or a
// fragment), with q and then the key's query value. A segment that is empty,
// "." or ".." is refused with ErrLookupFailed. The key's parameter wins over
// one of the same name in q.
func (a Auth) URL(q url.Values, segments ...string) (string, error) {
	u, err := url.Parse(a.Base)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", ErrLookupFailed
	}
	var b strings.Builder
	b.WriteString(strings.TrimSuffix(u.EscapedPath(), "/"))
	for _, s := range segments {
		if s == "" || s == "." || s == ".." {
			return "", ErrLookupFailed
		}
		b.WriteString("/")
		b.WriteString(url.PathEscape(s))
	}
	if len(segments) == 0 {
		b.WriteString("/")
	}
	vals := url.Values{}
	for k, v := range q {
		vals[k] = append([]string(nil), v...)
	}
	for k, v := range a.query {
		vals[k] = append([]string(nil), v...)
	}
	out := u.Scheme + "://" + u.Host + b.String()
	if len(vals) > 0 {
		out += "?" + vals.Encode()
	}
	return out, nil
}

// Echoes reports whether body holds the placed key, compared without case.
// It looks in the raw bytes and, for a JSON answer, in the decoded text of
// every string (object keys and values), each as stored after normalization
// (printable: control and format characters removed), with HTML entities and
// URL escapes undone, and in all string values joined (so a key split across
// strings shows whole). In each it looks for the key as sent, query or path
// escaped, JSON escaped and base64 encoded. A provider answer that does is
// refused before anything of it is decoded, kept or shown
// (ErrAnswerHasCredential). An Auth with no key echoes nothing.
func (a Auth) Echoes(body []byte) bool {
	if a.key == "" {
		return false
	}
	k := []byte(a.key)
	needles := []string{a.key, url.QueryEscape(a.key), url.PathEscape(a.key),
		base64.StdEncoding.EncodeToString(k), base64.RawStdEncoding.EncodeToString(k),
		base64.URLEncoding.EncodeToString(k), base64.RawURLEncoding.EncodeToString(k)}
	if j, err := json.Marshal(a.key); err == nil {
		js := strings.Trim(string(j), `"`)
		needles = append(needles, js, strings.ReplaceAll(js, "/", `\/`))
	}
	for i, n := range needles {
		needles[i] = strings.ToLower(n)
	}
	hit := func(h string) bool {
		h = strings.ToLower(h)
		for _, n := range needles {
			if strings.Contains(h, n) {
				return true
			}
		}
		return false
	}
	if hit(string(body)) {
		return true
	}
	var joined strings.Builder
	found := false
	eachJSONString(body, func(s string, value bool) bool {
		p := printable(s)
		found = hit(p) || hit(html.UnescapeString(p))
		if u, err := url.QueryUnescape(p); err == nil && !found {
			found = hit(u)
		}
		if value {
			joined.WriteString(p)
		}
		return !found
	})
	if found {
		return true
	}
	j := joined.String()
	return hit(j) || hit(html.UnescapeString(j))
}

// eachJSONString calls f with the decoded text of every string in a JSON
// document, saying whether it is a value (not an object key), until f returns
// false. Numbers are read as json.Number, so no valid document ends the scan
// early; it reads as far as the JSON is valid (an answer that is not valid
// JSON is refused by the provider's strict decoding anyway).
func eachJSONString(body []byte, f func(s string, value bool) bool) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	// inObject[i] says whether nesting level i is an object; key[i] whether its next token is a key.
	var inObject, key []bool
	for {
		t, err := dec.Token()
		if err != nil {
			return
		}
		isKey := len(inObject) > 0 && inObject[len(inObject)-1] && key[len(key)-1]
		if d, ok := t.(json.Delim); ok {
			switch d {
			case '{', '[':
				if len(key) > 0 && inObject[len(inObject)-1] {
					key[len(key)-1] = true // this container was the value; a key follows it
				}
				inObject, key = append(inObject, d == '{'), append(key, d == '{')
			default:
				inObject, key = inObject[:len(inObject)-1], key[:len(key)-1]
			}
			continue
		}
		if s, ok := t.(string); ok && !f(s, !isKey) {
			return
		}
		if len(inObject) > 0 && inObject[len(inObject)-1] {
			key[len(key)-1] = !isKey
		}
	}
}

// echoed reports whether a lookup result, as it would be stored (the
// normalized summary and the raw answer), holds any key this call placed.
func (c *Call) echoed(res Result) bool {
	if c == nil || len(c.placed) == 0 {
		return false
	}
	sj, err := json.Marshal(normalized(res))
	if err != nil {
		return true // fails closed: a summary that cannot be checked is not kept
	}
	for _, k := range c.placed {
		a := Auth{key: k}
		if a.Echoes(sj) || a.Echoes(res.Raw) {
			return true
		}
	}
	return false
}

// LookupErr replaces a request error with one that carries no URL or message
// from the request: a status error keeps only its code and Retry-After (so 401,
// 404 and 429 can still be told apart), a refusal by the egress policy stays
// egress.ErrDenied, and anything else becomes ErrLookupFailed. Every error
// from a lookup request goes through it before the provider returns it, logs
// it or puts it anywhere.
func LookupErr(err error) error {
	if err == nil {
		return nil
	}
	var se *egress.StatusError
	if errors.As(err, &se) {
		return &egress.StatusError{Code: se.Code, RetryAfter: se.RetryAfter}
	}
	if errors.Is(err, egress.ErrDenied) {
		return egress.ErrDenied
	}
	return ErrLookupFailed
}

// printableASCII is a key that can go in a header or a query value as is.
func printableASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] < 0x21 || s[i] > 0x7e {
			return false
		}
	}
	return s != ""
}
