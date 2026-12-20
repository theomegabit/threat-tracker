// Package sources ingests feeds and APIs: the scheduler that decides when each
// source runs, the connectors that fetch and parse them, and the pipeline that
// normalizes, dedupes, stores and announces what they find (design §5).
//
// The pipeline is fetch → parse → normalize → dedupe → store → publish. A
// connector does the first two steps; Normalize, the store and the publish
// notice follow in pipeline.go. Extraction and enrichment (later cards) plug in
// after the store through Pipeline.AfterStore.
package sources

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
)

// Fetcher is the worker's egress client (or a stand-in in a test). Every fetch
// goes through it; nothing in this package makes a request any other way.
type Fetcher interface {
	Do(ctx context.Context, r egress.Request) (*egress.Response, error)
}

// State is what a connector gets from the source's stored runtime state.
type State struct {
	ETag         string
	LastModified string
	Cursor       string
}

// Result is what a connector returns.
type Result struct {
	// NotModified is true for a 304 answer to a conditional request.
	NotModified  bool
	Items        []Item
	ETag         string
	LastModified string
	// Cursor replaces the stored cursor when CursorSet is true.
	Cursor    string
	CursorSet bool
	// HTTPStatus is the status of the (last) response.
	HTTPStatus int
}

// Env is what a connector may use besides the source itself.
type Env struct {
	HTTP Fetcher
	Now  func() time.Time
	// Secret returns the value of a secret reference (empty and false when the
	// worker does not hold it).
	Secret func(config.SecretRef) (string, bool)
	// NVDKey and GitHubToken are the optional keys of integrations.nvd and
	// integrations.github, already resolved; empty means unauthenticated.
	// They are attached only to a request for the API's official origin
	// (trust.go); a source with another url gets neither.
	NVDKey      string
	GitHubToken string
}

// Connector fetches and parses one kind of source.
type Connector interface {
	Fetch(ctx context.Context, env Env, src config.Source, st State) (*Result, error)
}

// Default endpoints of the built-in connectors. A source's own url, when set,
// replaces them (for a mirror, GitHub Enterprise, or a test fixture).
const (
	DefaultKEVURL    = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
	DefaultNVDURL    = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	DefaultGitHubURL = "https://api.github.com/advisories"
)

// ErrUnknownType means the source's type has no connector.
var ErrUnknownType = errors.New("no connector for this source type")

// ConnectorFor returns the connector for a source type.
func ConnectorFor(sourceType string) (Connector, error) {
	switch sourceType {
	case "feed":
		return feedConnector{}, nil
	case "cisa-kev":
		return kevConnector{}, nil
	case "nvd-cve":
		return nvdConnector{}, nil
	case "github-advisories":
		return githubConnector{}, nil
	case "json-api":
		return jsonAPIConnector{}, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnknownType, sourceType)
}

// FetchURL is the address a source is fetched from.
func FetchURL(src config.Source) string {
	if src.URL != "" {
		return src.URL
	}
	switch src.Type {
	case "cisa-kev":
		return DefaultKEVURL
	case "nvd-cve":
		return DefaultNVDURL
	case "github-advisories":
		return DefaultGitHubURL
	}
	return ""
}

// authHeaders builds the source's auth header from its secret reference. The
// returned value is the secret itself and must never be logged or stored.
// target is the URL the request goes to; the credential is released only if the
// origin written in the secret equals the origin of target (bind.go).
func authHeaders(env Env, src config.Source, target string) (map[string]string, error) {
	a := src.Auth
	if a == nil {
		return nil, nil
	}
	secret, ok := env.Secret(a.Secret)
	if !ok || secret == "" {
		return nil, authErr("the auth secret is not available to the worker (it must be a file://, sealed:v1: or keychain:// reference the worker holds)")
	}
	cred, err := boundCredential(secret, target)
	if err != nil {
		return nil, err
	}
	value := a.Value
	if value == "" {
		value = config.SecretPlaceholder
	}
	return map[string]string{a.Header: strings.ReplaceAll(value, config.SecretPlaceholder, cred)}, nil
}

// getJSON fetches a JSON document with the source's conditional validators and
// auth header and decodes it into dst.
func getJSON(ctx context.Context, env Env, src config.Source, st State, url string, accept string, extra map[string]string, dst any) (*Result, error) {
	headers, err := authHeaders(env, src, url)
	if err != nil {
		return nil, err
	}
	for k, v := range extra {
		if headers == nil {
			headers = map[string]string{}
		}
		headers[k] = v
	}
	resp, err := env.HTTP.Do(ctx, egress.Request{
		URL:          url,
		Accept:       []string{"application/json", "text/json", "application/feed+json", "text/plain"},
		AcceptHeader: accept,
		Headers:      headers,
		ETag:         st.ETag,
		LastModified: st.LastModified,
	})
	if err != nil {
		return nil, err
	}
	res := &Result{HTTPStatus: resp.Status, ETag: resp.ETag, LastModified: resp.LastModified}
	if resp.Status == 304 {
		res.NotModified = true
		return res, nil
	}
	if err := decodeJSON(resp.Body, dst); err != nil {
		return nil, err
	}
	return res, nil
}

func decodeJSON(body []byte, dst any) error {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.UseNumber()
	if err := dec.Decode(dst); err != nil {
		return parseErr("the response is not valid JSON: " + jsonErrorKind(err))
	}
	return nil
}

// jsonErrorKind describes a JSON error without quoting the document.
func jsonErrorKind(err error) string {
	var se *json.SyntaxError
	var te *json.UnmarshalTypeError
	switch {
	case errors.As(err, &se):
		return fmt.Sprintf("syntax error at byte %d", se.Offset)
	case errors.As(err, &te):
		return "unexpected type for " + te.Field
	}
	return "unreadable"
}

// newestFirst orders items by published time, newest first (undated last),
// keeping feed order among equals, and cuts the list to MaxItemsPerFetch.
func newestFirst(items []Item) []Item {
	sortStable(items)
	if len(items) > MaxItemsPerFetch && !broken("maxitems") {
		items = items[:MaxItemsPerFetch]
	}
	return items
}
