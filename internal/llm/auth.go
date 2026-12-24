// Package llm holds the AI/LLM providers and features (design §11). Every
// provider and feature is disabled by default; nothing is sent until a provider
// and a feature are both on and the data-egress warning was acknowledged.
package llm

import (
	"errors"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// This file is the only place an LLM client puts a credential into a request.
// A client asks Endpoint for the base URL and the headers to send, and never
// builds an authorization header itself. Keys are resolved through the secret
// function for each call, never logged, never put in an error, and never sent
// anywhere but their own provider's fixed host (or, for the compatible
// provider, the base URL the user configured, over HTTPS unless it is the one
// private endpoint the user allowed).

// Provider ids (llm.providers.<id>).
const (
	Anthropic  = "anthropic"
	OpenAI     = "openai"
	XAI        = "xai"
	Gemini     = "gemini"
	Compatible = "compatible"
)

// Providers lists the provider ids in display order.
var Providers = []string{Anthropic, OpenAI, XAI, Gemini, Compatible}

// The fixed API hosts. They are variables only so the e2e build can point them
// at its fixture; a real build never changes them.
var (
	anthropicBase = "https://api.anthropic.com"
	openAIBase    = "https://api.openai.com"
	xaiBase       = "https://api.x.ai"
	geminiBase    = "https://generativelanguage.googleapis.com"
)

// anthropicVersion is the API version header Anthropic requires.
const anthropicVersion = "2023-06-01"

var (
	// ErrUnknownProvider is a provider id that is not one of Providers.
	ErrUnknownProvider = errors.New("unknown LLM provider")
	// ErrNoCredential is a required key that is not set or cannot be read by
	// this process.
	ErrNoCredential = errors.New("the provider's API key is not set or cannot be read")
	// ErrBadEndpoint is a compatible base URL that may not be used: not http(s),
	// carrying user info, a query or a fragment, or plain http to a host that is
	// not the allowed private endpoint.
	ErrBadEndpoint = errors.New("the provider's base URL cannot be used")
)

// Endpoint is where a provider's requests go and the headers that carry its
// credential. Base has no trailing slash; a client appends the API path.
type Endpoint struct {
	Base    string
	Headers map[string]string
}

// ProviderEndpoint returns the base URL and the credential headers for the
// provider id, resolving its key through secret. A provider that needs a key
// and has none is ErrNoCredential; the compatible provider may run without one
// (a local server). Header values are checked for line breaks so a stored
// value can never add a header.
func ProviderEndpoint(cfg *config.Config, id string, secret func(config.SecretRef) (string, bool)) (Endpoint, error) {
	p := cfg.LLM.Providers
	key := func(ref config.SecretRef) (string, bool) {
		if secret == nil || ref == "" {
			return "", false
		}
		v, ok := secret(ref)
		v = strings.TrimSpace(v)
		if !ok || v == "" || !headerSafe(v) {
			return "", false
		}
		return v, true
	}
	switch id {
	case Anthropic:
		k, ok := key(p.Anthropic.APIKey)
		if !ok {
			return Endpoint{}, ErrNoCredential
		}
		return Endpoint{Base: anthropicBase, Headers: map[string]string{"x-api-key": k, "anthropic-version": anthropicVersion}}, nil
	case OpenAI:
		k, ok := key(p.OpenAI.APIKey)
		if !ok {
			return Endpoint{}, ErrNoCredential
		}
		h := map[string]string{"Authorization": "Bearer " + k}
		if org := strings.TrimSpace(p.OpenAI.Organization); org != "" {
			if !headerSafe(org) {
				return Endpoint{}, ErrNoCredential
			}
			h["OpenAI-Organization"] = org
		}
		if proj := strings.TrimSpace(p.OpenAI.Project); proj != "" {
			if !headerSafe(proj) {
				return Endpoint{}, ErrNoCredential
			}
			h["OpenAI-Project"] = proj
		}
		return Endpoint{Base: openAIBase, Headers: h}, nil
	case XAI:
		k, ok := key(p.XAI.APIKey)
		if !ok {
			return Endpoint{}, ErrNoCredential
		}
		return Endpoint{Base: xaiBase, Headers: map[string]string{"Authorization": "Bearer " + k}}, nil
	case Gemini:
		// The key goes in a header, never in the URL, so it cannot reach a
		// proxy or access log.
		k, ok := key(p.Gemini.APIKey)
		if !ok {
			return Endpoint{}, ErrNoCredential
		}
		return Endpoint{Base: geminiBase, Headers: map[string]string{"x-goog-api-key": k}}, nil
	case Compatible:
		c := p.Compatible
		base, err := compatibleBase(c.BaseURL, c.AllowPrivateEndpoint)
		if err != nil {
			return Endpoint{}, err
		}
		h := map[string]string{}
		if c.APIKey != "" {
			k, ok := key(c.APIKey)
			if !ok {
				return Endpoint{}, ErrNoCredential
			}
			h["Authorization"] = "Bearer " + k
		}
		return Endpoint{Base: base, Headers: h}, nil
	}
	return Endpoint{}, ErrUnknownProvider
}

// compatibleBase checks a compatible provider's base URL: http or https, a
// host, no user info, query or fragment. Plain http is allowed only to the
// exact host:port of allow_private_endpoint (a server on the user's own
// network, which the egress proxy lets through only there); anything else must
// be https, so a key is never sent in clear text across the internet.
func compatibleBase(raw, allowPrivate string) (string, error) {
	raw = strings.TrimSpace(raw)
	u, err := url.Parse(raw)
	if err != nil || u.Opaque != "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || strings.ContainsAny(raw, "#?\r\n") {
		return "", ErrBadEndpoint
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	if host == "" || (scheme != "https" && scheme != "http") {
		return "", ErrBadEndpoint
	}
	if scheme == "http" {
		port := u.Port()
		if port == "" {
			port = "80"
		}
		want := strings.ToLower(strings.TrimSpace(allowPrivate))
		if want == "" || net.JoinHostPort(host, port) != want {
			return "", ErrBadEndpoint
		}
		if _, err := strconv.Atoi(port); err != nil {
			return "", ErrBadEndpoint
		}
	}
	return strings.TrimRight(scheme+"://"+u.Host+u.EscapedPath(), "/"), nil
}

func headerSafe(v string) bool {
	return !strings.ContainsAny(v, "\r\n\x00")
}
