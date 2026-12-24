package llm

import (
	"slices"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// Feature ids (llm.features.<id>).
const (
	Summaries        = "summaries"
	ExtractionReview = "extraction_review"
	Tagging          = "tagging"
)

// Features lists the feature ids in display order.
var Features = []string{Summaries, ExtractionReview, Tagging}

// Bounds of the per-provider settings used by the worker and the settings API.
const (
	DefaultMaxOutput = 1024
	MaxMaxOutput     = 32000
	MinTimeout       = time.Second
	MaxTimeout       = 5 * time.Minute
)

// Provider is the settings of one provider, in one shape for all five.
type Provider struct {
	ID           string
	Enabled      bool
	APIKey       config.SecretRef
	Model        string
	MaxOutput    int
	Timeout      time.Duration
	Budget       int64 // tokens per UTC month; 0 = no budget
	PriceInput   float64
	PriceOutput  float64
	Organization string
	Project      string
	BaseURL      string
	DisplayName  string
	AllowPrivate string
}

// ProviderOf reads the settings of provider id. ok is false for an unknown id.
func ProviderOf(cfg *config.Config, id string) (p Provider, ok bool) {
	ps := cfg.LLM.Providers
	plain := func(v config.LLMProvider) Provider {
		return Provider{ID: id, Enabled: v.Enabled, APIKey: v.APIKey, Model: v.Model, MaxOutput: v.MaxOutputTokens,
			Timeout: time.Duration(v.Timeout), Budget: v.MonthlyTokenBudget, PriceInput: v.PricePerMTok.Input, PriceOutput: v.PricePerMTok.Output}
	}
	switch id {
	case Anthropic:
		return plain(ps.Anthropic), true
	case XAI:
		return plain(ps.XAI), true
	case Gemini:
		return plain(ps.Gemini), true
	case OpenAI:
		v := ps.OpenAI
		p = plain(config.LLMProvider{Enabled: v.Enabled, APIKey: v.APIKey, Model: v.Model, MaxOutputTokens: v.MaxOutputTokens,
			Timeout: v.Timeout, MonthlyTokenBudget: v.MonthlyTokenBudget, PricePerMTok: v.PricePerMTok})
		p.Organization, p.Project = v.Organization, v.Project
		return p, true
	case Compatible:
		v := ps.Compatible
		p = plain(config.LLMProvider{Enabled: v.Enabled, APIKey: v.APIKey, Model: v.Model, MaxOutputTokens: v.MaxOutputTokens,
			Timeout: v.Timeout, MonthlyTokenBudget: v.MonthlyTokenBudget, PricePerMTok: v.PricePerMTok})
		p.BaseURL, p.DisplayName, p.AllowPrivate = v.BaseURL, v.DisplayName, v.AllowPrivateEndpoint
		return p, true
	}
	return Provider{}, false
}

// Label is the provider's name as shown to the user.
func Label(cfg *config.Config, id string) string {
	switch id {
	case Anthropic:
		return "Anthropic"
	case OpenAI:
		return "OpenAI"
	case XAI:
		return "xAI (Grok)"
	case Gemini:
		return "Google Gemini"
	case Compatible:
		if cfg != nil && cfg.LLM.Providers.Compatible.DisplayName != "" {
			return cfg.LLM.Providers.Compatible.DisplayName
		}
		return "OpenAI-compatible endpoint"
	}
	return id
}

// Feature is the settings of one feature.
type Feature struct {
	ID         string
	Enabled    bool
	Provider   string
	DailyCap   int
	Groups     string // summaries only
	MinSources int    // summaries only
}

// FeatureOf reads the settings of feature id.
func FeatureOf(cfg *config.Config, id string) Feature {
	f := cfg.LLM.Features
	switch id {
	case Summaries:
		s := f.Summaries
		return Feature{ID: id, Enabled: s.Enabled, Provider: s.Provider, DailyCap: s.DailyCap, Groups: s.Groups, MinSources: s.MinSources}
	case ExtractionReview:
		return Feature{ID: id, Enabled: f.ExtractionReview.Enabled, Provider: f.ExtractionReview.Provider, DailyCap: f.ExtractionReview.DailyCap}
	case Tagging:
		return Feature{ID: id, Enabled: f.Tagging.Enabled, Provider: f.Tagging.Provider, DailyCap: f.Tagging.DailyCap}
	}
	return Feature{ID: id}
}

// ProviderReady reports whether any request may go to the provider: it is on
// and the data-egress warning was acknowledged.
func ProviderReady(cfg *config.Config, id string) bool {
	p, ok := ProviderOf(cfg, id)
	return ok && p.Enabled && cfg.LLM.AcknowledgedDataEgress
}

// FeatureReady reports whether the feature may make calls: it is on, it names a
// provider that is on, and the warning was acknowledged. Anything else makes
// zero calls.
func FeatureReady(cfg *config.Config, id string) bool {
	f := FeatureOf(cfg, id)
	return f.Enabled && slices.Contains(Providers, f.Provider) && ProviderReady(cfg, f.Provider)
}

// Spend is the estimated cost of the tokens at the provider's prices per
// million tokens (design §11.1).
func (p Provider) Spend(input, output int64) float64 {
	return (float64(input)*p.PriceInput + float64(output)*p.PriceOutput) / 1e6
}
