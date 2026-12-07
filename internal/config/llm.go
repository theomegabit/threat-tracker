package config

// LLM holds the AI/LLM providers and the features that use them. Every
// provider and feature is disabled by default; nothing is sent until a
// provider and a feature are both on.
type LLM struct {
	AcknowledgedDataEgress bool         `yaml:"acknowledged_data_egress" json:"acknowledged_data_egress"`
	Providers              LLMProviders `yaml:"providers" json:"providers"`
	Features               LLMFeatures  `yaml:"features" json:"features"`
}

// LLMProviders holds the five LLM providers.
type LLMProviders struct {
	Anthropic  LLMProvider           `yaml:"anthropic" json:"anthropic"`
	OpenAI     LLMProviderOpenAI     `yaml:"openai" json:"openai"`
	XAI        LLMProvider           `yaml:"xai" json:"xai"`
	Gemini     LLMProvider           `yaml:"gemini" json:"gemini"`
	Compatible LLMProviderCompatible `yaml:"compatible" json:"compatible"`
}

// LLMProvider is the shape shared by the anthropic, xai and gemini providers.
type LLMProvider struct {
	Enabled            bool         `yaml:"enabled" json:"enabled"`
	APIKey             SecretRef    `yaml:"api_key" json:"api_key"`
	Model              string       `yaml:"model" json:"model"`
	MaxOutputTokens    int          `yaml:"max_output_tokens" json:"max_output_tokens" jsonschema:"minimum=0"`
	Timeout            Duration     `yaml:"timeout" json:"timeout"`
	MonthlyTokenBudget int64        `yaml:"monthly_token_budget" json:"monthly_token_budget" jsonschema:"minimum=0"`
	PricePerMTok       PricePerMTok `yaml:"price_per_mtok" json:"price_per_mtok"`
}

// LLMProviderOpenAI is the OpenAI provider, which adds optional organization
// and project IDs.
type LLMProviderOpenAI struct {
	Enabled            bool         `yaml:"enabled" json:"enabled"`
	APIKey             SecretRef    `yaml:"api_key" json:"api_key"`
	Organization       string       `yaml:"organization" json:"organization"`
	Project            string       `yaml:"project" json:"project"`
	Model              string       `yaml:"model" json:"model"`
	MaxOutputTokens    int          `yaml:"max_output_tokens" json:"max_output_tokens" jsonschema:"minimum=0"`
	Timeout            Duration     `yaml:"timeout" json:"timeout"`
	MonthlyTokenBudget int64        `yaml:"monthly_token_budget" json:"monthly_token_budget" jsonschema:"minimum=0"`
	PricePerMTok       PricePerMTok `yaml:"price_per_mtok" json:"price_per_mtok"`
}

// LLMProviderCompatible is any OpenAI-compatible endpoint, such as Ollama, LM
// Studio or OpenRouter. It is the only provider that may name a private
// endpoint.
type LLMProviderCompatible struct {
	Enabled              bool         `yaml:"enabled" json:"enabled"`
	DisplayName          string       `yaml:"display_name" json:"display_name"`
	BaseURL              string       `yaml:"base_url" json:"base_url"`
	APIKey               SecretRef    `yaml:"api_key" json:"api_key"`
	Model                string       `yaml:"model" json:"model"`
	MaxOutputTokens      int          `yaml:"max_output_tokens" json:"max_output_tokens" jsonschema:"minimum=0"`
	Timeout              Duration     `yaml:"timeout" json:"timeout"`
	MonthlyTokenBudget   int64        `yaml:"monthly_token_budget" json:"monthly_token_budget" jsonschema:"minimum=0"`
	PricePerMTok         PricePerMTok `yaml:"price_per_mtok" json:"price_per_mtok"`
	AllowPrivateEndpoint string       `yaml:"allow_private_endpoint" json:"allow_private_endpoint"`
}

// PricePerMTok is the input and output price per million tokens, used for
// spend estimates.
type PricePerMTok struct {
	Input  float64 `yaml:"input" json:"input" jsonschema:"minimum=0"`
	Output float64 `yaml:"output" json:"output" jsonschema:"minimum=0"`
}

// LLMFeatures holds the three LLM features. Each names the provider it uses.
type LLMFeatures struct {
	Summaries        LLMFeatureSummaries `yaml:"summaries" json:"summaries"`
	ExtractionReview LLMFeature          `yaml:"extraction_review" json:"extraction_review"`
	Tagging          LLMFeature          `yaml:"tagging" json:"tagging"`
}

// LLMFeature is a feature with a provider and a daily call cap.
type LLMFeature struct {
	Enabled  bool   `yaml:"enabled" json:"enabled"`
	Provider string `yaml:"provider" json:"provider"`
	DailyCap int    `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
}

// LLMFeatureSummaries is the summaries feature, which adds a group filter.
type LLMFeatureSummaries struct {
	Enabled    bool   `yaml:"enabled" json:"enabled"`
	Provider   string `yaml:"provider" json:"provider"`
	Groups     string `yaml:"groups" json:"groups" jsonschema:"enum=all,enum=min-sources,enum=watchlist"`
	MinSources int    `yaml:"min_sources" json:"min_sources" jsonschema:"minimum=0"`
	DailyCap   int    `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
}
