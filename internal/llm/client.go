package llm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/theomegabit/threat-tracker/internal/egress"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// The clients. Every request goes through the egress client (and so through
// the proxy), takes its base URL and credential headers from ProviderEndpoint,
// sends no tools and asks for JSON that follows one schema. A redirect is
// never followed, so a credential cannot travel with one.

const (
	maxAnswer  = 1 << 20 // one completion
	maxListing = 4 << 20 // a model list
	maxModels  = 500
	// maxRequest keeps a request under the egress client's POST limit (64 KiB).
	maxRequest = 60 << 10
)

var (
	// errAnswer is an answer that could not be read as the provider's format.
	errAnswer = errors.New("the provider's answer could not be read")
	// errModel is a model name that cannot be sent.
	errModel = errors.New("the model name is not valid")
)

// ValidModel reports whether a model name may be used: a plain identifier (it
// is part of the URL for Gemini).
var modelName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,127}$`)

// ValidModel reports whether name is a usable model identifier.
func ValidModel(name string) bool {
	return modelName.MatchString(name) && !strings.Contains(name, "..")
}

// completion is one request for a structured answer.
type completion struct {
	Provider   Provider
	System     string
	User       string
	SchemaName string
	Schema     map[string]any
}

// Usage is the token count an API reported (Output includes reasoning).
type Usage struct {
	Input, Output int64
}

// body builds the request path and JSON body for the provider's API.
func (c completion) body() (path string, body []byte, err error) {
	p := c.Provider
	if !ValidModel(p.Model) {
		return "", nil, errModel
	}
	maxOut := p.MaxOutput
	if maxOut <= 0 {
		maxOut = DefaultMaxOutput
	}
	maxOut = min(maxOut, MaxMaxOutput)
	var v map[string]any
	switch p.ID {
	case Anthropic:
		out := map[string]any{"format": map[string]any{"type": "json_schema", "schema": c.Schema}}
		// The current models think by default, which spends the output budget;
		// keep it low on the models that accept the setting.
		if effortModel(p.Model) {
			out["effort"] = "low"
		}
		path = "/v1/messages"
		v = map[string]any{"model": p.Model, "max_tokens": maxOut, "system": c.System,
			"messages":      []any{map[string]any{"role": "user", "content": c.User}},
			"output_config": out}
	case OpenAI, XAI, Compatible:
		path = "/v1/chat/completions"
		limit := "max_completion_tokens"
		if p.ID == Compatible {
			// The base URL already names the API version; local servers know
			// the older limit name.
			path, limit = "/chat/completions", "max_tokens"
		}
		v = map[string]any{"model": p.Model, limit: maxOut,
			"messages": []any{
				map[string]any{"role": "system", "content": c.System},
				map[string]any{"role": "user", "content": c.User},
			},
			"response_format": map[string]any{"type": "json_schema", "json_schema": map[string]any{"name": c.SchemaName, "strict": true, "schema": c.Schema}}}
	case Gemini:
		if strings.ContainsAny(p.Model, "/:@") {
			return "", nil, errModel
		}
		path = "/v1beta/models/" + url.PathEscape(p.Model) + ":generateContent"
		v = map[string]any{
			"systemInstruction": map[string]any{"parts": []any{map[string]any{"text": c.System}}},
			"contents":          []any{map[string]any{"role": "user", "parts": []any{map[string]any{"text": c.User}}}},
			"generationConfig":  map[string]any{"maxOutputTokens": maxOut, "responseMimeType": "application/json", "responseJsonSchema": c.Schema},
		}
	default:
		return "", nil, ErrUnknownProvider
	}
	body, err = json.Marshal(v)
	return path, body, err
}

var effortPrefixes = []string{"claude-haiku-5-5", "claude-sonnet-4-6", "claude-sonnet-5", "claude-opus-4-6", "claude-opus-4-7", "claude-opus-4-8", "claude-opus-5", "claude-fable-5"}

func effortModel(m string) bool {
	return slices.ContainsFunc(effortPrefixes, func(p string) bool { return strings.HasPrefix(m, p) })
}

func timeoutOf(p Provider) time.Duration {
	if p.Timeout <= 0 {
		return time.Minute
	}
	return min(max(p.Timeout, MinTimeout), MaxTimeout)
}

// send POSTs the completion. usage is nil when the provider reported none; the
// text is only returned for an answer that finished normally.
func send(ctx context.Context, h sources.Fetcher, ep Endpoint, c completion) (text string, usage *Usage, err error) {
	path, body, err := c.body()
	if err != nil {
		return "", nil, err
	}
	t := timeoutOf(c.Provider)
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	resp, err := h.Do(ctx, egress.Request{
		URL: ep.Base + path, Headers: ep.Headers, Accept: []string{"application/json"}, NoRedirect: true, Timeout: t,
		Post: &egress.Post{ContentType: "application/json", Body: body}, MaxBody: maxAnswer,
	})
	if err != nil {
		return "", nil, err
	}
	return parse(c.Provider.ID, resp.Body)
}

// parse reads the text and the token usage out of a provider's answer. An
// answer that was cut off, refused or carries anything but text is errAnswer;
// its usage is still returned, since it was billed.
func parse(provider string, body []byte) (string, *Usage, error) {
	switch provider {
	case Anthropic:
		var a struct {
			Content []struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"content"`
			StopReason string `json:"stop_reason"`
			Usage      *struct {
				Input    int64 `json:"input_tokens"`
				Output   int64 `json:"output_tokens"`
				CacheNew int64 `json:"cache_creation_input_tokens"`
				CacheHit int64 `json:"cache_read_input_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(body, &a) != nil {
			return "", nil, errAnswer
		}
		var u *Usage
		if a.Usage != nil {
			u = usageOf(a.Usage.Input+a.Usage.CacheNew+a.Usage.CacheHit, a.Usage.Output)
		}
		var text strings.Builder
		for _, b := range a.Content {
			switch b.Type {
			case "text":
				text.WriteString(b.Text)
			case "thinking", "redacted_thinking":
			default:
				return "", u, errAnswer // a tool call or anything else we did not ask for
			}
		}
		if a.StopReason != "end_turn" && a.StopReason != "stop_sequence" {
			return "", u, errAnswer
		}
		return text.String(), u, nil
	case OpenAI, XAI, Compatible:
		var a struct {
			Choices []struct {
				Message struct {
					Content   *string           `json:"content"`
					ToolCalls []json.RawMessage `json:"tool_calls"`
				} `json:"message"`
				FinishReason string `json:"finish_reason"`
			} `json:"choices"`
			Usage *struct {
				Input  int64 `json:"prompt_tokens"`
				Output int64 `json:"completion_tokens"`
			} `json:"usage"`
		}
		if json.Unmarshal(body, &a) != nil {
			return "", nil, errAnswer
		}
		var u *Usage
		if a.Usage != nil {
			u = usageOf(a.Usage.Input, a.Usage.Output)
		}
		if len(a.Choices) != 1 || a.Choices[0].Message.Content == nil || len(a.Choices[0].Message.ToolCalls) > 0 ||
			(a.Choices[0].FinishReason != "stop" && a.Choices[0].FinishReason != "") {
			return "", u, errAnswer
		}
		return *a.Choices[0].Message.Content, u, nil
	case Gemini:
		var a struct {
			Candidates []struct {
				Content struct {
					Parts []map[string]json.RawMessage `json:"parts"`
				} `json:"content"`
				FinishReason string `json:"finishReason"`
			} `json:"candidates"`
			Usage *struct {
				Prompt     int64 `json:"promptTokenCount"`
				Candidates int64 `json:"candidatesTokenCount"`
				Thoughts   int64 `json:"thoughtsTokenCount"`
			} `json:"usageMetadata"`
		}
		if json.Unmarshal(body, &a) != nil {
			return "", nil, errAnswer
		}
		var u *Usage
		if a.Usage != nil {
			u = usageOf(a.Usage.Prompt, a.Usage.Candidates+a.Usage.Thoughts)
		}
		if len(a.Candidates) != 1 || (a.Candidates[0].FinishReason != "STOP" && a.Candidates[0].FinishReason != "") {
			return "", u, errAnswer
		}
		var text strings.Builder
		for _, part := range a.Candidates[0].Content.Parts {
			var s string
			var thought bool
			_ = json.Unmarshal(part["thought"], &thought)
			if thought {
				continue
			}
			if part["functionCall"] != nil || json.Unmarshal(part["text"], &s) != nil {
				return "", u, errAnswer
			}
			text.WriteString(s)
		}
		return text.String(), u, nil
	}
	return "", nil, ErrUnknownProvider
}

// usageOf bounds reported counts: a negative or absurd number from a server
// must not move the budget backwards or overflow it.
func usageOf(in, out int64) *Usage {
	const most = 100_000_000
	return &Usage{Input: min(max(in, 0), most), Output: min(max(out, 0), most)}
}

// listModels asks the provider which models the key can use. It is a free call
// on every provider and carries no item text.
func listModels(ctx context.Context, h sources.Fetcher, ep Endpoint, p Provider) ([]string, error) {
	path := "/v1/models"
	switch p.ID {
	case Anthropic:
		path = "/v1/models?limit=1000"
	case Gemini:
		path = "/v1beta/models?pageSize=1000"
	case Compatible:
		path = "/models"
	}
	t := min(timeoutOf(p), 30*time.Second)
	ctx, cancel := context.WithTimeout(ctx, t)
	defer cancel()
	resp, err := h.Do(ctx, egress.Request{URL: ep.Base + path, Headers: ep.Headers, Accept: []string{"application/json"}, NoRedirect: true, Timeout: t, MaxBody: maxListing})
	if err != nil {
		return nil, err
	}
	var a struct {
		Data []struct {
			ID string `json:"id"`
		} `json:"data"`
		Models []struct {
			Name    string   `json:"name"`
			Methods []string `json:"supportedGenerationMethods"`
		} `json:"models"`
	}
	if json.Unmarshal(resp.Body, &a) != nil {
		return nil, errAnswer
	}
	var names []string
	add := func(n string) {
		if ValidModel(n) && len(names) < maxModels {
			names = append(names, n)
		}
	}
	if p.ID == Gemini {
		for _, m := range a.Models {
			if len(m.Methods) == 0 || slices.Contains(m.Methods, "generateContent") {
				add(strings.TrimPrefix(m.Name, "models/"))
			}
		}
	} else {
		for _, m := range a.Data {
			add(m.ID)
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("%w: no models listed", errAnswer)
	}
	slices.Sort(names)
	return slices.Compact(names), nil
}
