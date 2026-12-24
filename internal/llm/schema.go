package llm

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// The answers a model may give. Each schema is sent with the request and the
// answer is checked again here: anything that does not match exactly (an extra
// field, a wrong type, text around the JSON, an unknown reference) is thrown
// away and nothing is stored (design §4.5). The schemas stay inside the subset
// every provider accepts; lengths and counts are checked in code.

const (
	maxSummary = 800
	maxTags    = 8
	maxReason  = 300
)

var errSchema = errors.New("the answer does not match the schema")

var tagName = regexp.MustCompile(`^[a-z0-9][a-z0-9 _.+-]{0,39}$`)

func object(props map[string]any, required ...string) map[string]any {
	return map[string]any{"type": "object", "properties": props, "required": required, "additionalProperties": false}
}

var (
	summarySchema = object(map[string]any{"summary": map[string]any{"type": "string"}}, "summary")
	tagsSchema    = object(map[string]any{"tags": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}}, "tags")
	reviewSchema  = object(map[string]any{"suggestions": map[string]any{"type": "array", "items": object(map[string]any{
		"ref":     map[string]any{"type": "integer"},
		"verdict": map[string]any{"type": "string", "enum": []string{"keep", "drop"}},
		"reason":  map[string]any{"type": "string"},
	}, "ref", "verdict", "reason")}}, "suggestions")
)

// strictDecode reads exactly one JSON value, nothing after it, that matches
// schema exactly, then decodes it into dst. The schema check comes first and
// compares property names byte for byte: Go's struct decoding alone matches
// names case-insensitively, so {"SUMMARY": …} would pass it.
func strictDecode(text string, schema map[string]any, dst any) error {
	d := json.NewDecoder(bytes.NewReader([]byte(text)))
	d.UseNumber()
	var v any
	if err := d.Decode(&v); err != nil {
		return errSchema
	}
	if _, err := d.Token(); err != io.EOF {
		return errSchema
	}
	if !matches(v, schema) {
		return errSchema
	}
	d = json.NewDecoder(bytes.NewReader([]byte(text)))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return errSchema
	}
	return nil
}

// matches checks a decoded JSON value against the subset of JSON Schema the
// schemas above use: object (exact property names, every required one
// present, no others), array with items, string with an optional enum, and
// integer.
func matches(v any, schema map[string]any) bool {
	switch schema["type"] {
	case "object":
		obj, ok := v.(map[string]any)
		props, okP := schema["properties"].(map[string]any)
		if !ok || !okP {
			return false
		}
		for k, val := range obj {
			sub, known := props[k].(map[string]any)
			if !known || !matches(val, sub) {
				return false
			}
		}
		req, _ := schema["required"].([]string)
		for _, k := range req {
			if _, ok := obj[k]; !ok {
				return false
			}
		}
		return true
	case "array":
		arr, ok := v.([]any)
		items, okI := schema["items"].(map[string]any)
		if !ok || !okI {
			return false
		}
		for _, e := range arr {
			if !matches(e, items) {
				return false
			}
		}
		return true
	case "string":
		s, ok := v.(string)
		if !ok {
			return false
		}
		enum, has := schema["enum"].([]string)
		if !has {
			return true
		}
		for _, e := range enum {
			if s == e {
				return true
			}
		}
		return false
	case "integer":
		n, ok := v.(json.Number)
		if !ok {
			return false
		}
		_, err := n.Int64()
		return err == nil
	}
	return false
}

// cleanText collapses white space and refuses control and formatting
// characters (bidirectional overrides and the like).
func cleanText(s string, limit int) (string, bool) {
	s = strings.Join(strings.Fields(s), " ")
	if s == "" || utf8.RuneCountInString(s) > limit || !utf8.ValidString(s) {
		return "", false
	}
	for _, r := range s {
		if unicode.In(r, unicode.Cc, unicode.Cf, unicode.Co, unicode.Cs) || r == utf8.RuneError {
			return "", false
		}
	}
	return s, true
}

type summaryAnswer struct {
	Summary string `json:"summary"`
}

func readSummary(text string) (summaryAnswer, error) {
	var a struct {
		Summary *string `json:"summary"`
	}
	if err := strictDecode(text, summarySchema, &a); err != nil || a.Summary == nil {
		return summaryAnswer{}, errSchema
	}
	s, ok := cleanText(*a.Summary, maxSummary)
	if !ok {
		return summaryAnswer{}, errSchema
	}
	return summaryAnswer{Summary: s}, nil
}

type tagsAnswer struct {
	Tags []string `json:"tags"`
}

func readTags(text string) (tagsAnswer, error) {
	var a struct {
		Tags *[]string `json:"tags"`
	}
	if err := strictDecode(text, tagsSchema, &a); err != nil || a.Tags == nil || len(*a.Tags) > maxTags {
		return tagsAnswer{}, errSchema
	}
	out := tagsAnswer{Tags: []string{}}
	seen := map[string]bool{}
	for _, t := range *a.Tags {
		t = strings.ToLower(strings.TrimSpace(t))
		if !tagName.MatchString(t) {
			return tagsAnswer{}, errSchema
		}
		if !seen[t] {
			seen[t] = true
			out.Tags = append(out.Tags, t)
		}
	}
	return out, nil
}

// candidate is one extracted value put to the model for review; only its ref
// comes back, so the model cannot add a value of its own.
type candidate struct {
	Ref   int    `json:"ref"`
	Kind  string `json:"kind"` // "ioc" or "actor"
	Type  string `json:"type"`
	Value string `json:"value"`
}

// Suggestion is a stored keep or drop suggestion. It never changes what was
// extracted.
type Suggestion struct {
	Kind    string `json:"kind"`
	Type    string `json:"type"`
	Value   string `json:"value"`
	Verdict string `json:"verdict"`
	Reason  string `json:"reason"`
}

type reviewAnswer struct {
	Suggestions []Suggestion `json:"suggestions"`
}

func readReview(text string, sent []candidate) (reviewAnswer, error) {
	var a struct {
		Suggestions *[]struct {
			Ref     *int    `json:"ref"`
			Verdict string  `json:"verdict"`
			Reason  *string `json:"reason"`
		} `json:"suggestions"`
	}
	if err := strictDecode(text, reviewSchema, &a); err != nil || a.Suggestions == nil || len(*a.Suggestions) > len(sent) {
		return reviewAnswer{}, errSchema
	}
	byRef := map[int]candidate{}
	for _, c := range sent {
		byRef[c.Ref] = c
	}
	out := reviewAnswer{Suggestions: []Suggestion{}}
	for _, s := range *a.Suggestions {
		if s.Ref == nil || s.Reason == nil || (s.Verdict != "keep" && s.Verdict != "drop") {
			return reviewAnswer{}, errSchema
		}
		c, ok := byRef[*s.Ref]
		if !ok {
			return reviewAnswer{}, errSchema
		}
		delete(byRef, *s.Ref) // one suggestion per candidate
		reason, ok := cleanText(*s.Reason, maxReason)
		if !ok && strings.TrimSpace(*s.Reason) != "" {
			return reviewAnswer{}, errSchema
		}
		out.Suggestions = append(out.Suggestions, Suggestion{Kind: c.Kind, Type: c.Type, Value: c.Value, Verdict: s.Verdict, Reason: reason})
	}
	return out, nil
}
