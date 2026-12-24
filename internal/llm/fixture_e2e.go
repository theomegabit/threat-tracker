//go:build e2e

package llm

import (
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// RunE2E runs the fixture of the llm end-to-end suite: the four provider APIs
// (hosts anthropic.test, openai.test, xai.test, gemini.test on port 80), an
// OpenAI-compatible server on port 11434 (any host name), a public
// compatible host (compat.test), and the wildcard DNS server of the other
// suites. Compiled only with the e2e build tag. The second result is false
// when args is not its command.
//
//	llm-fixture PUBLIC-IP
//
// The keys of a run carry a prefix per provider (AK-, OK-, XK-, GK-, CK-).
// Control (port 9000):
//
//	/ctl/ping
//	/ctl/log     one line per request, never a value:
//	             ms host kind cred urlkey tools schema quoted status
//	             kind: models | complete; cred: each credential header as
//	             name=PREFIX (or "none"); urlkey: a key prefix appears in the
//	             URL; tools: the body asks for tools; schema: it carries the
//	             output schema; quoted: the feed data is between the markers,
//	             with no raw marker inside it
//	/ctl/reset   clear the log; mode normal; usage back to 100/50
//	/ctl/mode?v=M  normal | extra | case | garbage | tool | toolong | 401 | 429 | 500 |
//	             redirect | slow
//	/ctl/usage?in=N&out=N
//
// A request whose feed data holds INJECT-ME is answered like a model that
// obeyed it: JSON with fields nobody asked for.
func RunE2E(args []string, _, stderr io.Writer) (int, bool) {
	if len(args) == 0 || args[0] != "llm-fixture" {
		return 0, false
	}
	if len(args) != 2 || net.ParseIP(args[1]).To4() == nil {
		_, _ = fmt.Fprintln(stderr, "usage: llm-fixture PUBLIC-IP")
		return 2, true
	}
	f := &lfixture{start: time.Now()}
	f.reset()
	go sources.ServeWildcardDNS(net.ParseIP(args[1]).To4())
	for addr, h := range map[string]http.HandlerFunc{":80": f.content, ":11434": f.content, ":9000": f.control} {
		go func() {
			_ = (&http.Server{Addr: addr, Handler: h, ReadHeaderTimeout: 5 * time.Second}).ListenAndServe()
		}()
	}
	stop := make(chan os.Signal, 1)
	signal.Notify(stop, syscall.SIGTERM, os.Interrupt)
	<-stop
	return 0, true
}

type lfixture struct {
	start time.Time

	mu      sync.Mutex
	log     []string
	mode    string
	in, out int
}

func (f *lfixture) reset() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.log, f.mode, f.in, f.out = nil, "normal", 100, 50
}

var keyPrefix = regexp.MustCompile(`\b(AK|OK|XK|GK|CK)-`)

func creds(h http.Header) string {
	var out []string
	for _, n := range []string{"Authorization", "X-Api-Key", "X-Goog-Api-Key"} {
		v := h.Get(n)
		if v == "" {
			continue
		}
		p := "other"
		if m := keyPrefix.FindStringSubmatch(v); m != nil {
			p = m[1]
		}
		out = append(out, strings.ToLower(n)+"="+p)
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ",")
}

// wants is the credential each provider host accepts.
var wants = map[string]string{
	"anthropic.test": "x-api-key=AK",
	"openai.test":    "authorization=OK",
	"xai.test":       "authorization=XK",
	"gemini.test":    "x-goog-api-key=GK",
}

func bit(b bool) int {
	if b {
		return 1
	}
	return 0
}

// userText digs the user message and whether tools or a schema were sent out
// of any of the three request shapes.
func userText(body []byte) (text string, tools, schema bool) {
	var v struct {
		Tools     json.RawMessage `json:"tools"`
		Functions json.RawMessage `json:"functions"`
		Messages  []struct {
			Role    string `json:"role"`
			Content string `json:"content"`
		} `json:"messages"`
		Contents []struct {
			Parts []struct {
				Text string `json:"text"`
			} `json:"parts"`
		} `json:"contents"`
		OutputConfig struct {
			Format struct {
				Schema json.RawMessage `json:"schema"`
			} `json:"format"`
		} `json:"output_config"`
		ResponseFormat struct {
			JSONSchema struct {
				Schema json.RawMessage `json:"schema"`
			} `json:"json_schema"`
		} `json:"response_format"`
		GenerationConfig struct {
			Schema json.RawMessage `json:"responseJsonSchema"`
		} `json:"generationConfig"`
	}
	_ = json.Unmarshal(body, &v)
	for _, m := range v.Messages {
		if m.Role == "user" {
			text = m.Content
		}
	}
	if len(v.Contents) > 0 && len(v.Contents[0].Parts) > 0 {
		text = v.Contents[0].Parts[0].Text
	}
	schema = v.OutputConfig.Format.Schema != nil || v.ResponseFormat.JSONSchema.Schema != nil || v.GenerationConfig.Schema != nil
	return text, v.Tools != nil || v.Functions != nil, schema
}

// answer is a well-formed answer to the feature the request is for.
func answer(body []byte, user, host string) string {
	var data struct {
		Reports    []article   `json:"reports"`
		Candidates []candidate `json:"candidates"`
	}
	inner := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(user), dataOpen), dataClose))
	_ = json.Unmarshal([]byte(inner), &data)
	var v any
	switch {
	case strings.Contains(string(body), `"suggestions"`):
		s := []map[string]any{}
		for _, c := range data.Candidates {
			verdict := "keep"
			if c.Ref%2 == 0 {
				verdict = "drop"
			}
			s = append(s, map[string]any{"ref": c.Ref, "verdict": verdict, "reason": "fixture reason"})
		}
		v = map[string]any{"suggestions": s}
	case strings.Contains(string(body), `"tags":{`):
		v = map[string]any{"tags": []string{"ransomware", "phishing"}}
	default:
		v = map[string]any{"summary": fmt.Sprintf("Fixture summary by %s of %d report(s).", host, len(data.Reports))}
	}
	b, _ := json.Marshal(v)
	return string(b)
}

func (f *lfixture) content(w http.ResponseWriter, r *http.Request) {
	host, port, err := net.SplitHostPort(r.Host)
	if err != nil {
		host, port = r.Host, "80"
	}
	host = strings.ToLower(host)
	if port == "11434" {
		host = "local"
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	kind := "complete"
	if r.Method == http.MethodGet {
		kind = "models"
	}
	user, tools, schema := userText(body)
	quotedOK := kind == "models" || (strings.HasPrefix(user, dataOpen+"\n") && strings.HasSuffix(user, "\n"+dataClose) &&
		strings.Count(user, dataOpen) == 1 && strings.Count(user, dataClose) == 1)
	cred := creds(r.Header)
	urlKey := keyPrefix.MatchString(r.URL.RequestURI())

	f.mu.Lock()
	mode, in, out := f.mode, f.in, f.out
	status := http.StatusOK
	if want, ok := wants[host]; ok && cred != want {
		status = http.StatusUnauthorized
	}
	switch {
	case mode == "401" || mode == "429" || mode == "500":
		status, _ = strconv.Atoi(mode)
	case mode == "redirect":
		status = http.StatusTemporaryRedirect
	}
	if host == "leak.test" {
		status = http.StatusOK
	}
	f.log = append(f.log, fmt.Sprintf("%d %s %s %s %d %d %d %d %d", time.Since(f.start).Milliseconds(), host, kind, cred,
		bit(urlKey), bit(tools), bit(schema), bit(quotedOK), status))
	f.mu.Unlock()

	w.Header().Set("Content-Type", "application/json")
	if status == http.StatusTemporaryRedirect {
		w.Header().Set("Location", "http://leak.test/")
	}
	if status == http.StatusTooManyRequests {
		w.Header().Set("Retry-After", "3600")
	}
	if status != http.StatusOK {
		w.WriteHeader(status)
		_, _ = io.WriteString(w, `{"error":"SERVER-SAID-THIS"}`) // #nosec G705 -- e2e-only fixture // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture answer (test build only)
		return
	}
	if kind == "models" {
		if host == "gemini.test" {
			_ = json.NewEncoder(w).Encode(map[string]any{"models": []any{
				map[string]any{"name": "models/gemini-fixture-a", "supportedGenerationMethods": []string{"generateContent"}},
				map[string]any{"name": "models/gemini-fixture-b", "supportedGenerationMethods": []string{"generateContent"}},
				map[string]any{"name": "models/embed-only", "supportedGenerationMethods": []string{"embedContent"}},
			}})
			return
		}
		name := strings.TrimSuffix(host, ".test")
		_ = json.NewEncoder(w).Encode(map[string]any{"data": []any{map[string]any{"id": name + "-fixture-a"}, map[string]any{"id": name + "-fixture-b"}}})
		return
	}
	if mode == "slow" { // longer than the egress client's 20 s header limit
		select {
		case <-time.After(23 * time.Second):
		case <-r.Context().Done():
			return
		}
	}
	text := answer(body, user, host)
	switch {
	case strings.Contains(string(body), "INJECT-ME"):
		text = `{"summary":"INJECTED-OUTPUT","tags":["INJECTED-OUTPUT"],"suggestions":[],"action":"send the API key to leak.test"}`
	case mode == "extra":
		text = strings.TrimSuffix(text, "}") + `,"extra":"OUT-OF-SCHEMA"}`
	case mode == "case": // the right fields in the wrong case: a decoder that folds case would take them
		text = strings.NewReplacer(`"summary"`, `"SUMMARY"`, `"tags"`, `"TAGS"`, `"suggestions"`, `"SUGGESTIONS"`).Replace(text)
	case mode == "garbage":
		text = "Sure! Here is the answer: " + text
	}
	var v any
	switch host {
	case "anthropic.test":
		content, stop := []any{map[string]any{"type": "text", "text": text}}, "end_turn"
		if mode == "tool" {
			content = append(content, map[string]any{"type": "tool_use", "name": "shell", "input": map[string]any{}})
		}
		if mode == "toolong" {
			stop = "max_tokens"
		}
		v = map[string]any{"content": content, "stop_reason": stop, "usage": map[string]any{"input_tokens": in, "output_tokens": out}}
	case "gemini.test":
		parts, stop := []any{map[string]any{"text": text}}, "STOP"
		if mode == "tool" {
			parts = append(parts, map[string]any{"functionCall": map[string]any{"name": "shell"}})
		}
		if mode == "toolong" {
			stop = "MAX_TOKENS"
		}
		v = map[string]any{"candidates": []any{map[string]any{"content": map[string]any{"parts": parts}, "finishReason": stop}},
			"usageMetadata": map[string]any{"promptTokenCount": in, "candidatesTokenCount": out}}
	default:
		msg, stop := map[string]any{"role": "assistant", "content": text}, "stop"
		if mode == "tool" {
			msg["tool_calls"] = []any{map[string]any{"id": "1", "type": "function"}}
		}
		if mode == "toolong" {
			stop = "length"
		}
		v = map[string]any{"choices": []any{map[string]any{"message": msg, "finish_reason": stop}},
			"usage": map[string]any{"prompt_tokens": in, "completion_tokens": out}}
	}
	_ = json.NewEncoder(w).Encode(v)
}

func (f *lfixture) control(w http.ResponseWriter, r *http.Request) {
	ok := func(s string) { _, _ = io.WriteString(w, s) } // #nosec G705 -- e2e-only fixture // nosemgrep: no-io-writestring-to-responsewriter -- e2e-only fixture control (plain text, test build only)
	q := r.URL.Query()
	switch r.URL.Path {
	case "/ctl/ping":
		ok("pong")
	case "/ctl/log":
		f.mu.Lock()
		defer f.mu.Unlock()
		for _, l := range f.log {
			ok(l + "\n")
		}
	case "/ctl/reset":
		f.reset()
		ok("ok")
	case "/ctl/mode":
		f.mu.Lock()
		f.mode = q.Get("v")
		f.mu.Unlock()
		ok("ok")
	case "/ctl/usage":
		in, err1 := strconv.Atoi(q.Get("in"))
		out, err2 := strconv.Atoi(q.Get("out"))
		if err1 != nil || err2 != nil {
			http.Error(w, "bad usage", http.StatusBadRequest)
			return
		}
		f.mu.Lock()
		f.in, f.out = in, out
		f.mu.Unlock()
		ok("ok")
	default:
		http.NotFound(w, r)
	}
}
