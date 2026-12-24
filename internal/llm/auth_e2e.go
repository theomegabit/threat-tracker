//go:build e2e

package llm

// The end-to-end build points the fixed provider hosts at the suite's fixture
// (plain http, reached only through the egress proxy). A real build never has
// this file.
func init() {
	anthropicBase = "http://anthropic.test"
	openAIBase = "http://openai.test"
	xaiBase = "http://xai.test"
	geminiBase = "http://gemini.test"
}
