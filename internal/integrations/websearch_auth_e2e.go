//go:build e2e

package integrations

// In the end-to-end build every web search provider is a host of the suite's
// fixture (reached only through the egress proxy, plain http). A real build
// never changes these.
func init() {
	braveSearchURL = "http://brave.test/res/v1/web/search"
	tavilySearchURL = "http://tavily.test/search"
	exaSearchURL = "http://exa.test/search"
	serpAPISearchURL = "http://serpapi.test/search.json"
}
