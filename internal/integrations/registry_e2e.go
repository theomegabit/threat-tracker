//go:build e2e

package integrations

// extraDefinitions adds the mock integration of the end-to-end suite. It is
// compiled only with the e2e build tag; a real build has no such integration.
func extraDefinitions() []Definition {
	return []Definition{{
		ID: "mock", Label: "Mock (end-to-end suite)", Purpose: "Calls a fixture endpoint, one request per candidate",
		Offer: offer(CostFree, true, claims(true, "Test double: no allowance, no limits"), nil, "https://example.test/mock-pricing"),
		Fields: []Field{
			{Name: "endpoint", Path: "endpoint", Label: "Endpoint", Kind: KindURL, Required: true, Help: "The fixture's URL."},
		},
		Interval: true, DailyCap: true, Lookback: true,
		EgressFrom: "endpoint", StateID: "mock",
		Test: "Makes one request to the endpoint.",
	}}
}
