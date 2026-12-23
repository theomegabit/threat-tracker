//go:build !e2e

package integrations

// extraDefinitions is empty in a real build: the only extra integration is the
// end-to-end suite's mock (registry_e2e.go).
func extraDefinitions() []Definition { return nil }
