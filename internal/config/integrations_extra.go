//go:build !e2e

package config

// integrationsExtra is empty in a real build: the only extra integration is the
// end-to-end suite's mock (integrations_extra_e2e.go).
type integrationsExtra struct{} //nolint:unused // see Integrations

// extraIntegrationIssues has nothing to check in a real build.
func extraIntegrationIssues(*Integrations) []Issue { return nil }
