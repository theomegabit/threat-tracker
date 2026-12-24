//go:build !e2e

package config

// iocProvidersExtra is empty in a real build: the only extra IOC provider is
// the end-to-end suite's mock (ioc_extra_e2e.go).
type iocProvidersExtra struct{} //nolint:unused // see IOCProviders

// extraIOCProviderIssues has nothing to check in a real build.
func extraIOCProviderIssues(*IOCProviders) []Issue { return nil }
