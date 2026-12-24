//go:build e2e

package config

// iocProvidersExtra adds the mock lookup provider of the end-to-end suite. It
// is compiled only with the e2e build tag, so a real build has no `mock`
// provider and refuses one in the file.
type iocProvidersExtra struct {
	Mock IOCMockProvider `yaml:"mock" json:"mock"`
}

// IOCMockProvider is the end-to-end suite's stand-in lookup provider: it asks a
// fixture endpoint about an indicator, within its daily cap.
type IOCMockProvider struct {
	Enabled   bool   `yaml:"enabled" json:"enabled"`
	Endpoint  string `yaml:"endpoint" json:"endpoint"`
	DailyCap  int    `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	PerMinute int    `yaml:"per_minute" json:"per_minute"`
}

// extraIOCProviderIssues checks the mock's required field.
func extraIOCProviderIssues(p *IOCProviders) []Issue {
	if p.Mock.Enabled && p.Mock.Endpoint == "" {
		return []Issue{{Path: "ioc_tracker.providers.mock.endpoint", Message: "mock is enabled but endpoint is not set"}}
	}
	return nil
}
