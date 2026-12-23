//go:build e2e

package config

// integrationsExtra adds the mock integration of the end-to-end suite. It is
// compiled only with the e2e build tag, so a real build has no `mock` section
// and refuses one in the file.
type integrationsExtra struct {
	Mock IntegrationMock `yaml:"mock" json:"mock"`
}

// IntegrationMock is the end-to-end suite's stand-in integration: it calls a
// fixture endpoint, one request per candidate group, within its daily cap.
type IntegrationMock struct {
	Enabled  bool     `yaml:"enabled" json:"enabled"`
	Endpoint string   `yaml:"endpoint" json:"endpoint"`
	Interval Duration `yaml:"interval" json:"interval"`
	DailyCap int      `yaml:"daily_cap" json:"daily_cap" jsonschema:"minimum=0"`
	Lookback Duration `yaml:"lookback" json:"lookback"`
}

// extraIntegrationIssues checks the mock's required field.
func extraIntegrationIssues(in *Integrations) []Issue {
	if in.Mock == (IntegrationMock{}) {
		return nil // no mock section in the file
	}
	issues := scheduleIssues("integrations.mock", in.Mock.Interval, in.Mock.DailyCap, in.Mock.Lookback)
	if in.Mock.Enabled && in.Mock.Endpoint == "" {
		issues = append(issues, Issue{Path: "integrations.mock.endpoint", Message: "mock is enabled but endpoint is not set"})
	}
	return issues
}
