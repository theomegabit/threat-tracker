//go:build e2e

package ioctrack

import (
	"context"
	"encoding/json"
	"net/url"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/egress"
	"github.com/theomegabit/threat-tracker/internal/extract"
)

// mockProvider is the end-to-end suite's lookup provider: one GET to the fixture
// endpoint per indicator, the indicator as a query parameter. It is compiled only
// with the e2e build tag.
type mockProvider struct{}

func (mockProvider) ID() string { return "mock" }

func (mockProvider) Types() []string {
	return []string{extract.TypeIPv4, extract.TypeIPv6, extract.TypeDomain, extract.TypeURL, extract.TypeEmail,
		extract.TypeMD5, extract.TypeSHA1, extract.TypeSHA256, extract.TypeSHA512}
}

func (mockProvider) Settings(cfg *config.Config) Settings {
	m := cfg.IOCTracker.Providers.Mock
	return Settings{Enabled: m.Enabled && m.Endpoint != "", DailyCap: m.DailyCap, PerMinute: m.PerMinute}
}

func (mockProvider) Lookup(ctx context.Context, c *Call, ioc IOC) (Result, error) {
	u, err := url.Parse(c.Cfg.IOCTracker.Providers.Mock.Endpoint)
	if err != nil {
		return Result{}, err
	}
	q := u.Query()
	q.Set("q", ioc.Value)
	q.Set("type", ioc.Type)
	u.RawQuery = q.Encode()
	resp, err := c.HTTP.Do(ctx, egress.Request{URL: u.String(), Accept: []string{"application/json"}})
	if err != nil {
		return Result{}, err
	}
	var out struct {
		Verdict string   `json:"verdict"`
		Score   *float64 `json:"score"`
		Tags    []string `json:"tags"`
		Related []string `json:"related"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil {
		return Result{}, &mockError{msg: "unexpected answer: " + string(resp.Body[:min(len(resp.Body), 120)])}
	}
	return Result{Verdict: out.Verdict, Score: out.Score, Tags: out.Tags, Related: out.Related,
		Link: "https://mock.test/ioc/" + url.PathEscape(ioc.Value), Raw: json.RawMessage(resp.Body)}, nil
}

// mockError is an error from a lazily written client: its text quotes what the
// server sent. The scheduler must not store it.
type mockError struct{ msg string }

func (e *mockError) Error() string { return e.msg }
