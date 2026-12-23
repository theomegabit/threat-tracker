//go:build e2e

package integrations

import (
	"context"
	"encoding/json"
	"net/url"

	"github.com/theomegabit/threat-tracker/internal/egress"
)

// mockRunner is the end-to-end suite's integration: one GET to the fixture
// endpoint per candidate (the query is the CVE ID or the URL), each counted
// against the daily cap first. It is compiled only with the e2e build tag.
type mockRunner struct{}

// mockError is an error from a lazily written client: its text quotes what the
// server sent. The framework must not store it.
type mockError struct{ msg string }

func (e *mockError) Error() string { return e.msg }

func (mockRunner) request(ctx context.Context, c *Call, query string, test bool) error {
	base := c.Cfg.Integrations.Mock.Endpoint
	u, err := url.Parse(base)
	if err != nil {
		return err
	}
	q := u.Query()
	q.Set("q", query)
	if test {
		q.Set("test", "1")
	}
	u.RawQuery = q.Encode()
	resp, err := c.HTTP.Do(ctx, egress.Request{URL: u.String(), Accept: []string{"application/json"}})
	if err != nil {
		return err
	}
	var out struct {
		OK bool `json:"ok"`
	}
	if err := json.Unmarshal(resp.Body, &out); err != nil || !out.OK {
		return &mockError{msg: "unexpected answer: " + string(resp.Body[:min(len(resp.Body), 120)])}
	}
	return nil
}

func (m mockRunner) Run(ctx context.Context, c *Call) error {
	cands, err := c.Candidates(ctx, 50)
	if err != nil {
		return err
	}
	for _, cand := range cands {
		if !c.Reserve(ctx) {
			return nil // off, or the day's allowance is used up
		}
		if err := m.request(ctx, c, cand.Query, false); err != nil {
			return err
		}
	}
	return nil
}

func (m mockRunner) Test(ctx context.Context, c *Call) error {
	return m.request(ctx, c, "test", true)
}
