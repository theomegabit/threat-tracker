//go:build e2e

package cli

import (
	"io"

	"github.com/theomegabit/threat-tracker/internal/egress"
	"github.com/theomegabit/threat-tracker/internal/extract"
	"github.com/theomegabit/threat-tracker/internal/integrations"
	"github.com/theomegabit/threat-tracker/internal/ioctrack"
	"github.com/theomegabit/threat-tracker/internal/llm"
	"github.com/theomegabit/threat-tracker/internal/sources"
)

// runE2ECommand hands the egress suite's probe and fixture commands to the
// egress package. Compiled only with the e2e build tag.
func runE2ECommand(args []string, stdout, stderr io.Writer) (int, bool) {
	if code, ok := sources.RunE2E(args, stdout, stderr); ok {
		return code, true
	}
	if code, ok := extract.RunE2E(args, stdout, stderr); ok {
		return code, true
	}
	if code, ok := integrations.RunE2E(args, stdout, stderr); ok {
		return code, true
	}
	if code, ok := integrations.RunDiscussionE2E(args, stdout, stderr); ok {
		return code, true
	}
	if code, ok := integrations.RunWebSearchE2E(args, stdout, stderr); ok {
		return code, true
	}
	if code, ok := ioctrack.RunProvidersE2E(args, stdout, stderr); ok {
		return code, true
	}
	if code, ok := llm.RunE2E(args, stdout, stderr); ok {
		return code, true
	}
	return egress.RunE2E(args, stdout, stderr)
}
