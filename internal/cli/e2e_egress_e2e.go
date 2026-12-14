//go:build e2e

package cli

import (
	"io"

	"github.com/theomegabit/threat-tracker/internal/egress"
)

// runE2ECommand hands the egress suite's probe and fixture commands to the
// egress package. Compiled only with the e2e build tag.
func runE2ECommand(args []string, stdout, stderr io.Writer) (int, bool) {
	return egress.RunE2E(args, stdout, stderr)
}
