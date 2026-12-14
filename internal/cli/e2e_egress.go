//go:build !e2e

package cli

import "io"

// runE2ECommand knows no extra commands in a normal build: the egress probe and
// fixture exist only with the e2e build tag (e2e_egress_e2e.go).
func runE2ECommand([]string, io.Writer, io.Writer) (int, bool) { return 0, false }
