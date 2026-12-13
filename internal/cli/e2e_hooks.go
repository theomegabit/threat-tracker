//go:build !e2e

package cli

import "github.com/theomegabit/threat-tracker/internal/config"

// installE2EHooks does nothing in a normal build: only the e2e build tag
// (e2e_hooks_e2e.go) compiles in code that can end the process after a save.
func installE2EHooks(*config.Writer, string) {}
