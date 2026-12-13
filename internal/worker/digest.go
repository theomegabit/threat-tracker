//go:build !e2e

package worker

import (
	"log/slog"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/secrets"
)

// logSealedDigests does nothing in a normal build: only the e2e build tag
// (digest_e2e.go) compiles in code that can log a digest of a secret.
func logSealedDigests(*slog.Logger, *secrets.Store, []config.RefUse) {}
