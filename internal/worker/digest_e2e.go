//go:build e2e

package worker

import (
	"crypto/sha256"
	"encoding/hex"
	"log/slog"
	"os"

	"github.com/theomegabit/threat-tracker/internal/config"
	"github.com/theomegabit/threat-tracker/internal/secrets"
)

// digestEnv, when "1", makes the worker log a SHA-256 of each sealed and each
// keychain value it holds. It exists for the end-to-end suite, which proves the worker resolved
// the exact plaintext without ever printing it. This file is compiled only with
// the e2e build tag (the suite builds its image with it), so a normal or
// published binary has no code that can log a digest.
const digestEnv = "TT_E2E_LOG_SEALED_DIGESTS"

func logSealedDigests(logger *slog.Logger, store *secrets.Store, uses []config.RefUse) {
	if os.Getenv(digestEnv) != "1" {
		return
	}
	for _, use := range uses {
		plain, ok := store.Get(use.Ref)
		if !ok {
			continue
		}
		sum := sha256.Sum256([]byte(plain))
		switch {
		case secrets.IsSealed(string(use.Ref)):
			logger.Info("worker sealed value digest", "path", use.Path, "sha256", hex.EncodeToString(sum[:]))
		case config.IsKeychainRef(use.Ref):
			logger.Info("worker keychain value digest", "path", use.Path, "sha256", hex.EncodeToString(sum[:]))
		}
	}
}
