//go:build e2e

package cli

import (
	"os"
	"path/filepath"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// e2eExitMarker, a file beside the config, makes web end the process (exit 73)
// right after a config save and before anything else runs, so the end-to-end
// suite can prove what a crash at that point leaves behind. Compiled only with
// the e2e build tag.
const e2eExitMarker = ".e2e-exit-after-save"

func installE2EHooks(writer *config.Writer, configFile string) {
	marker := filepath.Join(filepath.Dir(configFile), e2eExitMarker)
	writer.OnSaved = func(string, config.Origin) {
		if _, err := os.Stat(marker); err == nil { // #nosec G703 -- a fixed name beside the operator's config
			os.Exit(73)
		}
	}
}
