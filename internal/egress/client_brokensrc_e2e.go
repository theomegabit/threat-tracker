//go:build brokensrc

package egress

import (
	"os"
	"strings"
)

// The sources suite's broken build (tag brokensrc) can also switch off the
// client's credential isolation on a redirect (TT_E2E_BREAK=redirect-creds), to
// prove the suite's redirect checks can fail. Never compiled into a real image.
func init() {
	for _, n := range strings.Split(os.Getenv("TT_E2E_BREAK"), ",") {
		switch strings.TrimSpace(n) {
		case "redirect-creds":
			checkOrigin = false
		case "host-order":
			foldFirst = true
		case "dest-canon":
			canonicalDestinations = false
		}
	}
}
