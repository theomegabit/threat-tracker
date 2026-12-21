//go:build brokenext

package extract

import (
	"os"
	"strings"
)

// broken reports whether the named fault is listed in TT_E2E_BREAK
// (comma-separated). This file exists only for the end-to-end suite's negative
// proofs and is never compiled into a real image.
func broken(name string) bool {
	for _, n := range strings.Split(os.Getenv("TT_E2E_BREAK"), ",") {
		if strings.TrimSpace(n) == name {
			return true
		}
	}
	return false
}
