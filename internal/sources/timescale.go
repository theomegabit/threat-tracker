//go:build !e2e

package sources

import "time"

// E2ETiming is the compressed clock of the end-to-end suite; a real build
// always runs in real time (scale 1, the default tick).
func E2ETiming() (scale float64, tick time.Duration) { return 1, 0 }
