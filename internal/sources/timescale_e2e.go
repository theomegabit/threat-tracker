//go:build e2e

package sources

import (
	"os"
	"strconv"
	"time"
)

// E2ETiming reads TT_E2E_TIME_SCALE: every source interval is divided by it, so
// the suite can watch a one-minute interval, backoff and jitter play out in a
// second or two. The scheduler then checks for due sources every 100 ms. This
// file is compiled only with the e2e build tag.
func E2ETiming() (scale float64, tick time.Duration) {
	v, err := strconv.ParseFloat(os.Getenv("TT_E2E_TIME_SCALE"), 64)
	if err != nil || v <= 1 {
		return 1, 0
	}
	return v, 100 * time.Millisecond
}
