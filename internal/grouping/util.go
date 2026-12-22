package grouping

import (
	"strconv"
	"time"
)

func itoa(n int) string { return strconv.Itoa(n) }

// formatFloat writes a threshold the way Postgres reads a real.
func formatFloat(f float64) string { return strconv.FormatFloat(f, 'f', 4, 64) }

// interval writes d as a Postgres interval in whole seconds.
func interval(d time.Duration) string {
	return strconv.FormatInt(int64(d/time.Second), 10) + " seconds"
}
