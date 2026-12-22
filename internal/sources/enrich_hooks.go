//go:build !e2e

package sources

// enrichURL is the address of an enrichment API. A real build always uses the
// official one; only the end-to-end build lets the suite name a fixture.
func enrichURL(_, official string) string { return official }

// E2ERateScale is the compressed rate-limit window of the end-to-end suite; a
// real build always keeps the real 30-second NVD window (scale 1).
func E2ERateScale() float64 { return 1 }
