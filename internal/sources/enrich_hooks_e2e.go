//go:build e2e

package sources

import (
	"os"
	"strconv"
)

// enrichURL lets the end-to-end suite point an enrichment API (kind is "nvd",
// "epss" or "kev") at its fixture through TT_E2E_ENRICH_<KIND>_URL. This file is
// compiled only with the e2e build tag.
func enrichURL(kind, official string) string {
	name := map[string]string{"nvd": "TT_E2E_ENRICH_NVD_URL", "epss": "TT_E2E_ENRICH_EPSS_URL", "kev": "TT_E2E_ENRICH_KEV_URL"}[kind]
	if v := os.Getenv(name); name != "" && v != "" {
		return v
	}
	return official
}

// E2ERateScale reads TT_E2E_RATE_SCALE: the NVD rate-limit window (30 s) is
// divided by it, so the suite can watch "5 requests per 30 seconds" in seconds.
func E2ERateScale() float64 {
	v, err := strconv.ParseFloat(os.Getenv("TT_E2E_RATE_SCALE"), 64)
	if err != nil || v <= 1 {
		return 1
	}
	return v
}
