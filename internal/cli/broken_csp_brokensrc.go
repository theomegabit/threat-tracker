//go:build brokensrc

package cli

import (
	"net/http"

	"github.com/theomegabit/threat-tracker/internal/sources"
)

// dropCSPIfBroken removes the Content-Security-Policy header when the fault
// "csp-none" is listed in TT_E2E_BREAK. It sits inside httpx.Harden, which sets
// the header first. Compiled only into the security suite's deliberately broken
// image, never into a real one.
func dropCSPIfBroken(next http.Handler) http.Handler {
	if !sources.Broken("csp-none") {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Del("Content-Security-Policy")
		next.ServeHTTP(w, r)
	})
}
