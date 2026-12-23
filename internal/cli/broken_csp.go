//go:build !brokensrc

package cli

import "net/http"

// dropCSPIfBroken is the identity in a real build: the Content-Security-Policy
// header is always sent. Only the brokensrc build (broken_csp_brokensrc.go) can
// remove it, for the security suite's negative proof.
func dropCSPIfBroken(next http.Handler) http.Handler { return next }
