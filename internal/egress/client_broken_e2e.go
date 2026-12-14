//go:build brokenclient

package egress

// This file exists only for the egress end-to-end suite's negative proofs: a
// client with the caller-side limits removed, which each of those checks must
// notice. It is never compiled into a real image.
func init() {
	maxBody = 1 << 40
	maxRedirects = 1000
	checkContentType = false
	checkEncoding = false
	timeout = 0
}
