//go:build !e2e

package sources

import "net/url"

// e2eOfficial lets the end-to-end suite name a fixture as an official origin.
// A real build has no such override.
func e2eOfficial(string) (*url.URL, bool) { return nil, false }
