//go:build e2e

package sources

import (
	"net/url"
	"os"
)

// e2eOfficial reads TT_E2E_OFFICIAL_NVD and TT_E2E_OFFICIAL_GITHUB (an origin
// such as http://nvd.test): the suite's stand-in for the real API hosts, which
// it cannot reach and which are https. This file is compiled only with the e2e
// build tag.
func e2eOfficial(kind string) (*url.URL, bool) {
	name := map[string]string{"nvd": "TT_E2E_OFFICIAL_NVD", "github": "TT_E2E_OFFICIAL_GITHUB"}[kind]
	v := os.Getenv(name)
	if name == "" || v == "" {
		return nil, false
	}
	u, err := url.Parse(v)
	if err != nil {
		return nil, false
	}
	return u, true
}
