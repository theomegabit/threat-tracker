//go:build flakycheck

package main

import (
	"bytes"
	"errors"
	"sync/atomic"
)

// Test hook only: the first validation of a restrictive file (one that turns
// the allowlist on) fails as if the checker had crashed. Built by the egress
// end-to-end suite to prove a transient failure is retried. Never in a real image.
func init() {
	var failed atomic.Bool
	validateHook = func(raw []byte) error {
		if bytes.Contains(raw, []byte("enabled: true")) && failed.CompareAndSwap(false, true) {
			return errors.New("injected checker failure")
		}
		return nil
	}
}
