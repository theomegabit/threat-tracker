//go:build killonce

package main

import (
	"os"
	"syscall"
)

// Test build only: the first run that sees a file turning the allowlist on
// kills itself (as if the checker had crashed or been OOM-killed); later runs
// behave normally. The marker is a file in the temporary directory. Built by
// the egress end-to-end suite to prove, with the real checker, that a failed
// check is retried. Never in a real image.
func init() {
	killHook = func(raw []byte) {
		if !containsEnabledTrue(raw) {
			return
		}
		marker := os.TempDir() + "/ttconfigcheck-killed"
		if _, err := os.Stat(marker); err == nil {
			return
		}
		if f, err := os.Create(marker); err == nil { // #nosec G304 -- fixed test marker
			_ = f.Close()
		}
		_ = syscall.Kill(os.Getpid(), syscall.SIGKILL)
	}
}

func containsEnabledTrue(raw []byte) bool {
	const want = "enabled: true"
	for i := 0; i+len(want) <= len(raw); i++ {
		if string(raw[i:i+len(want)]) == want {
			return true
		}
	}
	return false
}
