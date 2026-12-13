//go:build !e2e

package config

// injectedDirSyncFailure is nil in a normal build: only the e2e build tag
// (failpoint_e2e.go) compiles in code that can fail the directory sync.
func injectedDirSyncFailure() error { return nil }
