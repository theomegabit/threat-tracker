//go:build !e2e

package secrets

// injectedPromoteFailure is nil in a normal build: only the e2e build tag
// (failpoint_e2e.go) compiles in code that can fail the key promotion.
func injectedPromoteFailure() error { return nil }

// injectedPromoteCleanupFailure is nil in a normal build, like injectedPromoteFailure.
func injectedPromoteCleanupFailure() error { return nil }
