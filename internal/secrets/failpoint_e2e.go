//go:build e2e

package secrets

import (
	"errors"
	"os"
)

// failPromoteEnv, when "1", makes the rename that promotes a staged key fail
// before anything changes, so the end-to-end suite can prove how a rotation
// recovers from it. Compiled only with the e2e build tag.
const failPromoteEnv = "TT_E2E_FAIL_KEY_PROMOTE"

func injectedPromoteFailure() error {
	if os.Getenv(failPromoteEnv) == "1" {
		return errors.New("injected promotion failure")
	}
	return nil
}

// failPromoteCleanupEnv, when "1", makes the Keychain promotion stop after it
// has made the new key current and before it deletes the staged copy, the state
// a crash between the two steps leaves (both items hold the new key).
const failPromoteCleanupEnv = "TT_E2E_FAIL_KEY_PROMOTE_CLEANUP"

func injectedPromoteCleanupFailure() error {
	if os.Getenv(failPromoteCleanupEnv) == "1" {
		return errors.New("injected failure between updating the current key and deleting the staged one")
	}
	return nil
}
