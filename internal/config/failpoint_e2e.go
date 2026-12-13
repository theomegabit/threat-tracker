//go:build e2e

package config

import (
	"errors"
	"os"
	"strconv"
	"sync/atomic"
)

// failDirSyncEnv, when a number N (1 or more), makes the sync of the config
// directory fail from the Nth call in the process onward ("1": every call), so
// the end-to-end suite can prove how callers treat a save that is committed but
// not known to be durable, including a second save (a rollback) after a first
// one that went through. Compiled only with the e2e build tag.
const failDirSyncEnv = "TT_E2E_FAIL_CONFIG_DIR_SYNC"

var dirSyncCalls atomic.Int64

func injectedDirSyncFailure() error {
	v := os.Getenv(failDirSyncEnv)
	if v == "" || v == "0" {
		return nil
	}
	from, err := strconv.ParseInt(v, 10, 64)
	if err != nil || from < 1 {
		from = 1
	}
	if dirSyncCalls.Add(1) >= from {
		return errors.New("injected directory sync failure")
	}
	return nil
}
