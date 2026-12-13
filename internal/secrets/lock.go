package secrets

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"time"
)

const (
	// LockFileEnv names the lock file, when it is not beside the staging directory.
	LockFileEnv = "TT_UNLOCK_LOCK_FILE"
	// LockTokenEnv carries the token scripts/init.sh read from the lock file
	// once it held the lock itself, so the CLI it starts does not wait on its
	// parent.
	LockTokenEnv = "TT_UNLOCK_LOCK_TOKEN" // #nosec G101 -- an environment variable name, not a credential
	// stageEnv names the staging directory, the same variable scripts/unlock.sh reads.
	stageEnv = "TT_SECRETS_STAGE"
	// lockTimeoutEnv bounds the wait, like scripts/unlock.sh (seconds).
	lockTimeoutEnv = "TT_UNLOCK_TIMEOUT"

	defaultStage   = "run/secrets"
	lockName       = ".unlock.lock"
	defaultTimeout = 180 * time.Second
)

// LockPath is the one lock file every key and config mutation takes:
// scripts/unlock.sh and scripts/init.sh hold it with flock for the whole run,
// and `secret init` and `secret rotate-key` take it the same way. It sits beside
// the staging directory, exactly where unlock.sh puts it.
func LockPath() string {
	if p := os.Getenv(LockFileEnv); p != "" {
		return p
	}
	stage := os.Getenv(stageEnv)
	if stage == "" {
		stage = defaultStage
	}
	return filepath.Join(filepath.Dir(stage), lockName)
}

// Lock takes the exclusive kernel lock (flock) on LockPath and returns the
// function that drops it. It waits up to $TT_UNLOCK_TIMEOUT seconds (default
// 180), saying once on out that it is waiting. The lock is released by the
// kernel whenever the process ends, however it ends, so a crash never leaves a
// stale lock. The file itself is never removed: removing it would let two
// processes lock two different files.
//
// A caller started by a script that already holds the lock (the script passes
// its token in TT_UNLOCK_LOCK_TOKEN) is let through without taking it again,
// but only while the file still carries that token and somebody does hold the
// lock, so a stale or invented token gets no free pass.
func Lock(out io.Writer, who string) (release func(), err error) {
	path := LockPath()
	if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
		return nil, fmt.Errorf("create %s: %w", filepath.Dir(path), pathErr(err))
	}
	// #nosec G304 G302 -- the lock file named by the operator's environment, created 0600
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot create the lock file %s: %w", path, pathErr(err))
	}
	timeout := defaultTimeout
	if s := os.Getenv(lockTimeoutEnv); s != "" {
		if n, perr := strconv.Atoi(s); perr == nil && n > 0 {
			timeout = time.Duration(n) * time.Second
		}
	}
	deadline := time.Now().Add(timeout)
	told := false
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB) // #nosec G115 -- a file descriptor fits an int
		if err == nil {
			return func() {
				_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) // #nosec G115 -- as above
				_ = f.Close()
			}, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) && !errors.Is(err, syscall.EINTR) {
			_ = f.Close()
			return nil, fmt.Errorf("cannot lock %s: %w", path, err)
		}
		if heldByParent(f) {
			_ = f.Close()
			return func() {}, nil
		}
		if !told {
			_, _ = fmt.Fprintf(out, "%s: another unlock or key change is running; waiting for it\n", who)
			told = true
		}
		if time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("gave up waiting for the process that holds %s", path)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// heldByParent reports whether the lock is held by the script that started this
// process: its token is in the environment and still written in the lock file.
func heldByParent(f *os.File) bool {
	token := os.Getenv(LockTokenEnv)
	if token == "" {
		return false
	}
	buf := make([]byte, 256)
	n, err := f.ReadAt(buf, 0)
	if err != nil && !errors.Is(err, io.EOF) {
		return false
	}
	return string(buf[:n]) == token
}
