// Package secrets holds the container side of startup secret delivery (design
// §4.7): waiting for the files the unlock step pushes into /run/secrets, and
// resolving file:// references from them.
//
// A service never reads a secret more than once. It waits until its files are
// present, loads them into memory and keeps them there, so it keeps working
// after the files are gone. Until they arrive it is "locked": it logs one line
// and polls instead of crash-looping.
package secrets

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path"
	"regexp"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// Root is the directory file:// references resolve under. It is a variable so
// a test can point it at a scratch directory.
var Root = "/run/secrets"

// pollEvery is how often a locked service looks for its files.
const pollEvery = time.Second

const filePrefix = "file://"

// nameRe is the shape of a file:// reference's file name: one path element.
var nameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// MaxSize bounds how much of a secret file is read. Real secrets are a few
// hundred bytes; a larger file is a mistake or an attempt to exhaust memory.
const MaxSize = 64 << 10

// Read returns the content of the secret file at p with trailing newlines
// removed. It opens p without following a symlink and without blocking (a FIFO
// would otherwise hang the open until a writer appears), requires the opened
// descriptor to be a regular file that is not readable by group or others, and
// reads at most MaxSize bytes. Errors name the path only; they never include
// file content.
func Read(p string) (string, error) {
	// #nosec G304 G703 -- callers pass a path confined to the secrets directory or named by the operator's environment
	f, err := os.OpenFile(p, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return "", fmt.Errorf("open %s: %w", p, pathErr(err))
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		return "", fmt.Errorf("stat %s: %w", p, pathErr(err))
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("%s is not a regular file", p)
	}
	if perm := info.Mode().Perm(); perm&0o077 != 0 {
		return "", fmt.Errorf("%s is readable by group or others (mode %04o); use 0600 or 0400", p, perm)
	}
	if info.Size() > MaxSize {
		return "", fmt.Errorf("%s is larger than %d bytes", p, MaxSize)
	}
	raw, err := io.ReadAll(io.LimitReader(f, MaxSize+1))
	if err != nil {
		return "", fmt.Errorf("read %s: %w", p, pathErr(err))
	}
	if len(raw) > MaxSize {
		return "", fmt.Errorf("%s is larger than %d bytes", p, MaxSize)
	}
	value := strings.TrimRight(string(raw), "\r\n")
	if value == "" {
		return "", fmt.Errorf("%s is empty", p)
	}
	return value, nil
}

// pathErr strips the path an *os.PathError carries, since callers add it.
func pathErr(err error) error {
	var pe *os.PathError
	if errors.As(err, &pe) {
		return pe.Err
	}
	return err
}

// Missing returns the paths that are not yet non-empty regular files. A file
// being written by the unlock step may be visible but empty for an instant, so
// empty counts as missing.
func Missing(paths ...string) []string {
	var missing []string
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
			missing = append(missing, p)
		}
	}
	return missing
}

// WaitUnlocked returns once every path is present. When something is missing
// at the first check it logs one line that names `make unlock`, then polls
// until the files arrive or ctx ends. wasLocked reports whether it had to wait.
func WaitUnlocked(ctx context.Context, logger *slog.Logger, service string, paths ...string) (wasLocked bool, err error) {
	if len(Missing(paths...)) == 0 {
		return false, nil
	}
	logger.Warn(service+" is locked: its secret files are not present; run `make unlock` on the host", "files", len(Missing(paths...)))
	ticker := time.NewTicker(pollEvery)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return true, ctx.Err()
		case <-ticker.C:
			if len(Missing(paths...)) == 0 {
				return true, nil
			}
		}
	}
}

// Consume deletes the delivered files under Root once they are loaded into
// memory, so the container's RAM volume holds nothing a later reader could take.
// A path outside Root is left alone, and a failed delete is not an error: the
// value is already in memory and a restart empties the volume anyway.
func Consume(paths ...string) {
	for _, p := range paths {
		if path.Dir(path.Clean(p)) == Root {
			_ = os.Remove(p)
		}
	}
}

// FilePath maps a file:///run/secrets/<name> reference to its path. ok is
// false when ref is not a file:// reference at all; err is set when it is one
// but does not name a single file directly under Root.
func FilePath(ref config.SecretRef) (p string, ok bool, err error) {
	s := string(ref)
	if !strings.HasPrefix(s, filePrefix) {
		return "", false, nil
	}
	p = path.Clean(strings.TrimPrefix(s, filePrefix))
	if path.Dir(p) != Root || !nameRe.MatchString(path.Base(p)) {
		return "", true, fmt.Errorf("file reference must name one file directly under %s", Root)
	}
	return p, true, nil
}

// KeychainPath maps a keychain://<service>/<item> reference to the file
// `make unlock` delivers its value in: /run/secrets/keychain.<item>. The worker
// cannot reach the Keychain, which lives on the host (design §4.7). ok is false
// when ref is not a keychain:// reference at all; err is set when it is one but
// is malformed.
func KeychainPath(ref config.SecretRef) (p string, ok bool, err error) {
	_, item, ok, err := config.KeychainItem(ref)
	if !ok || err != nil {
		return "", ok, err
	}
	return path.Join(Root, config.KeychainFilePrefix+item), true, nil
}

// deliveredPath maps a file:// or keychain:// reference to the file unlock
// delivers it in.
func deliveredPath(ref config.SecretRef) (p string, ok bool, err error) {
	if p, ok, err = FilePath(ref); ok {
		return p, ok, err
	}
	return KeychainPath(ref)
}

// Store holds resolved secrets in memory: file:// and keychain:// values, which
// are read when the worker is unlocked, and sealed:v1: values, which are opened
// again whenever the config changes.
type Store struct {
	mu     sync.RWMutex
	values map[config.SecretRef]string
	sealed map[config.SecretRef]string
}

// Load reads every file:// and keychain:// reference in refs from the files
// unlock delivered. A reference that cannot be read is returned in failed; its
// value is never part of an error or a log.
func (s *Store) Load(refs []config.SecretRef) (loaded int, failed []config.SecretRef) {
	values := make(map[config.SecretRef]string, len(refs))
	for _, ref := range refs {
		p, ok, err := deliveredPath(ref)
		if !ok {
			continue
		}
		if _, reserved := config.ReservedFileSecret(ref); err != nil || reserved {
			failed = append(failed, ref)
			continue
		}
		value, readErr := Read(p)
		if readErr != nil {
			failed = append(failed, ref)
			continue
		}
		values[ref] = value
	}
	s.mu.Lock()
	s.values = values
	s.mu.Unlock()
	return len(values), failed
}

// ResolveSealed opens every sealed:v1: reference in uses with the worker's
// private key and replaces the sealed values held so far. A value that cannot be
// opened is reported by its config path, never by its ciphertext, and the
// previous plaintext for it is dropped. With no key nothing can be opened.
func (s *Store) ResolveSealed(uses []config.RefUse, priv *Key) (opened int, failed []string) {
	values := make(map[config.SecretRef]string)
	var pub *Key
	if priv != nil {
		pub, _ = PublicFrom(priv)
	}
	for _, use := range uses {
		if !IsSealed(string(use.Ref)) {
			continue
		}
		if _, done := values[use.Ref]; done {
			continue
		}
		if pub == nil {
			failed = append(failed, use.Path)
			continue
		}
		plain, err := Open(pub, priv, string(use.Ref))
		if err != nil {
			failed = append(failed, use.Path)
			continue
		}
		values[use.Ref] = string(plain)
		clear(plain)
	}
	s.mu.Lock()
	s.sealed = values
	s.mu.Unlock()
	return len(values), failed
}

// Get returns the value loaded for ref.
func (s *Store) Get(ref config.SecretRef) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if v, ok := s.values[ref]; ok {
		return v, true
	}
	v, ok := s.sealed[ref]
	return v, ok
}

// FilePaths returns the paths of the files unlock delivers for the valid
// file:// and keychain:// references in cfg, in document order and without
// duplicates. cfg may be nil.
func FilePaths(cfg *config.Config) []string {
	if cfg == nil {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, use := range config.Refs(cfg) {
		if p, ok, err := deliveredPath(use.Ref); ok && err == nil && !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	return out
}

// References returns the secret references of cfg. cfg may be nil.
func References(cfg *config.Config) []config.SecretRef {
	if cfg == nil {
		return nil
	}
	var out []config.SecretRef
	for _, use := range config.Refs(cfg) {
		out = append(out, use.Ref)
	}
	return out
}
