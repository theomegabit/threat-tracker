package secrets

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// StoreEnv names the directory the file provider keeps its secrets in.
const StoreEnv = "TT_SECRETS_STORE"

// DefaultStore is that directory when the variable is unset, relative to the
// directory the command runs in (the repository root, for `make`).
const DefaultStore = "secrets"

// nextSuffix marks a replacement key that rotate-key has staged but not yet
// made current.
const nextSuffix = ".next"

// Keys is the one place the worker's private key is stored and loaded. Each
// provider keeps it in its own backend (design §4.7); only the file backend
// exists so far, and it serves both the `file` and the `sealed` choice. The
// others say which card brings them.
type Keys struct {
	provider string
	dir      string
	// staged is true once this Keys created the staged key file, so only the
	// operation that made a staged key can remove it again on a failure.
	staged bool
}

// KeysFor returns the key store for a secrets.provider value. dir is the file
// store directory ("" means $TT_SECRETS_STORE, then ./secrets).
func KeysFor(provider, dir string) (*Keys, error) {
	switch provider {
	case "file", "sealed":
	case "onepassword":
		return nil, errors.New("storing the sealing key in 1Password is not implemented yet (card 3/6)")
	case "keychain":
		return nil, errors.New("storing the sealing key in the macOS Keychain is not implemented yet (card 4/6)")
	case "aws-sm":
		return nil, errors.New("storing the sealing key in AWS Secrets Manager is not implemented yet (card 5/6)")
	default:
		return nil, fmt.Errorf("unknown secrets.provider %q", provider)
	}
	if dir == "" {
		dir = os.Getenv(StoreEnv)
	}
	if dir == "" {
		dir = DefaultStore
	}
	return &Keys{provider: provider, dir: dir}, nil
}

func (k *Keys) path() string { return filepath.Join(k.dir, KeyFile) }

// Load returns the current private key.
func (k *Keys) Load() (*Key, error) { return loadKeyFile(k.path()) }

// Exists reports whether a current private key is stored.
func (k *Keys) Exists() bool {
	_, err := os.Lstat(k.path())
	return err == nil
}

// Create stores priv as the current key. It never replaces an existing key. The
// key and its directory entry are on disk before it returns.
func (k *Keys) Create(priv *Key) error {
	if err := os.MkdirAll(k.dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", k.dir, pathErr(err))
	}
	if err := writeKeyFile(k.path(), priv); err != nil {
		return err
	}
	return syncDir(k.dir)
}

// Stage stores priv beside the current key, as the key a rotation is about to
// switch to. It refuses to touch a staged key that is already there: whoever
// left it (an interrupted rotation, another process) may be the only holder of
// the key the config now names. The key and its directory entry are on disk
// before it returns, so the config is only ever committed after the key that
// opens it is durable.
func (k *Keys) Stage(priv *Key) error {
	if err := writeKeyFile(k.path()+nextSuffix, priv); err != nil {
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists in %s (an interrupted rotation, or another one running); run `make init` to settle it, and do not delete it by hand", KeyFile+nextSuffix, k.dir)
		}
		return err
	}
	k.staged = true
	return syncDir(k.dir)
}

// Staged returns the staged key, if any.
func (k *Keys) Staged() (key *Key, ok bool, err error) {
	if _, statErr := os.Lstat(k.path() + nextSuffix); errors.Is(statErr, os.ErrNotExist) {
		return nil, false, nil
	}
	key, err = loadKeyFile(k.path() + nextSuffix)
	return key, err == nil, err
}

// Promote makes the staged key the current one: one atomic rename, then the
// directory is synced so the switch survives a crash. err is set only when the
// rename failed (nothing changed). warning is set when the rename went through
// but the directory could not be synced: the key is current, but the switch is
// not known to be durable yet.
func (k *Keys) Promote() (warning, err error) {
	if err := injectedPromoteFailure(); err != nil {
		return nil, fmt.Errorf("promote %s: %w", KeyFile+nextSuffix, err)
	}
	if err := os.Rename(k.path()+nextSuffix, k.path()); err != nil {
		return nil, fmt.Errorf("promote %s: %w", KeyFile+nextSuffix, pathErr(err))
	}
	k.staged = false
	return syncDir(k.dir), nil
}

// Unstage removes the staged key this Keys created, after a failed rotation. It
// never removes one it did not create.
func (k *Keys) Unstage() {
	if k.staged {
		_ = os.Remove(k.path() + nextSuffix)
		k.staged = false
	}
}

// removeStaged deletes a leftover staged key that settle has proved is not the
// config's key while the current key is. A failure is returned: unlock refuses
// while a staged key exists, so it must not pass silently.
func (k *Keys) removeStaged() error {
	if err := os.Remove(k.path() + nextSuffix); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("remove the unused %s: %w", KeyFile+nextSuffix, pathErr(err))
	}
	return syncDir(k.dir)
}

// syncDir makes a create or rename in dir durable.
func syncDir(dir string) error {
	// #nosec G304 -- the operator's secrets store, opened only to fsync it
	d, err := os.Open(dir)
	if err != nil {
		return fmt.Errorf("sync %s: %w", dir, pathErr(err))
	}
	err = d.Sync()
	if cerr := d.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return fmt.Errorf("sync %s: %w", dir, pathErr(err))
	}
	return nil
}

func loadKeyFile(p string) (*Key, error) {
	content, err := Read(p)
	if err != nil {
		return nil, err
	}
	key, err := ParsePrivateKey(content)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", p, err)
	}
	return key, nil
}

// writeKeyFile creates p with mode 0600 and never follows or overwrites
// anything already there. The key is written and synced before the file is
// closed, and a failed write removes the partial file.
func writeKeyFile(p string, priv *Key) error {
	// #nosec G304 G302 -- p is the key file inside the operator's secrets store, created 0600
	f, err := os.OpenFile(p, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("create %s: %w", p, pathErr(err))
	}
	data := FormatPrivateKey(priv)
	_, werr := f.Write(data)
	clear(data)
	if werr == nil {
		werr = f.Sync()
	}
	if cerr := f.Close(); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = os.Remove(p)
		return fmt.Errorf("write %s: %w", p, pathErr(werr))
	}
	return nil
}
