package secrets

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// StoreEnv names the directory the file provider keeps its secrets in.
const StoreEnv = "TT_SECRETS_STORE"

// DefaultStore is that directory when the variable is unset, relative to the
// directory the command runs in (the repository root, for `make`).
const DefaultStore = "secrets"

// nextSuffix marks a replacement key that rotate-key has staged but not yet
// made current.
const nextSuffix = ".next"

// errStoreAccess marks a failure to reach the key store at all (a locked or
// missing Keychain, say), as opposed to a key that is there but unusable.
var errStoreAccess = errors.New("the key store could not be read")

// durabilityError reports that a key was written but the write is not known to
// be durable yet (a directory sync failed). The key exists, so the operation
// that made it still owns it.
type durabilityError struct{ err error }

func (e durabilityError) Error() string { return e.err.Error() }
func (e durabilityError) Unwrap() error { return e.err }

// keyBackend is where one provider keeps the worker's private key: a file in the
// secrets directory, or an item in the macOS Keychain. name is KeyFile or
// KeyFile+nextSuffix. Every method that stores a key makes it durable before it
// returns, so the config is only ever committed after the key that opens it is.
type keyBackend interface {
	// where names the store for messages.
	where() string
	// read returns the stored key's text. It reports os.ErrNotExist when there is none.
	read(name string) (string, error)
	// exists reports whether name is stored; an error means "could not tell".
	exists(name string) (bool, error)
	// create stores priv under name and never replaces an existing one: it reports
	// os.ErrExist when name is already there.
	create(name string, priv *Key) error
	// remove deletes name; deleting what is not there is not an error.
	remove(name string) error
	// promote makes the staged key the current one. err is set only when nothing
	// changed. warning is set when the switch went through but is not known to be
	// durable, or the staged copy could not be removed afterwards.
	promote() (warning, err error)
}

// Keys is the one place the worker's private key is stored and loaded. Each
// provider keeps it in its own backend (design §4.7): the file backend serves
// both the `file` and the `sealed` choice, the Keychain backend serves
// `keychain`. 1Password says which card brings it.
//
// Where each step runs: the Keychain backend calls the `security` tool, so every
// operation here runs on the host (`make init`, `make rotate-key`), never in a
// container. Containers get the key only from `make unlock`.
type Keys struct {
	provider string
	b        keyBackend
	// staged is true once this Keys created the staged key, so only the
	// operation that made a staged key can remove it again on a failure.
	staged bool
}

// KeysFor returns the key store for a secrets configuration. dir is the file
// store directory ("" means $TT_SECRETS_STORE, then ./secrets); the Keychain
// backend ignores it.
func KeysFor(s config.Secrets, dir string) (*Keys, error) {
	switch s.Provider {
	case "file", "sealed":
		if dir == "" {
			dir = os.Getenv(StoreEnv)
		}
		if dir == "" {
			dir = DefaultStore
		}
		return &Keys{provider: s.Provider, b: fileBackend{dir: dir}}, nil
	case "keychain":
		b, err := newKeychainBackend(s.Keychain.ServicePrefix)
		if err != nil {
			return nil, err
		}
		return &Keys{provider: s.Provider, b: b}, nil
	case "onepassword":
		return nil, errors.New("storing the sealing key in 1Password is not implemented yet (card 3/6)")
	case "aws-sm":
		return nil, errors.New("AWS Secrets Manager is not supported; use keychain, onepassword, sealed or file")
	default:
		return nil, fmt.Errorf("unknown secrets.provider %q", s.Provider)
	}
}

// Where names the place the key is kept, for messages.
func (k *Keys) Where() string { return k.b.where() }

// Load returns the current private key.
func (k *Keys) Load() (*Key, error) { return k.load(KeyFile) }

func (k *Keys) load(name string) (*Key, error) {
	content, err := k.b.read(name)
	if err != nil {
		return nil, err
	}
	key, err := ParsePrivateKey(content)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return key, nil
}

// Exists reports whether a current private key is stored.
func (k *Keys) Exists() bool {
	ok, _ := k.b.exists(KeyFile)
	return ok
}

// Create stores priv as the current key. It never replaces an existing key.
func (k *Keys) Create(priv *Key) error { return k.b.create(KeyFile, priv) }

// Stage stores priv beside the current key, as the key a rotation is about to
// switch to. It refuses to touch a staged key that is already there: whoever
// left it (an interrupted rotation, another process) may be the only holder of
// the key the config now names. The key is durable before it returns, so the
// config is only ever committed after the key that opens it is.
func (k *Keys) Stage(priv *Key) error {
	if err := k.b.create(KeyFile+nextSuffix, priv); err != nil {
		var d durabilityError
		if errors.As(err, &d) {
			k.staged = true // written, only its durability is unknown
		}
		if errors.Is(err, os.ErrExist) {
			return fmt.Errorf("%s already exists in %s (an interrupted rotation, or another one running); run `make init` to settle it, and do not delete it by hand", KeyFile+nextSuffix, k.b.where())
		}
		return err
	}
	k.staged = true
	return nil
}

// Staged returns the staged key, if any. ok is false with a nil error only when
// there is definitely none.
func (k *Keys) Staged() (key *Key, ok bool, err error) {
	present, err := k.b.exists(KeyFile + nextSuffix)
	if err != nil {
		return nil, false, err
	}
	if !present {
		return nil, false, nil
	}
	key, err = k.load(KeyFile + nextSuffix)
	return key, err == nil, err
}

// Promote makes the staged key the current one. err is set only when the switch
// failed (nothing changed). warning is set when it went through but is not
// known to be durable yet.
func (k *Keys) Promote() (warning, err error) {
	if err := injectedPromoteFailure(); err != nil {
		return nil, fmt.Errorf("promote %s: %w", KeyFile+nextSuffix, err)
	}
	warning, err = k.b.promote()
	if err != nil {
		return nil, err
	}
	k.staged = false
	return warning, nil
}

// Unstage removes the staged key this Keys created, after a failed rotation. It
// never removes one it did not create.
func (k *Keys) Unstage() {
	if k.staged {
		_ = k.b.remove(KeyFile + nextSuffix)
		k.staged = false
	}
}

// removeStaged deletes a leftover staged key that settle has proved is not the
// config's key while the current key is. A failure is returned: unlock refuses
// while a staged key exists, so it must not pass silently.
func (k *Keys) removeStaged() error {
	if err := k.b.remove(KeyFile + nextSuffix); err != nil {
		return fmt.Errorf("remove the unused %s: %w", KeyFile+nextSuffix, err)
	}
	return nil
}

// removeCurrent deletes the current key, to undo a Create whose config save
// failed.
func (k *Keys) removeCurrent() { _ = k.b.remove(KeyFile) }

// fileBackend keeps keys as files in a directory (mode 0600, directory 0700).
type fileBackend struct{ dir string }

func (f fileBackend) where() string           { return f.dir }
func (f fileBackend) path(name string) string { return filepath.Join(f.dir, name) }

func (f fileBackend) read(name string) (string, error) { return Read(f.path(name)) }

func (f fileBackend) exists(name string) (bool, error) {
	_, err := os.Lstat(f.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return false, nil
	}
	return err == nil, err
}

func (f fileBackend) create(name string, priv *Key) error {
	if err := os.MkdirAll(f.dir, 0o700); err != nil {
		return fmt.Errorf("create %s: %w", f.dir, pathErr(err))
	}
	if err := writeKeyFile(f.path(name), priv); err != nil {
		return err
	}
	if err := syncDir(f.dir); err != nil {
		return durabilityError{err}
	}
	return nil
}

func (f fileBackend) remove(name string) error {
	if err := os.Remove(f.path(name)); err != nil && !os.IsNotExist(err) {
		return pathErr(err)
	}
	return syncDir(f.dir)
}

// promote makes the staged key the current one: one atomic rename, then the
// directory is synced so the switch survives a crash. err is set only when the
// rename failed (nothing changed). warning is set when the rename went through
// but the directory could not be synced: the key is current, but the switch is
// not known to be durable yet.
func (f fileBackend) promote() (warning, err error) {
	if err := os.Rename(f.path(KeyFile+nextSuffix), f.path(KeyFile)); err != nil {
		return nil, fmt.Errorf("promote %s: %w", KeyFile+nextSuffix, pathErr(err))
	}
	return syncDir(f.dir), nil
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
