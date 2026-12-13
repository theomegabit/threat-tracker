package secrets

import (
	"errors"
	"fmt"
	"os"

	"github.com/theomegabit/threat-tracker/internal/config"
)

// Invariant for everything in this file and keystore.go: a key is never deleted
// or replaced until the config state that needs the *other* key is known to be
// durable. A config save that went through but is not known to be on disk (a
// config.DurabilityError) may be undone by a crash, so the old and the new key
// both stay until a later fsync of the config (config.SyncFile) succeeds.

// pubPath is where the config keeps the sealing public key.
const pubPath = "secrets.sealing_public_key"

// loadConfig reads and validates the config file.
func loadConfig(path string) (raw []byte, cfg *config.Config, err error) {
	raw, err = os.ReadFile(path) // #nosec G304 G703 -- the operator names the config file
	if err != nil {
		return nil, nil, config.ExplainReadError(path, err)
	}
	cfg, issues := config.CheckRaw(raw)
	if cfg == nil || config.HasErrors(issues) {
		return nil, nil, fmt.Errorf("%s is not a valid configuration (run `make config-validate`)", path)
	}
	return raw, cfg, nil
}

// configPublicKey returns the sealing public key the config holds. A missing
// value, or the placeholder in the example config, is "not set" (nil).
func configPublicKey(cfg *config.Config) *Key {
	pub, err := ParsePublicKey(cfg.Secrets.SealingPublicKey)
	if err != nil {
		return nil
	}
	return pub
}

// sealedUses lists the config fields that hold a sealed value.
func sealedUses(cfg *config.Config) []config.RefUse {
	var out []config.RefUse
	for _, use := range config.Refs(cfg) {
		if IsSealed(string(use.Ref)) {
			out = append(out, use)
		}
	}
	return out
}

// settle finishes or abandons a rotation that was interrupted between saving
// the config and making the new key current: the staged key is the right one
// exactly when its public key is the one the config now names.
//
// It fails closed. A staged key that cannot be read, parsed or trusted (wrong
// mode, damaged, not a regular file) is kept and reported, because it may be
// the only copy of the key the config now needs. A staged key is removed only
// when it parses, provably is not the config's key, and the current key is.
//
// Whichever way it settles, it first makes the config file and its directory
// durable again (the save that wrote it may have failed exactly there), and
// keeps both keys when that fails.
func settle(keys *Keys, pub *Key, configPath string) error {
	staged, ok, err := keys.Staged()
	if !ok && err == nil {
		return nil
	}
	if errors.Is(err, errStoreAccess) {
		return err
	}
	if err != nil {
		return fmt.Errorf("%s in %s was left by an interrupted rotation but cannot be used (%w); it was kept. Inspect it (holding one base64 key), fix it, and run this again; delete it only after confirming the current key matches secrets.sealing_public_key", KeyFile+nextSuffix, keys.Where(), err)
	}
	defer Wipe(staged)
	if sp, perr := PublicFrom(staged); perr == nil && pub != nil && SamePublic(sp, pub) {
		if err := syncConfig(configPath); err != nil {
			return err
		}
		if syncErr, err := keys.Promote(); err != nil || syncErr != nil {
			return errors.Join(err, syncErr)
		}
		return nil
	}
	// Not the config's key: abandon it only if the current key is.
	current, lerr := keys.Load()
	if lerr == nil {
		defer Wipe(current)
		if cp, perr := PublicFrom(current); perr == nil && pub != nil && SamePublic(cp, pub) {
			if err := syncConfig(configPath); err != nil {
				return err
			}
			return keys.removeStaged()
		}
	}
	return fmt.Errorf("%s in %s is not the config's secrets.sealing_public_key key, and the current key could not be shown to be; both were kept. Restore the key that matches the config before anything else", KeyFile+nextSuffix, keys.Where())
}

// syncConfig makes the config on disk durable before a key is promoted or
// dropped on the strength of what it says. On failure both keys are kept.
func syncConfig(configPath string) error {
	if err := config.SyncFile(configPath); err != nil {
		return fmt.Errorf("the configuration could not be confirmed on disk (%w); %s and the current key were both kept. Fix the disk problem, then run `make init` again", err, KeyFile+nextSuffix)
	}
	return nil
}

// SettleRotation finishes or abandons an interrupted rotation (see settle) and
// does nothing else: it never creates a key. `make init` runs it before it
// compares imported files with the Keychain, so a retained old key file cannot
// block the recovery. The caller must hold Lock.
func SettleRotation(keys *Keys, configPath string) error {
	_, cfg, err := loadConfig(configPath)
	if err != nil {
		return err
	}
	return settle(keys, configPublicKey(cfg), configPath)
}

// EnsureKey creates the worker's keypair when there is none, and records the
// public key in the config. It keeps an existing key. created is true when it
// generated a new one. warning is set when the config was saved but a follow-up
// step (pruning its history) failed: the key and the config agree, so the
// operation succeeded. The caller must hold Lock.
func EnsureKey(keys *Keys, configPath string) (created bool, warning, err error) {
	raw, cfg, err := loadConfig(configPath)
	if err != nil {
		return false, nil, err
	}
	pub := configPublicKey(cfg)
	if err := settle(keys, pub, configPath); err != nil {
		return false, nil, err
	}
	if keys.Exists() {
		priv, err := keys.Load()
		if err != nil {
			return false, nil, err
		}
		defer Wipe(priv)
		derived, err := PublicFrom(priv)
		if err != nil {
			return false, nil, err
		}
		switch {
		case pub == nil:
			warning, err = setPublicKey(configPath, raw, derived)
			return false, warning, err
		case !SamePublic(pub, derived):
			return false, nil, errors.New("secrets.sealing_public_key does not match the private key in the store; restore the right key, or fix the config (values sealed to the other key cannot be opened)")
		}
		return false, nil, nil
	}
	if pub != nil && len(sealedUses(cfg)) > 0 {
		return false, nil, errors.New("the config holds sealed values but the sealing private key is missing; restore it from a backup (a new key could not open them)")
	}
	newPub, newPriv, err := GenerateKeyPair()
	if err != nil {
		return false, nil, errors.New("could not generate a sealing key")
	}
	defer Wipe(newPriv)
	if err := keys.Create(newPriv); err != nil {
		return false, nil, err
	}
	if warning, err = setPublicKey(configPath, raw, newPub); err != nil {
		// A config that may already name this key keeps it: with the key gone
		// the config would name a key nobody holds.
		if !config.NotDurable(err) {
			keys.removeCurrent()
		}
		return false, nil, err
	}
	return true, warning, nil
}

// setPublicKey saves the config with pub as its sealing public key. A saved
// config whose history could not be pruned is a success with a warning.
func setPublicKey(configPath string, raw []byte, pub *Key) (warning, err error) {
	edited, err := config.SetValueCreating(raw, pubPath, FormatPublicKey(pub))
	if err != nil {
		return nil, err
	}
	w := &config.Writer{Path: configPath}
	_, err = w.Save(edited, config.Hash(raw))
	return splitSave(err)
}

// splitSave tells a save that failed (err) from one that went through with a
// maintenance problem afterwards (warning): the config file was replaced in the
// second case, so the caller carries on as if it had succeeded.
func splitSave(err error) (warning, failure error) {
	switch {
	case err == nil:
		return nil, nil
	case config.NotDurable(err):
		// The file was replaced but is not known to be on disk: a failure for
		// the caller, which must keep whatever it would need if the old file
		// came back (see Rotate).
		return nil, fmt.Errorf("the configuration was written but could not be confirmed on disk (%w)", err)
	case config.Committed(err):
		return err, nil
	default:
		return nil, saveError(err)
	}
}

// saveError keeps a validation failure's details, and nothing else.
func saveError(err error) error {
	var invalid *config.InvalidError
	if errors.As(err, &invalid) {
		return invalid
	}
	if errors.Is(err, config.ErrConflict) {
		return errors.New("the configuration changed while this ran (a paste in the UI, or another edit); nothing was changed; run it again")
	}
	return err
}

// Rotate replaces the sealing keypair: it opens every sealed value in the
// config with the current private key, seals it again to a new public key, and
// stores the new private key. It returns how many values it re-sealed, and a
// warning when the config was saved but its history could not be pruned.
// The caller must hold Lock, which keeps `secret init`, `secret rotate-key`,
// `make unlock` and `make init` from interleaving. Against a paste in the web
// UI the lock does nothing (the web container shares no lock with the host);
// what keeps the two apart is that `make rotate-key` stops web before it runs
// and starts it again afterwards (scripts/rotate-key.sh). The writer's base-hash
// check only catches an edit that lands before the save; it is not relied on.
// A direct writer on the host (an editor, `config set` run by hand, another
// tool) is not stopped by anything here: keeping those away while a rotation
// runs is the operator's responsibility.
//
// Two things must change together: the config (new public key and new
// ciphertexts, one atomic file) and the private key in the store. They cannot
// be changed in one step, so the order is chosen so that every failure leaves
// either the old key with the old ciphertexts or the new key with the new ones:
//
//  1. Everything is computed in memory first: a value that cannot be opened
//     with the old key stops the rotation before anything on disk changes.
//  2. The new private key is written and synced beside the old one (as a staged
//     file, with its directory entry synced); the current key is untouched. It
//     is durable before any ciphertext sealed to it can be.
//  3. The config is saved atomically (file and directory synced). This is the
//     commit point. If the save fails the staged key is removed: old key, old
//     ciphertexts. A save that went through and then failed only in pruning the
//     history is committed: the rotation carries on to step 4. A save that
//     went through but whose directory sync failed is committed yet not known
//     to be durable: the rotation stops there, leaving the staged key and the
//     current key alone, and the next settle finishes or abandons it.
//  4. The staged key replaces the current one in one rename, then the directory
//     is synced. If the rename fails the config is put back: old key, old
//     ciphertexts. If that put-back is not known to be durable either, both
//     keys and the staged file stay, and the next settle sorts it out.
//
// A crash between 3 and 4 leaves the new config and a staged key that matches
// it; the next `secret init` or `secret rotate-key` finishes the switch (settle),
// and unlock refuses to deliver a key while one is staged.
func Rotate(keys *Keys, configPath string) (resealed int, warning, err error) {
	_, cfg, err := loadConfig(configPath)
	if err != nil {
		return 0, nil, err
	}
	if err := settle(keys, configPublicKey(cfg), configPath); err != nil {
		return 0, nil, err
	}
	// Finishing an interrupted rotation changes the config's key: read the
	// config again, now that the key and the config agree.
	raw, cfg, err := loadConfig(configPath)
	if err != nil {
		return 0, nil, err
	}
	oldPub := configPublicKey(cfg)
	if oldPub == nil {
		return 0, nil, errors.New("the config has no secrets.sealing_public_key; run `make init` first")
	}
	oldPriv, err := keys.Load()
	if err != nil {
		return 0, nil, err
	}
	defer Wipe(oldPriv)
	derived, err := PublicFrom(oldPriv)
	if err != nil {
		return 0, nil, err
	}
	if !SamePublic(derived, oldPub) {
		return 0, nil, errors.New("secrets.sealing_public_key does not match the private key in the store; nothing was changed")
	}
	newPub, newPriv, err := GenerateKeyPair()
	if err != nil {
		return 0, nil, errors.New("could not generate a sealing key")
	}
	defer Wipe(newPriv)

	edited := raw
	uses := sealedUses(cfg)
	for _, use := range uses {
		plain, err := Open(oldPub, oldPriv, string(use.Ref))
		if err != nil {
			return 0, nil, fmt.Errorf("the value at %s cannot be opened with the current key; nothing was changed", use.Path)
		}
		ref, err := Seal(newPub, plain)
		clear(plain)
		if err != nil {
			return 0, nil, fmt.Errorf("the value at %s could not be sealed again; nothing was changed", use.Path)
		}
		if edited, err = config.SetValue(edited, use.Path, ref); err != nil {
			return 0, nil, fmt.Errorf("the value at %s could not be written; nothing was changed", use.Path)
		}
	}
	if edited, err = config.SetValue(edited, pubPath, FormatPublicKey(newPub)); err != nil {
		return 0, nil, err
	}

	if err := keys.Stage(newPriv); err != nil {
		return 0, nil, err
	}
	w := &config.Writer{Path: configPath}
	newHash, err := w.Save(edited, config.Hash(raw))
	if config.NotDurable(err) {
		// The new config is in place but may not survive a crash: the old one
		// could come back, and then only the old key opens it. Keep both keys
		// and the staged file as they are. If the new config did survive, the
		// next `make init` or `make rotate-key` promotes the staged key
		// (settle); if the old one came back, it drops the staged key.
		return 0, nil, fmt.Errorf("the new configuration was written but could not be confirmed on disk (%w); the new key stays staged and the current key is untouched. Fix the disk problem, then run `make init` to finish or abandon this rotation", err)
	}
	warning, err = splitSave(err)
	if err != nil {
		keys.Unstage()
		return 0, nil, err
	}
	promoteWarning, err := keys.Promote()
	if err != nil {
		_, rbErr := w.Save(raw, newHash)
		switch {
		case config.NotDurable(rbErr):
			// The old config is back but may not survive a crash: the new one
			// could return, and then only the staged key opens it. Keep both.
			return 0, nil, fmt.Errorf("%w; the old configuration was put back but could not be confirmed on disk (%v); the staged key and the current key were both kept. Fix the disk problem, then run `make init` to settle it", err, rbErr)
		case !config.Committed(rbErr):
			return 0, nil, fmt.Errorf("%w; the config could not be put back either: run `make rotate-key` again to finish", err)
		}
		keys.Unstage()
		return 0, nil, err
	}
	return len(uses), errors.Join(warning, promoteWarning), nil
}
