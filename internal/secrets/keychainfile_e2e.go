//go:build e2e

package secrets

import (
	"errors"
	"fmt"
	"os"
)

// KeychainFileEnv names a keychain file to use instead of the default search
// list, so the end-to-end suite works in a throwaway keychain and never touches
// the user's. scripts/secrets-common.sh reads the same variable. Compiled only
// with the e2e build tag.
const KeychainFileEnv = "TT_KEYCHAIN_FILE"

func testKeychainFile() string { return os.Getenv(KeychainFileEnv) }

// requireTestKeychain makes an e2e build refuse the Keychain altogether unless
// a throwaway keychain file is named: a test build must never fall back to the
// user's default keychain, whatever else is broken.
func requireTestKeychain() error {
	if os.Getenv(KeychainFileEnv) == "" {
		return errors.New("an e2e build only uses the Keychain with " + KeychainFileEnv + " naming a throwaway keychain file; refusing the default keychain")
	}
	return nil
}

// E2EKeychainRoundTrip stores value as the item name in the service, reads it
// back and removes it, so the suite can prove the `security -i` quoting for any
// value (quotes, backslashes, spaces) and the refusal of control characters. The
// value comes back for comparison; an unsafe argument is refused before
// anything is written. Compiled only with the e2e build tag.
func E2EKeychainRoundTrip(service, name, value string, keep bool) (string, error) {
	k, err := newKeychainBackend(service)
	if err != nil {
		return "", err
	}
	if err := k.write(name, value, false); err != nil {
		return "", err
	}
	if !keep {
		defer func() { _ = k.remove(name) }()
	}
	got, err := k.read(name)
	if err != nil {
		return "", fmt.Errorf("read back: %w", err)
	}
	return got, nil
}

// E2EKeychainRemove deletes an item the round trip kept.
func E2EKeychainRemove(service, name string) error {
	k, err := newKeychainBackend(service)
	if err != nil {
		return err
	}
	return k.remove(name)
}
