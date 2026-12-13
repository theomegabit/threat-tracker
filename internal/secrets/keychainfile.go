//go:build !e2e

package secrets

// testKeychainFile is "" in a normal build: the Keychain is always the user's
// default search list. Only the e2e build tag (keychainfile_e2e.go) compiles in
// code that reads TT_KEYCHAIN_FILE, so an inherited variable can never redirect
// where a production build keeps the sealing key.
func testKeychainFile() string { return "" }

// requireTestKeychain is a no-op in a normal build.
func requireTestKeychain() error { return nil }
