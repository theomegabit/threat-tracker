package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
)

// KeychainScheme starts a macOS Keychain reference: keychain://<service>/<item>.
// The service is secrets.keychain.service_prefix and the item is the Keychain
// item's account name (design §4.7). It is a name, never a value.
const KeychainScheme = "keychain://"

// KeychainFilePrefix starts the name of the file `make unlock` delivers a
// Keychain value in, under /run/secrets: keychain.<item>. File references may
// not use it, so one name never means two things.
const KeychainFilePrefix = "keychain."

// MaxKeychainServiceLen and MaxKeychainItemLen bound the names. `security -i`
// reads each command into a fixed 4096-byte buffer, so a name must stay far
// below that (the whole command is also bounded where it is built).
const (
	MaxKeychainServiceLen = 64
	MaxKeychainItemLen    = 128
)

// keychainNameRe is the shape of a Keychain service: one path-safe word.
var keychainNameRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// keychainItemRe is the shape of an item: the same, in lower case only. An item
// is delivered as the file keychain.<item>, and macOS file systems are case
// insensitive, so Token and token would be one file; lower case only means two
// different items are never one file.
var keychainItemRe = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]*$`)

// ValidKeychainName reports whether s is acceptable as a Keychain service.
func ValidKeychainName(s string) bool {
	return len(s) <= MaxKeychainServiceLen && keychainNameRe.MatchString(s)
}

// ValidKeychainItem reports whether s is acceptable as a Keychain item name:
// letters (lower case), digits, dot, dash or underscore.
func ValidKeychainItem(s string) bool {
	return len(s) <= MaxKeychainItemLen && keychainItemRe.MatchString(s)
}

// HasKeychainFilePrefix reports whether a staged file name starts with the
// reserved keychain. prefix, in any letter case (macOS file systems are case
// insensitive, so Keychain.token is keychain.token).
func HasKeychainFilePrefix(name string) bool {
	return strings.HasPrefix(strings.ToLower(name), KeychainFilePrefix)
}

// IsKeychainRef reports whether ref is a keychain:// reference at all.
func IsKeychainRef(ref SecretRef) bool { return strings.HasPrefix(string(ref), KeychainScheme) }

// KeychainItem splits a keychain:// reference into its service and item. ok is
// false when ref is not a keychain:// reference; err says why a keychain://
// reference is malformed.
func KeychainItem(ref SecretRef) (service, item string, ok bool, err error) {
	rest, found := strings.CutPrefix(string(ref), KeychainScheme)
	if !found {
		return "", "", false, nil
	}
	service, item, hasItem := strings.Cut(rest, "/")
	if !hasItem || !ValidKeychainName(service) || !ValidKeychainItem(item) {
		return "", "", true, errors.New("a keychain reference looks like keychain://<service>/<item>, where the service is letters, digits, dot, dash or underscore, and the item is the same in lower case only")
	}
	return service, item, true, nil
}

// keychainRefIssue explains why a keychain:// reference cannot be used with the
// configured service name, or "" when it can. The reference must use the one
// configured service, and may not name a startup secret: those are for the
// services that own them (reservedFileSecrets, the same list file:// uses).
func keychainRefIssue(ref SecretRef, servicePrefix string) string {
	service, item, ok, err := KeychainItem(ref)
	switch {
	case !ok:
		return ""
	case err != nil:
		return err.Error()
	case service != servicePrefix:
		return fmt.Sprintf("a keychain reference must use the configured service %q (secrets.keychain.service_prefix), not %q", servicePrefix, service)
	case reservedFileSecrets[strings.ToLower(item)]:
		return fmt.Sprintf("keychain reference names %s, a startup secret that belongs to another service; use a different item name", item)
	}
	return ""
}
