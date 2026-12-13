package secrets

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/curve25519"
	"golang.org/x/crypto/nacl/box"
)

// SealedPrefix starts every sealed value: sealed:v1:<base64 std, padded>.
const SealedPrefix = "sealed:v1:" // #nosec G101 -- reference prefix, not a credential

// PublicKeyPrefix starts the public key stored in the config file.
const PublicKeyPrefix = "x25519:"

// KeyFile is the name of the worker's private key in the file store and in the
// worker's /run/secrets volume. No other service is ever given it.
const KeyFile = "worker_x25519.key"

// MaxSealedPlaintext bounds one sealed value. Real credentials are far
// smaller; a larger input is a mistake or an attempt to bloat the config.
const MaxSealedPlaintext = 4096

// ErrOpen is every failure to open a sealed value: a malformed value, a
// tampered one, and one sealed for another key all look the same. It never
// carries the ciphertext or any part of a plaintext.
var ErrOpen = errors.New("sealed value cannot be opened")

// Key is an X25519 key (public or private).
type Key = [32]byte

// IsSealed reports whether ref is a sealed:v1: value.
func IsSealed(ref string) bool { return strings.HasPrefix(ref, SealedPrefix) }

// GenerateKeyPair returns a new X25519 keypair from crypto/rand.
func GenerateKeyPair() (pub, priv *Key, err error) {
	return box.GenerateKey(rand.Reader)
}

// PublicFrom derives the public key of priv.
func PublicFrom(priv *Key) (*Key, error) {
	raw, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return nil, errors.New("invalid sealing private key")
	}
	var pub Key
	copy(pub[:], raw)
	return &pub, nil
}

// FormatPublicKey renders pub as it is stored in the config: x25519:<base64>.
func FormatPublicKey(pub *Key) string {
	return PublicKeyPrefix + base64.StdEncoding.EncodeToString(pub[:])
}

// ParsePublicKey reads the x25519:<base64> form.
func ParsePublicKey(s string) (*Key, error) {
	enc, ok := strings.CutPrefix(s, PublicKeyPrefix)
	if !ok {
		return nil, errors.New("sealing public key must look like x25519:<base64>")
	}
	return decodeKey(enc, "sealing public key")
}

// FormatPrivateKey renders priv as the content of the key file (base64 and a
// newline). The result is a secret: never log or print it.
func FormatPrivateKey(priv *Key) []byte {
	return []byte(base64.StdEncoding.EncodeToString(priv[:]) + "\n")
}

// ParsePrivateKey reads the content of a key file.
func ParsePrivateKey(content string) (*Key, error) {
	return decodeKey(strings.TrimSpace(content), "sealing private key")
}

func decodeKey(enc, what string) (*Key, error) {
	raw, err := base64.StdEncoding.DecodeString(enc)
	defer clear(raw) // also a partial or wrong-length decode
	if err != nil || len(raw) != 32 {
		return nil, fmt.Errorf("%s must be 32 bytes of standard base64", what)
	}
	var k Key
	copy(k[:], raw)
	return &k, nil
}

// Wipe zeroes a private key once it is no longer needed. It is best effort:
// the string the key file was read into, and any copy the garbage collector
// made while moving values, cannot be reached from Go and stay until reused.
func Wipe(k *Key) {
	if k != nil {
		*k = Key{}
	}
}

// SamePublic reports whether a and b are the same public key.
func SamePublic(a, b *Key) bool { return subtle.ConstantTimeCompare(a[:], b[:]) == 1 }

// Seal encrypts plaintext to pub with libsodium sealed-box semantics
// (crypto_box_seal: an ephemeral X25519 key, XSalsa20-Poly1305) and returns the
// sealed:v1: value. Only the holder of the matching private key can open it.
func Seal(pub *Key, plaintext []byte) (string, error) {
	if len(plaintext) == 0 {
		return "", errors.New("nothing to seal")
	}
	if len(plaintext) > MaxSealedPlaintext {
		return "", fmt.Errorf("value is larger than %d bytes", MaxSealedPlaintext)
	}
	sealed, err := box.SealAnonymous(nil, plaintext, pub, rand.Reader)
	if err != nil {
		return "", errors.New("sealing failed")
	}
	return SealedPrefix + base64.StdEncoding.EncodeToString(sealed), nil
}

// Open decrypts a sealed:v1: value. Every failure returns ErrOpen.
func Open(pub, priv *Key, ref string) ([]byte, error) {
	enc, ok := strings.CutPrefix(ref, SealedPrefix)
	if !ok {
		return nil, ErrOpen
	}
	sealed, err := base64.StdEncoding.DecodeString(enc)
	if err != nil {
		return nil, ErrOpen
	}
	plain, ok := box.OpenAnonymous(nil, sealed, pub, priv)
	if !ok {
		return nil, ErrOpen
	}
	return plain, nil
}
