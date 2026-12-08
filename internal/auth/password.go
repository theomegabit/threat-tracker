package auth

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"fmt"
	"strconv"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
)

// SecLists commit 2d5dc7504a40962c53f932a6d9d5ece4b213dfc6, file
// Passwords/Common-Credentials/10-million-password-list-top-1000000.txt.
// Upstream SHA256: 1843265e3860a97f417b2236dfa332a0d93b38efef0fee1a0a291fdba5458478.
// Bundle: lowercase, unique entries >=12 characters, 43,940 entries in original rank order.
// Derived SHA256: 54220d72e70b0a94d451f1c62db6f74806b5e46ae3c86c48d9be64563e4e5eb2 (43,940 entries).
// MIT notice: breached/LICENSE-SecLists. make breached-verify checks the bundle offline.
//
//go:embed breached/long-passwords.txt.gz
var breachedData []byte

func loadBreached() (map[string]struct{}, error) {
	r, err := gzip.NewReader(bytes.NewReader(breachedData))
	if err != nil {
		return nil, err
	}
	defer func() { _ = r.Close() }()
	set := make(map[string]struct{}, 43940)
	scan := bufio.NewScanner(r)
	for scan.Scan() {
		set[strings.ToLower(scan.Text())] = struct{}{}
	}
	return set, scan.Err()
}

func (s *Service) validPassword(p string) bool {
	_, breached := s.breached[strings.ToLower(p)]
	return utf8.ValidString(p) && utf8.RuneCountInString(p) >= s.policy.PasswordMinLength && len(p) <= 256 && !breached
}

func hashPassword(password string) string {
	salt := randomBytes(16)
	key := argon2.IDKey([]byte(password), salt, 3, 64*1024, 4, 32)
	return "$argon2id$v=19$m=65536,t=3,p=4$" + base64.RawStdEncoding.EncodeToString(salt) + "$" + base64.RawStdEncoding.EncodeToString(key)
}

func verifyPassword(password, phc string) bool {
	parts := strings.Split(phc, "$")
	if len(parts) != 6 || parts[0] != "" || parts[1] != "argon2id" || parts[2] != "v=19" {
		return false
	}
	parameters := strings.Split(parts[3], ",")
	if len(parameters) != 3 {
		return false
	}
	values := make([]uint64, 3)
	for i, prefix := range []string{"m=", "t=", "p="} {
		if !strings.HasPrefix(parameters[i], prefix) {
			return false
		}
		value := strings.TrimPrefix(parameters[i], prefix)
		if value == "" || strings.Trim(value, "0123456789") != "" {
			return false
		}
		bits := 32
		if i == 2 {
			bits = 8
		}
		n, err := strconv.ParseUint(value, 10, bits)
		if err != nil {
			return false
		}
		values[i] = n
	}
	// Persisted costs may increase, but corrupted or hostile PHC values must not
	// allocate unbounded memory or occupy hashing workers indefinitely. Cap each
	// hash at 128 MiB so two slots leave headroom in web's 512 MiB memory limit.
	if values[0] < 65536 || values[0] > 131072 || values[1] < 3 || values[1] > 10 || values[2] < 4 || values[2] > 16 {
		return false
	}
	salt, err := base64.RawStdEncoding.Strict().DecodeString(parts[4])
	if err != nil || len(salt) != 16 {
		return false
	}
	key, err := base64.RawStdEncoding.Strict().DecodeString(parts[5])
	if err != nil || len(key) != 32 {
		return false
	}
	memory, iterations, parallelism := values[0], values[1], values[2]
	actual := argon2.IDKey([]byte(password), salt, uint32(iterations), uint32(memory), uint8(parallelism), 32) // #nosec G115 -- bounded above to t<=10, m<=131072, p<=16.
	return subtle.ConstantTimeCompare(actual, key) == 1
}

func randomBytes(n int) []byte {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(fmt.Errorf("secure randomness unavailable: %w", err))
	}
	return b
}

func randomToken() string { return base64.RawURLEncoding.EncodeToString(randomBytes(32)) }

// Two jobs bound Argon2 memory to 128 MiB for new hashes and 256 MiB for
// persisted hashes at the accepted maximum. Queueing respects the request budget.
func (q *request) acquireHash() bool {
	select {
	case q.s.hashSlots <- struct{}{}:
		return true
	case <-q.r.Context().Done():
		q.w.Header().Set("Retry-After", "1")
		jsonError(q.w, 503, "busy")
		return false
	}
}
func (q *request) hash(password string) (string, bool) {
	if !q.acquireHash() {
		return "", false
	}
	defer func() { <-q.s.hashSlots }()
	return hashPassword(password), true
}
func (q *request) verify(password, phc string) (bool, bool) {
	if !q.acquireHash() {
		return false, false
	}
	defer func() { <-q.s.hashSlots }()
	return verifyPassword(password, phc), true
}
