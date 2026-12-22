package extract

import (
	"crypto/sha256"
	"math/big"

	"golang.org/x/crypto/sha3"
)

const b58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"

// validBase58Check checks a Bitcoin legacy address: base58 decodes to 25 bytes
// (version, 20-byte hash, 4-byte double-SHA-256 checksum).
func validBase58Check(s string) bool {
	n := new(big.Int)
	for i := 0; i < len(s); i++ {
		idx := indexByte(b58, s[i])
		if idx < 0 {
			return false
		}
		n.Mul(n, big.NewInt(58))
		n.Add(n, big.NewInt(int64(idx)))
	}
	raw := n.Bytes()
	zeros := 0
	for zeros < len(s) && s[zeros] == '1' {
		zeros++
	}
	full := append(make([]byte, zeros), raw...)
	if len(full) != 25 {
		return false
	}
	h1 := sha256.Sum256(full[:21])
	h2 := sha256.Sum256(h1[:])
	return string(h2[:4]) == string(full[21:])
}

func indexByte(s string, c byte) int {
	for i := 0; i < len(s); i++ {
		if s[i] == c {
			return i
		}
	}
	return -1
}

const bech32Charset = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"

func bech32Polymod(values []int) uint32 {
	gen := [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
	chk := uint32(1)
	for _, v := range values {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v&31) // #nosec G115 -- v is a 5-bit value
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

// validBech32 checks a lower-case Bitcoin bech32 or bech32m address ("bc1...").
func validBech32(s string) bool {
	sep := -1
	for i := len(s) - 1; i >= 0; i-- {
		if s[i] == '1' {
			sep = i
			break
		}
	}
	if sep < 1 || len(s)-sep-1 < 6 {
		return false
	}
	hrp, data := s[:sep], s[sep+1:]
	values := make([]int, 0, len(hrp)*2+1+len(data))
	for i := 0; i < len(hrp); i++ {
		values = append(values, int(hrp[i]>>5))
	}
	values = append(values, 0)
	for i := 0; i < len(hrp); i++ {
		values = append(values, int(hrp[i]&31))
	}
	for i := 0; i < len(data); i++ {
		idx := indexByte(bech32Charset, data[i])
		if idx < 0 {
			return false
		}
		values = append(values, idx)
	}
	p := bech32Polymod(values)
	return p == 1 || p == 0x2bc830a3 // bech32, bech32m
}

// Monero addresses are base58 in 8-byte blocks (11 characters each); the last
// four bytes are the first four of the Keccak-256 of everything before them.
var xmrBlock = [...]int{0, -1, 1, 2, -1, 3, 4, 5, -1, 6, 7, 8}

func validMonero(s string) bool {
	var raw []byte
	for len(s) > 0 {
		n := min(len(s), 11)
		size := xmrBlock[n]
		if size < 0 {
			return false
		}
		v := new(big.Int)
		for i := 0; i < n; i++ {
			idx := indexByte(b58, s[i])
			if idx < 0 {
				return false
			}
			v.Mul(v, big.NewInt(58))
			v.Add(v, big.NewInt(int64(idx)))
		}
		b := v.Bytes()
		if len(b) > size {
			return false
		}
		raw = append(raw, make([]byte, size-len(b))...)
		raw = append(raw, b...)
		s = s[n:]
	}
	if len(raw) < 5 {
		return false
	}
	h := sha3.NewLegacyKeccak256()
	_, _ = h.Write(raw[:len(raw)-4])
	return string(h.Sum(nil)[:4]) == string(raw[len(raw)-4:])
}
