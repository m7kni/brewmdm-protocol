// Package wirecrypto provides shared P-256 uncompressed public key parsing and
// low-S IEEE P1363 SHA-256 ECDSA verification helpers. Callers supply their own
// byte-length limits and map sentinel errors to their own protocol contracts.
package wirecrypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"errors"
	"math/big"

	"github.com/m7kni/brewmdm-protocol/go/internal/wirecodec"
)

const p256SignatureBytes uint64 = 64

var (
	// ErrInvalidEncoding reports malformed base64url, unexpected byte lengths,
	// or invalid uncompressed P-256 public key bytes.
	ErrInvalidEncoding = errors.New("invalid wirecrypto encoding")
	// ErrInvalidSignatureScalar reports an IEEE P1363 signature whose r or s
	// scalar is out of [1, N-1] or whose s exceeds N/2 (high-S).
	ErrInvalidSignatureScalar = errors.New("invalid wirecrypto signature scalar")
)

// ParseP256PublicKey validates and parses raw uncompressed P-256 public key bytes.
func ParseP256PublicKey(raw []byte) (*ecdsa.PublicKey, error) {
	if len(raw) == 0 || raw[0] != 4 {
		return nil, ErrInvalidEncoding
	}
	key, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), raw)
	if err != nil {
		return nil, ErrInvalidEncoding
	}
	return key, nil
}

// DecodeP256PublicKey decodes a canonical unpadded base64url P-256 public key
// of expectedBytes bytes and returns both the parsed key and raw key bytes.
func DecodeP256PublicKey(encoded string, expectedBytes uint64) (*ecdsa.PublicKey, []byte, error) {
	raw, err := wirecodec.DecodeBase64URLFixed(encoded, expectedBytes)
	if err != nil {
		return nil, nil, ErrInvalidEncoding
	}
	key, err := ParseP256PublicKey(raw)
	if err != nil {
		return nil, nil, err
	}
	return key, raw, nil
}

// ParseP1363LowSSignature validates a raw 64-byte IEEE P1363 P-256 signature,
// enforcing 1 <= r < N and 1 <= s <= N/2.
func ParseP1363LowSSignature(raw []byte, expectedBytes uint64) (*big.Int, *big.Int, error) {
	if expectedBytes != p256SignatureBytes || uint64(len(raw)) != expectedBytes {
		return nil, nil, ErrInvalidEncoding
	}
	half := len(raw) / 2
	r := new(big.Int).SetBytes(raw[:half])
	s := new(big.Int).SetBytes(raw[half:])
	order := elliptic.P256().Params().N
	lowSMaximum := new(big.Int).Rsh(new(big.Int).Set(order), 1)
	if r.Sign() <= 0 || r.Cmp(order) >= 0 || s.Sign() <= 0 || s.Cmp(order) >= 0 || s.Cmp(lowSMaximum) > 0 {
		return nil, nil, ErrInvalidSignatureScalar
	}
	return r, s, nil
}

// DecodeP1363LowSSignature decodes a canonical unpadded base64url IEEE P1363
// P-256 low-S signature of expectedBytes bytes.
func DecodeP1363LowSSignature(encoded string, expectedBytes uint64) (*big.Int, *big.Int, []byte, error) {
	raw, err := wirecodec.DecodeBase64URLFixed(encoded, expectedBytes)
	if err != nil {
		return nil, nil, nil, ErrInvalidEncoding
	}
	r, s, err := ParseP1363LowSSignature(raw, expectedBytes)
	if err != nil {
		return nil, nil, nil, err
	}
	return r, s, raw, nil
}

// VerifyP256SHA256 verifies a canonical base64url low-S IEEE P1363 ECDSA
// SHA-256 signature against a canonical base64url uncompressed P-256 public key.
func VerifyP256SHA256(publicKeyEncoded string, publicKeyBytes uint64, signatureEncoded string, signatureBytes uint64, message []byte) (bool, error) {
	key, _, err := DecodeP256PublicKey(publicKeyEncoded, publicKeyBytes)
	if err != nil {
		return false, err
	}
	r, s, _, err := DecodeP1363LowSSignature(signatureEncoded, signatureBytes)
	if err != nil {
		return false, err
	}
	digest := sha256.Sum256(message)
	return ecdsa.Verify(key, digest[:], r, s), nil
}
