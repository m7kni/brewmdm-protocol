package wirecrypto

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"math/big"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/internal/wirecodec"
)

func signLowSP1363(t *testing.T, key *ecdsa.PrivateKey, message []byte) (string, []byte) {
	t.Helper()
	digest := sha256.Sum256(message)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("ecdsa.Sign: %v", err)
	}
	order := elliptic.P256().Params().N
	halfOrder := new(big.Int).Rsh(new(big.Int).Set(order), 1)
	if s.Cmp(halfOrder) > 0 {
		s = new(big.Int).Sub(order, s)
	}
	raw := make([]byte, 64)
	r.FillBytes(raw[:32])
	s.FillBytes(raw[32:])
	return wirecodec.EncodeBase64URL(raw), raw
}

func encodeUncompressedPublicKey(t *testing.T, pub *ecdsa.PublicKey) (string, []byte) {
	t.Helper()
	ecdhKey, err := pub.ECDH()
	if err != nil {
		t.Fatalf("pub.ECDH: %v", err)
	}
	raw := ecdhKey.Bytes()
	return wirecodec.EncodeBase64URL(raw), raw
}

func TestVerifyP256SHA256AndErrorDistinction(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	pubEncoded, pubRaw := encodeUncompressedPublicKey(t, &key.PublicKey)
	msg := []byte("brewmdm test message")
	sigEncoded, sigRaw := signLowSP1363(t, key, msg)

	ok, err := VerifyP256SHA256(pubEncoded, 65, sigEncoded, 64, msg)
	if err != nil || !ok {
		t.Fatalf("VerifyP256SHA256 = (%t, %v), want (true, nil)", ok, err)
	}

	ok, err = VerifyP256SHA256(pubEncoded, 65, sigEncoded, 64, []byte("other message"))
	if err != nil || ok {
		t.Fatalf("VerifyP256SHA256 wrong message = (%t, %v), want (false, nil)", ok, err)
	}

	// High-S signature must return ErrInvalidSignatureScalar.
	order := elliptic.P256().Params().N
	highSigRaw := append([]byte(nil), sigRaw...)
	s := new(big.Int).SetBytes(highSigRaw[32:])
	new(big.Int).Sub(order, s).FillBytes(highSigRaw[32:])
	highSigEncoded := wirecodec.EncodeBase64URL(highSigRaw)
	if _, err := VerifyP256SHA256(pubEncoded, 65, highSigEncoded, 64, msg); !errors.Is(err, ErrInvalidSignatureScalar) {
		t.Fatalf("high-S err = %v, want ErrInvalidSignatureScalar", err)
	}

	// Zero r, zero s, r >= N, s >= N must return ErrInvalidSignatureScalar.
	for _, mutate := range []func([]byte){
		func(b []byte) { clear(b[:32]) },
		func(b []byte) { clear(b[32:]) },
		func(b []byte) { order.FillBytes(b[:32]) },
		func(b []byte) { order.FillBytes(b[32:]) },
	} {
		bad := append([]byte(nil), sigRaw...)
		mutate(bad)
		if _, _, err := ParseP1363LowSSignature(bad, 64); !errors.Is(err, ErrInvalidSignatureScalar) {
			t.Fatalf("out-of-range scalar err = %v, want ErrInvalidSignatureScalar", err)
		}
	}

	// Invalid public key prefix or curve point must return ErrInvalidEncoding.
	badKey := append([]byte(nil), pubRaw...)
	badKey[0] = 2
	if _, err := ParseP256PublicKey(badKey); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("wrong key prefix err = %v, want ErrInvalidEncoding", err)
	}
	badCurve := make([]byte, 65)
	badCurve[0] = 4
	if _, err := ParseP256PublicKey(badCurve); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("off-curve key err = %v, want ErrInvalidEncoding", err)
	}
	if _, err := VerifyP256SHA256("not-valid!", 65, sigEncoded, 64, msg); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("bad key encoding err = %v, want ErrInvalidEncoding", err)
	}
	if _, err := VerifyP256SHA256(pubEncoded, 65, "not-valid!", 64, msg); !errors.Is(err, ErrInvalidEncoding) {
		t.Fatalf("bad sig encoding err = %v, want ErrInvalidEncoding", err)
	}
}
