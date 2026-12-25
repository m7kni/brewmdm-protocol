package wirecodec

import (
	"encoding/base64"
	"encoding/hex"
	"errors"
	"strings"
)

const (
	// UUIDBytes is the byte length of a binary UUID.
	UUIDBytes uint64 = 16
	// UUIDTextBytes is the canonical lowercase hyphenated UUID string length.
	UUIDTextBytes uint64 = 36
)

var (
	// ErrInvalidUUID reports a non-canonical or malformed UUID string or byte slice.
	ErrInvalidUUID = errors.New("invalid wirecodec UUID")
	// ErrInvalidBase64URL reports a non-canonical, malformed, or wrong-length base64url string.
	ErrInvalidBase64URL = errors.New("invalid wirecodec base64url")
)

// DecodeUUID parses a canonical lowercase hyphenated UUID (8-4-4-4-12) into 16 bytes.
func DecodeUUID(value string) ([]byte, error) {
	if len(value) != int(UUIDTextBytes) || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return nil, ErrInvalidUUID
	}
	out := make([]byte, UUIDBytes)
	pos := 0
	for i := 0; i < len(value); {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			i++
			continue
		}
		hi, ok1 := lowerHexNibble(value[i])
		lo, ok2 := lowerHexNibble(value[i+1])
		if !ok1 || !ok2 {
			return nil, ErrInvalidUUID
		}
		out[pos] = hi<<4 | lo
		pos++
		i += 2
	}
	return out, nil
}

// EncodeUUID formats a 16-byte UUID as a canonical lowercase hyphenated string.
func EncodeUUID(raw []byte) (string, error) {
	if uint64(len(raw)) != UUIDBytes {
		return "", ErrInvalidUUID
	}
	encoded := hex.EncodeToString(raw)
	return encoded[:8] + "-" + encoded[8:12] + "-" + encoded[12:16] + "-" + encoded[16:20] + "-" + encoded[20:], nil
}

// DecodeBase64URL decodes a canonical unpadded base64url string of any length.
func DecodeBase64URL(value string) ([]byte, error) {
	if strings.ContainsAny(value, "=+/ \n\r\t") {
		return nil, ErrInvalidBase64URL
	}
	decoded, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrInvalidBase64URL
	}
	return decoded, nil
}

// DecodeBase64URLFixed decodes a non-empty canonical unpadded base64url string
// that must yield exactly expectedBytes bytes.
func DecodeBase64URLFixed(value string, expectedBytes uint64) ([]byte, error) {
	if value == "" {
		return nil, ErrInvalidBase64URL
	}
	decoded, err := DecodeBase64URL(value)
	if err != nil || uint64(len(decoded)) != expectedBytes {
		return nil, ErrInvalidBase64URL
	}
	return decoded, nil
}

// EncodeBase64URL encodes raw bytes using unpadded base64url.
func EncodeBase64URL(value []byte) string {
	return base64.RawURLEncoding.EncodeToString(value)
}

// EncodeBase64URLFixed encodes value using unpadded base64url after verifying
// its length equals expectedBytes.
func EncodeBase64URLFixed(value []byte, expectedBytes uint64) (string, error) {
	if uint64(len(value)) != expectedBytes {
		return "", ErrInvalidBase64URL
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func lowerHexNibble(b byte) (byte, bool) {
	switch {
	case b >= '0' && b <= '9':
		return b - '0', true
	case b >= 'a' && b <= 'f':
		return b - 'a' + 10, true
	default:
		return 0, false
	}
}
