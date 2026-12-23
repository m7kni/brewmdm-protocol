// Package signerpurpose holds the closed set of purposes the Linux signer admits.
package signerpurpose

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"errors"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/endpointlogstream"
	"github.com/m7kni/brewmdm-protocol/go/enrollmentcommitment"
	"github.com/m7kni/brewmdm-protocol/go/versionlock"
)

// ErrRefused is the one answer to every request the signer must not sign.
var ErrRefused = errors.New("signer purpose refused")

// variable marks a text frame. Its bound is versionlock.ReasonUTF8BytesV1.
const variable = -1

var logBatchWidths = []int{
	variable, int(deviceauthv2.DeviceAuthenticationV2UuidBytes),
	endpointlogstream.EndpointLogStreamV1UnsignedIntegerFrameBytes,
	endpointlogstream.EndpointLogStreamV1UnsignedIntegerFrameBytes,
	endpointlogstream.EndpointLogStreamV1UnsignedIntegerFrameBytes,
	endpointlogstream.EndpointLogStreamV1DigestBytes, endpointlogstream.EndpointLogStreamV1DigestBytes,
}

var versionLockWidths = []int{
	variable, 1, int(versionlock.UUIDBytesV1), int(versionlock.UUIDBytesV1), int(versionlock.UUIDBytesV1),
	int(versionlock.DigestBytesV1), int(versionlock.UnsignedIntegerFrameBytesV1), int(versionlock.UUIDBytesV1),
	int(versionlock.UnsignedIntegerFrameBytesV1), int(versionlock.DigestBytesV1), variable, variable, variable,
}

// RequireAdmissibleV1 decides whether the signer may sign signedBytes for
// purpose. publicKey is the signer's own device key, in canonical base64url. It
// refuses an unlisted purpose, bytes laid out for any other purpose, and a record
// that names the fingerprint of another key. It does not show that a challenge is
// genuine.
func RequireAdmissibleV1(purpose string, signedBytes []byte, publicKey string) (PurposeV1, error) {
	admitted := PurposeV1(purpose)
	expected, listed := framings[admitted]
	key, err := base64.RawURLEncoding.Strict().DecodeString(publicKey)
	if !listed || err != nil || base64.RawURLEncoding.EncodeToString(key) != publicKey {
		return "", ErrRefused
	}
	if _, err := ecdsa.ParseUncompressedPublicKey(elliptic.P256(), key); err != nil {
		return "", ErrRefused
	}
	frames, ok := split(signedBytes, expected.frames)
	if !ok || string(frames[0]) != expected.firstFrame {
		return "", ErrRefused
	}
	fingerprint := sha256.Sum256(key)
	switch admitted {
	case DeviceAuthenticationV2:
		_, err = deviceauthv2.ParseSignedBytes(signedBytes)
		ok = err == nil
	case DeviceEnrollmentCommitmentV2:
		_, err = enrollmentcommitment.ParseSignedBytesV2(signedBytes)
		ok = err == nil
	case DeviceEnrollmentBindingV5:
		_, err = enrollmentcommitment.ParseBindingSignedBytesV5(signedBytes)
		ok = err == nil && bytes.Equal(frames[7], fingerprint[:])
	case EndpointLogBatchV1:
		ok = widthsMatch(frames, logBatchWidths)
	case VersionLockApplicationReceiptV1:
		ok = widthsMatch(frames, versionLockWidths) && frames[1][0] == byte(versionlock.ProtocolVersionV1) &&
			bytes.Equal(frames[5], fingerprint[:])
	default:
		ok = false
	}
	if !ok {
		return "", ErrRefused
	}
	return admitted, nil
}

func split(raw []byte, count int) ([][]byte, bool) {
	header := int(deviceauthv2.DeviceAuthenticationV2FrameLengthBytes)
	frames := make([][]byte, 0, count)
	for len(raw) > 0 {
		if len(frames) == count || len(raw) < header {
			return nil, false
		}
		end := header + int(binary.BigEndian.Uint16(raw))
		if len(raw) < end {
			return nil, false
		}
		frames, raw = append(frames, raw[header:end]), raw[end:]
	}
	return frames, len(frames) == count
}

func widthsMatch(frames [][]byte, widths []int) bool {
	if len(frames) != len(widths) {
		return false
	}
	for index, width := range widths {
		if width == variable && len(frames[index]) > int(versionlock.ReasonUTF8BytesV1) {
			return false
		}
		if width != variable && len(frames[index]) != width {
			return false
		}
	}
	return true
}
