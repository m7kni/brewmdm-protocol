package deviceauthv2

import (
	"crypto/ecdsa"
	"errors"
	"math/big"
	"regexp"

	"github.com/m7kni/brewmdm-protocol/go/internal/wirecodec"
	"github.com/m7kni/brewmdm-protocol/go/internal/wirecrypto"
)

// ErrInvalidProtocol deliberately collapses malformed device-authentication input.
var ErrInvalidProtocol = errors.New("invalid BrewMDM device-authentication value")

const deviceAuthenticationDomain = "brewmdm.device-authentication"

var (
	methodPattern = regexp.MustCompile(`^[A-Z]+$`)
	routePattern  = regexp.MustCompile(`^/[a-z0-9._~/{-]+$`)
)

func BuildSignedBytes(envelope SignedEnvelope) ([]byte, error) {
	if !validEnvelope(envelope) {
		return nil, ErrInvalidProtocol
	}
	instance, _ := decodeUUID(envelope.InstanceID)
	challenge, _ := decodeBase64URL(envelope.Challenge, DeviceAuthenticationV2ChallengeBytes)
	challengeID, _ := decodeUUID(envelope.ChallengeID)
	deviceID, _ := decodeUUID(envelope.DeviceID)
	keyID, _ := decodeUUID(envelope.KeyID)
	digest, _ := decodeBase64URL(envelope.BodyDigest, DeviceAuthenticationV2DigestBytes)
	issuedAt, err := unsigned64(envelope.IssuedAt)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	expiresAt, err := unsigned64(envelope.ExpiresAt)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return concatenateFrames([][]byte{
		[]byte(deviceAuthenticationDomain), {envelope.ProtocolVersion}, instance, []byte(envelope.ProofKind),
		challenge, challengeID, deviceID, keyID, []byte(envelope.Method), []byte(envelope.RegisteredRoute),
		issuedAt, expiresAt, digest,
	})
}

func ParseSignedBytes(raw []byte) (SignedEnvelope, error) {
	frames, err := parseFrames(raw)
	if err != nil || len(frames) != int(DeviceAuthenticationV2SignedFrames) ||
		string(frames[0]) != deviceAuthenticationDomain || len(frames[1]) != 1 || frames[1][0] != byte(DeviceAuthenticationV2ProtocolVersion) {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	instance, err := encodeUUID(frames[2])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	challenge, err := encodeBase64URL(frames[4], DeviceAuthenticationV2ChallengeBytes)
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	challengeID, err := encodeUUID(frames[5])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	deviceID, err := encodeUUID(frames[6])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	keyID, err := encodeUUID(frames[7])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	issuedAt, err := decodeUnsigned64(frames[10])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	expiresAt, err := decodeUnsigned64(frames[11])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	digest, err := encodeBase64URL(frames[12], DeviceAuthenticationV2DigestBytes)
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	envelope := SignedEnvelope{
		ProtocolVersion: uint8(DeviceAuthenticationV2ProtocolVersion), InstanceID: instance, ProofKind: string(frames[3]), Challenge: challenge,
		ChallengeID: challengeID, DeviceID: deviceID, KeyID: keyID, Method: string(frames[8]),
		RegisteredRoute: string(frames[9]), IssuedAt: issuedAt, ExpiresAt: expiresAt, BodyDigest: digest,
	}
	if !validEnvelope(envelope) {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	return envelope, nil
}

func VerifySignature(publicKey, signature string, envelope SignedEnvelope) (bool, error) {
	message, err := BuildSignedBytes(envelope)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	verified, err := wirecrypto.VerifyP256SHA256(
		publicKey, DeviceAuthenticationV2PublicKeyBytes,
		signature, DeviceAuthenticationV2SignatureBytes,
		message,
	)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	return verified, nil
}

func validEnvelope(value SignedEnvelope) bool {
	if value.ProtocolVersion != uint8(DeviceAuthenticationV2ProtocolVersion) || !validProofKind(value.ProofKind) || !methodPattern.MatchString(value.Method) ||
		uint64(len(value.Method)) > DeviceAuthenticationV2MethodAsciiBytes || !routePattern.MatchString(value.RegisteredRoute) ||
		uint64(len(value.RegisteredRoute)) > DeviceAuthenticationV2RegisteredRouteUTF8Bytes || value.Method != "POST" ||
		value.ExpiresAt <= value.IssuedAt || value.IssuedAt > DeviceAuthenticationV2MaximumUnixSeconds ||
		value.ExpiresAt > DeviceAuthenticationV2MaximumUnixSeconds || !validRoute(value.ProofKind, value.RegisteredRoute) {
		return false
	}
	for _, value := range []string{value.InstanceID, value.ChallengeID, value.DeviceID, value.KeyID} {
		if _, err := decodeUUID(value); err != nil {
			return false
		}
	}
	if _, err := decodeBase64URL(value.Challenge, DeviceAuthenticationV2ChallengeBytes); err != nil {
		return false
	}
	_, err := decodeBase64URL(value.BodyDigest, DeviceAuthenticationV2DigestBytes)
	return err == nil
}

func validProofKind(value string) bool {
	return value == "enrollment-key-possession" || value == "device-session"
}

func validRoute(kind, route string) bool {
	if kind == "enrollment-key-possession" {
		return route == "/agent/v1/enrollment/complete"
	}
	return route == "/agent/v1/authentication/session"
}

func concatenateFrames(values [][]byte) ([]byte, error) {
	out, err := wirecodec.ConcatenateFrames(values, DeviceAuthenticationV2FrameLengthBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}

func parseFrames(raw []byte) ([][]byte, error) {
	frames, err := wirecodec.ParseBoundedFrames(raw, DeviceAuthenticationV2FrameLengthBytes, -1)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return frames, nil
}

func unsigned64(value uint64) ([]byte, error) {
	out, err := wirecodec.EncodeUint64(value, DeviceAuthenticationV2UnsignedIntegerFrameBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}

func decodeUnsigned64(value []byte) (uint64, error) {
	decoded, err := wirecodec.DecodeUint64(value, DeviceAuthenticationV2UnsignedIntegerFrameBytes)
	if err != nil {
		return 0, ErrInvalidProtocol
	}
	return decoded, nil
}

func decodeUUID(value string) ([]byte, error) {
	decoded, err := wirecodec.DecodeUUID(value)
	if err != nil || uint64(len(decoded)) != DeviceAuthenticationV2UuidBytes {
		return nil, ErrInvalidProtocol
	}
	return decoded, nil
}

func encodeUUID(value []byte) (string, error) {
	if uint64(len(value)) != DeviceAuthenticationV2UuidBytes {
		return "", ErrInvalidProtocol
	}
	encoded, err := wirecodec.EncodeUUID(value)
	if err != nil {
		return "", ErrInvalidProtocol
	}
	return encoded, nil
}

func decodeBase64URL(value string, expected uint64) ([]byte, error) {
	decoded, err := wirecodec.DecodeBase64URLFixed(value, expected)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return decoded, nil
}

func encodeBase64URL(value []byte, expected uint64) (string, error) {
	encoded, err := wirecodec.EncodeBase64URLFixed(value, expected)
	if err != nil {
		return "", ErrInvalidProtocol
	}
	return encoded, nil
}

func decodeP256PublicKey(value string) (*ecdsa.PublicKey, error) {
	key, _, err := wirecrypto.DecodeP256PublicKey(value, DeviceAuthenticationV2PublicKeyBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return key, nil
}

func decodeP1363Signature(value string) (*big.Int, *big.Int, error) {
	r, s, _, err := wirecrypto.DecodeP1363LowSSignature(value, DeviceAuthenticationV2SignatureBytes)
	if err != nil {
		return nil, nil, ErrInvalidProtocol
	}
	return r, s, nil
}
