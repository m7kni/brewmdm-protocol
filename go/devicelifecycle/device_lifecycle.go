package devicelifecycle

import (
	"crypto/ecdsa"
	"errors"
	"math/big"

	"github.com/m7kni/brewmdm-protocol/go/internal/wirecodec"
	"github.com/m7kni/brewmdm-protocol/go/internal/wirecrypto"
)

// ErrInvalidProtocol deliberately collapses malformed lifecycle input.
var ErrInvalidProtocol = errors.New("invalid BrewMDM device-lifecycle value")

const deviceLifecycleDomain = "brewmdm.device-lifecycle"
const zeroUUID = "00000000-0000-0000-0000-000000000000"

func BuildSignedBytes(envelope SignedEnvelope) ([]byte, error) {
	if !validEnvelope(envelope) {
		return nil, ErrInvalidProtocol
	}
	challenge, _ := decodeBase64URL(envelope.Challenge, DeviceLifecycleV1ChallengeBytes)
	challengeID, _ := decodeUUID(envelope.ChallengeID)
	operationID, _ := decodeUUID(envelope.OperationID)
	deviceID, _ := decodeUUID(envelope.DeviceID)
	currentKeyID, _ := decodeUUID(envelope.CurrentKeyID)
	newKeyID, _ := decodeUUID(envelope.NewKeyID)
	proposedKeyFingerprint, _ := decodeBase64URL(envelope.ProposedKeyFingerprint, DeviceLifecycleV1DigestBytes)
	bodyDigest, _ := decodeBase64URL(envelope.BodyDigest, DeviceLifecycleV1DigestBytes)
	expectedAuthorityVersion, err := unsigned64(envelope.ExpectedAuthorityVersion)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	expectedGeneration, err := unsigned64(envelope.ExpectedGeneration)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	issuedAt, err := unsigned64(envelope.IssuedAt)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	expiresAt, err := unsigned64(envelope.ExpiresAt)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return concatenateFrames([][]byte{
		[]byte(deviceLifecycleDomain), {envelope.ProtocolVersion}, []byte(envelope.ProofKind), challenge,
		challengeID, operationID, deviceID, currentKeyID, newKeyID, expectedAuthorityVersion,
		expectedGeneration, proposedKeyFingerprint, []byte(envelope.Method), []byte(envelope.RegisteredRoute),
		issuedAt, expiresAt, bodyDigest,
	})
}

func ParseSignedBytes(raw []byte) (SignedEnvelope, error) {
	frames, err := parseFrames(raw)
	if err != nil || uint64(len(frames)) != DeviceLifecycleV1SignedEnvelopeFrames ||
		string(frames[0]) != deviceLifecycleDomain || uint64(len(frames[1])) != DeviceLifecycleV1ProtocolVersionBytes ||
		frames[1][0] != byte(DeviceLifecycleV1ProtocolVersion) {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	challenge, err := encodeBase64URL(frames[3], DeviceLifecycleV1ChallengeBytes)
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	challengeID, err := encodeUUID(frames[4])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	operationID, err := encodeUUID(frames[5])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	deviceID, err := encodeUUID(frames[6])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	currentKeyID, err := encodeUUID(frames[7])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	newKeyID, err := encodeUUID(frames[8])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	expectedAuthorityVersion, err := decodeUnsigned64(frames[9])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	expectedGeneration, err := decodeUnsigned64(frames[10])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	proposedKeyFingerprint, err := encodeBase64URL(frames[11], DeviceLifecycleV1DigestBytes)
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	issuedAt, err := decodeUnsigned64(frames[14])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	expiresAt, err := decodeUnsigned64(frames[15])
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	bodyDigest, err := encodeBase64URL(frames[16], DeviceLifecycleV1DigestBytes)
	if err != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	envelope := SignedEnvelope{
		ProtocolVersion: byte(DeviceLifecycleV1ProtocolVersion), ProofKind: string(frames[2]), Challenge: challenge,
		ChallengeID: challengeID, OperationID: operationID, DeviceID: deviceID, CurrentKeyID: currentKeyID,
		NewKeyID: newKeyID, ExpectedAuthorityVersion: expectedAuthorityVersion, ExpectedGeneration: expectedGeneration,
		ProposedKeyFingerprint: proposedKeyFingerprint, Method: string(frames[12]), RegisteredRoute: string(frames[13]),
		IssuedAt: issuedAt, ExpiresAt: expiresAt, BodyDigest: bodyDigest,
	}
	if !validEnvelope(envelope) {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	return envelope, nil
}

func VerifySignature(publicKey, signature string, envelope SignedEnvelope) (bool, error) {
	message, err := BuildSignedBytes(envelope)
	if err != nil {
		return false, nil
	}
	verified, err := wirecrypto.VerifyP256SHA256(
		publicKey, DeviceLifecycleV1PublicKeyBytes,
		signature, DeviceLifecycleV1SignatureBytes,
		message,
	)
	if err != nil {
		return false, nil
	}
	return verified, nil
}

func ValidateRotationChallengePair(authorize, possession SignedEnvelope) error {
	if !validEnvelope(authorize) || !validEnvelope(possession) ||
		authorize.ProofKind != "device-key-rotation-authorize" ||
		possession.ProofKind != "device-key-rotation-possession" ||
		authorize.Challenge == possession.Challenge ||
		authorize.ChallengeID == possession.ChallengeID ||
		authorize.ProtocolVersion != possession.ProtocolVersion ||
		authorize.OperationID != possession.OperationID ||
		authorize.DeviceID != possession.DeviceID ||
		authorize.CurrentKeyID != possession.CurrentKeyID ||
		authorize.NewKeyID != possession.NewKeyID ||
		authorize.ExpectedAuthorityVersion != possession.ExpectedAuthorityVersion ||
		authorize.ExpectedGeneration != possession.ExpectedGeneration ||
		authorize.ProposedKeyFingerprint != possession.ProposedKeyFingerprint ||
		authorize.Method != possession.Method ||
		authorize.RegisteredRoute != possession.RegisteredRoute ||
		authorize.IssuedAt != possession.IssuedAt ||
		authorize.ExpiresAt != possession.ExpiresAt ||
		authorize.BodyDigest != possession.BodyDigest {
		return ErrInvalidProtocol
	}
	return nil
}

func validEnvelope(value SignedEnvelope) bool {
	if value.ProtocolVersion != byte(DeviceLifecycleV1ProtocolVersion) || !validProofKind(value.ProofKind) ||
		value.Method != "POST" || uint64(len(value.Method)) > DeviceLifecycleV1MethodAsciiBytes ||
		uint64(len(value.RegisteredRoute)) > DeviceLifecycleV1RegisteredRouteUTF8Bytes ||
		value.IssuedAt > DeviceLifecycleV1MaximumUnixSeconds || value.ExpiresAt > DeviceLifecycleV1MaximumUnixSeconds ||
		value.ExpiresAt < value.IssuedAt || value.ExpiresAt-value.IssuedAt != DeviceLifecycleV1ChallengeLifetimeSeconds ||
		value.ExpectedAuthorityVersion > DeviceLifecycleV1MaximumSafeInteger ||
		value.ExpectedGeneration > DeviceLifecycleV1MaximumSafeInteger ||
		!validRoute(value.ProofKind, value.RegisteredRoute) {
		return false
	}
	for _, field := range []string{value.ChallengeID, value.OperationID, value.DeviceID, value.CurrentKeyID, value.NewKeyID} {
		if _, err := decodeUUID(field); err != nil {
			return false
		}
	}
	if value.ChallengeID == zeroUUID || value.OperationID == zeroUUID || value.NewKeyID == zeroUUID {
		return false
	}
	if value.ProofKind == "device-re-enrollment-possession" {
		if value.DeviceID != zeroUUID || value.CurrentKeyID != zeroUUID || value.ExpectedAuthorityVersion != 0 || value.ExpectedGeneration != 0 {
			return false
		}
	} else if value.DeviceID == zeroUUID || value.CurrentKeyID == zeroUUID {
		return false
	}
	if _, err := decodeBase64URL(value.Challenge, DeviceLifecycleV1ChallengeBytes); err != nil {
		return false
	}
	if _, err := decodeBase64URL(value.ProposedKeyFingerprint, DeviceLifecycleV1DigestBytes); err != nil {
		return false
	}
	_, err := decodeBase64URL(value.BodyDigest, DeviceLifecycleV1DigestBytes)
	return err == nil
}

func validProofKind(value string) bool {
	switch value {
	case "device-key-rotation-authorize", "device-key-rotation-possession", "device-re-enrollment-possession", "device-re-enrollment-completion":
		return true
	default:
		return false
	}
}

func validRoute(kind, route string) bool {
	switch kind {
	case "device-key-rotation-authorize", "device-key-rotation-possession":
		return route == "/agent/v1/device-key-rotation/complete"
	case "device-re-enrollment-possession", "device-re-enrollment-completion":
		return route == "/agent/v1/re-enrollment/complete"
	default:
		return false
	}
}

func concatenateFrames(values [][]byte) ([]byte, error) {
	if uint64(len(values)) != DeviceLifecycleV1SignedEnvelopeFrames {
		return nil, ErrInvalidProtocol
	}
	out, err := wirecodec.ConcatenateFrames(values, DeviceLifecycleV1FrameLengthBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}

func parseFrames(raw []byte) ([][]byte, error) {
	frames, err := wirecodec.ParseBoundedFrames(raw, DeviceLifecycleV1FrameLengthBytes, -1)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return frames, nil
}

func unsigned64(value uint64) ([]byte, error) {
	out, err := wirecodec.EncodeUint64(value, wirecodec.Uint64FrameBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}

func decodeUnsigned64(value []byte) (uint64, error) {
	decoded, err := wirecodec.DecodeUint64(value, wirecodec.Uint64FrameBytes)
	if err != nil {
		return 0, ErrInvalidProtocol
	}
	return decoded, nil
}

func decodeUUID(value string) ([]byte, error) {
	decoded, err := wirecodec.DecodeUUID(value)
	if err != nil || uint64(len(decoded)) != DeviceLifecycleV1UuidBytes {
		return nil, ErrInvalidProtocol
	}
	return decoded, nil
}

func encodeUUID(value []byte) (string, error) {
	if uint64(len(value)) != DeviceLifecycleV1UuidBytes {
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
	key, _, err := wirecrypto.DecodeP256PublicKey(value, DeviceLifecycleV1PublicKeyBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return key, nil
}

func decodeP1363Signature(value string) (*big.Int, *big.Int, error) {
	r, s, _, err := wirecrypto.DecodeP1363LowSSignature(value, DeviceLifecycleV1SignatureBytes)
	if err != nil {
		return nil, nil, ErrInvalidProtocol
	}
	return r, s, nil
}
