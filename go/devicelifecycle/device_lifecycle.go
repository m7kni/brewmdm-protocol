package devicelifecycle

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"math/bits"
	"regexp"
	"strings"
	"unsafe"
)

// ErrInvalidProtocol deliberately collapses malformed lifecycle input.
var ErrInvalidProtocol = errors.New("invalid BrewMDM device-lifecycle value")

const deviceLifecycleDomain = "brewmdm.device-lifecycle"
const zeroUUID = "00000000-0000-0000-0000-000000000000"

var lifecycleUUIDPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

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
	key, err := decodeP256PublicKey(publicKey)
	if err != nil {
		return false, nil
	}
	r, s, err := decodeP1363Signature(signature)
	if err != nil {
		return false, nil
	}
	digest := sha256.Sum256(message)
	return ecdsa.Verify(key, digest[:], r, s), nil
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
	total := 0
	for _, value := range values {
		if _, err := encodeFrameLength(len(value)); err != nil {
			return nil, ErrInvalidProtocol
		}
		total += int(DeviceLifecycleV1FrameLengthBytes) + len(value)
	}
	output := make([]byte, 0, total)
	for _, value := range values {
		length, err := encodeFrameLength(len(value))
		if err != nil {
			return nil, ErrInvalidProtocol
		}
		output = append(output, length...)
		output = append(output, value...)
	}
	return output, nil
}

func parseFrames(raw []byte) ([][]byte, error) {
	frames := make([][]byte, 0, int(DeviceLifecycleV1SignedEnvelopeFrames))
	for offset := 0; offset < len(raw); {
		if offset+int(DeviceLifecycleV1FrameLengthBytes) > len(raw) {
			return nil, ErrInvalidProtocol
		}
		length, err := decodeFrameLength(raw[offset : offset+int(DeviceLifecycleV1FrameLengthBytes)])
		if err != nil {
			return nil, ErrInvalidProtocol
		}
		offset += int(DeviceLifecycleV1FrameLengthBytes)
		if offset+length > len(raw) {
			return nil, ErrInvalidProtocol
		}
		frames = append(frames, append([]byte(nil), raw[offset:offset+length]...))
		offset += length
	}
	return frames, nil
}

func unsigned64(value uint64) ([]byte, error) {
	width := int(unsafe.Sizeof(value))
	byteBits := uint(bits.Len8(^byte(0)))
	result := make([]byte, width)
	for index := len(result) - 1; index >= 0; index-- {
		result[index] = byte(value)
		value >>= byteBits
	}
	if value != 0 {
		return nil, ErrInvalidProtocol
	}
	return result, nil
}

func decodeUnsigned64(value []byte) (uint64, error) {
	if len(value) != int(unsafe.Sizeof(uint64(0))) {
		return 0, ErrInvalidProtocol
	}
	var result uint64
	byteBits := uint(bits.Len8(^byte(0)))
	for _, byteValue := range value {
		if result > (^uint64(0) >> byteBits) {
			return 0, ErrInvalidProtocol
		}
		result = result<<byteBits | uint64(byteValue)
	}
	return result, nil
}

func encodeFrameLength(value int) ([]byte, error) {
	width := int(DeviceLifecycleV1FrameLengthBytes)
	if width <= 0 || value < 0 {
		return nil, ErrInvalidProtocol
	}
	result := make([]byte, width)
	byteBits := uint(bits.Len8(^byte(0)))
	for index := len(result) - 1; index >= 0; index-- {
		result[index] = byte(value)
		value >>= byteBits
	}
	if value != 0 {
		return nil, ErrInvalidProtocol
	}
	return result, nil
}

func decodeFrameLength(value []byte) (int, error) {
	if uint64(len(value)) != DeviceLifecycleV1FrameLengthBytes {
		return 0, ErrInvalidProtocol
	}
	var result int
	byteBits := uint(bits.Len8(^byte(0)))
	byteBase := int(uint(1) << byteBits)
	for _, byteValue := range value {
		if result > (int(^uint(0)>>1)-int(byteValue))/byteBase {
			return 0, ErrInvalidProtocol
		}
		result = result*byteBase + int(byteValue)
	}
	return result, nil
}

func decodeUUID(value string) ([]byte, error) {
	if !lifecycleUUIDPattern.MatchString(value) {
		return nil, ErrInvalidProtocol
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || uint64(len(decoded)) != DeviceLifecycleV1UuidBytes {
		return nil, ErrInvalidProtocol
	}
	return decoded, nil
}

func encodeUUID(value []byte) (string, error) {
	if uint64(len(value)) != DeviceLifecycleV1UuidBytes {
		return "", ErrInvalidProtocol
	}
	hexValue := hex.EncodeToString(value)
	return hexValue[:8] + "-" + hexValue[8:12] + "-" + hexValue[12:16] + "-" + hexValue[16:20] + "-" + hexValue[20:], nil
}

func decodeBase64URL(value string, expected uint64) ([]byte, error) {
	if value == "" || strings.ContainsAny(value, "+/=") {
		return nil, ErrInvalidProtocol
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || uint64(len(decoded)) != expected || base64.RawURLEncoding.EncodeToString(decoded) != value {
		return nil, ErrInvalidProtocol
	}
	return decoded, nil
}

func encodeBase64URL(value []byte, expected uint64) (string, error) {
	if uint64(len(value)) != expected {
		return "", ErrInvalidProtocol
	}
	return base64.RawURLEncoding.EncodeToString(value), nil
}

func decodeP256PublicKey(value string) (*ecdsa.PublicKey, error) {
	decoded, err := decodeBase64URL(value, DeviceLifecycleV1PublicKeyBytes)
	if err != nil || decoded[0] != 4 {
		return nil, ErrInvalidProtocol
	}
	coordinateLength := (len(decoded) - 1) / 2
	x := new(big.Int).SetBytes(decoded[1 : 1+coordinateLength])
	y := new(big.Int).SetBytes(decoded[1+coordinateLength:])
	if !elliptic.P256().IsOnCurve(x, y) {
		return nil, ErrInvalidProtocol
	}
	return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
}

func decodeP1363Signature(value string) (*big.Int, *big.Int, error) {
	decoded, err := decodeBase64URL(value, DeviceLifecycleV1SignatureBytes)
	if err != nil {
		return nil, nil, ErrInvalidProtocol
	}
	half := len(decoded) / 2
	r, s := new(big.Int).SetBytes(decoded[:half]), new(big.Int).SetBytes(decoded[half:])
	order := elliptic.P256().Params().N
	if r.Sign() <= 0 || s.Sign() <= 0 || r.Cmp(order) >= 0 || s.Cmp(order) >= 0 ||
		s.Cmp(new(big.Int).Rsh(new(big.Int).Set(order), 1)) > 0 {
		return nil, nil, ErrInvalidProtocol
	}
	return r, s, nil
}
