package deviceauthv2

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"math/big"
	"regexp"
	"strings"
)

// ErrInvalidProtocol deliberately collapses malformed device-authentication input.
var ErrInvalidProtocol = errors.New("invalid BrewMDM device-authentication value")

const deviceAuthenticationDomain = "brewmdm.device-authentication"

var (
	uuidPattern   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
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
	key, err := decodeP256PublicKey(publicKey)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	r, s, err := decodeP1363Signature(signature)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	digest := sha256.Sum256(message)
	return ecdsa.Verify(key, digest[:], r, s), nil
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
	total := 0
	for _, value := range values {
		if _, err := encodeFrameLength(len(value)); err != nil {
			return nil, ErrInvalidProtocol
		}
		total += int(DeviceAuthenticationV2FrameLengthBytes) + len(value)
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
	frames := make([][]byte, 0, DeviceAuthenticationV2SignedFrames)
	for offset := 0; offset < len(raw); {
		if offset+int(DeviceAuthenticationV2FrameLengthBytes) > len(raw) {
			return nil, ErrInvalidProtocol
		}
		length, err := decodeFrameLength(raw[offset : offset+int(DeviceAuthenticationV2FrameLengthBytes)])
		if err != nil {
			return nil, ErrInvalidProtocol
		}
		offset += int(DeviceAuthenticationV2FrameLengthBytes)
		if offset+length > len(raw) {
			return nil, ErrInvalidProtocol
		}
		frames = append(frames, append([]byte(nil), raw[offset:offset+length]...))
		offset += length
	}
	return frames, nil
}

func unsigned64(value uint64) ([]byte, error) {
	result := make([]byte, DeviceAuthenticationV2UnsignedIntegerFrameBytes)
	for index := len(result) - 1; index >= 0; index-- {
		result[index] = byte(value)
		value >>= 8
	}
	if value != 0 {
		return nil, ErrInvalidProtocol
	}
	return result, nil
}

func decodeUnsigned64(value []byte) (uint64, error) {
	if uint64(len(value)) != DeviceAuthenticationV2UnsignedIntegerFrameBytes {
		return 0, ErrInvalidProtocol
	}
	var result uint64
	for _, byteValue := range value {
		if result > (^uint64(0) >> 8) {
			return 0, ErrInvalidProtocol
		}
		result = result<<8 | uint64(byteValue)
	}
	return result, nil
}

func encodeFrameLength(value int) ([]byte, error) {
	width := int(DeviceAuthenticationV2FrameLengthBytes)
	if width <= 0 || value < 0 {
		return nil, ErrInvalidProtocol
	}
	result := make([]byte, width)
	for index := width - 1; index >= 0; index-- {
		result[index] = byte(value)
		value >>= 8
	}
	if value != 0 {
		return nil, ErrInvalidProtocol
	}
	return result, nil
}

func decodeFrameLength(value []byte) (int, error) {
	if uint64(len(value)) != DeviceAuthenticationV2FrameLengthBytes {
		return 0, ErrInvalidProtocol
	}
	result := 0
	for _, byteValue := range value {
		if result > (int(^uint(0)>>1)-int(byteValue))/256 {
			return 0, ErrInvalidProtocol
		}
		result = result*256 + int(byteValue)
	}
	return result, nil
}

func decodeUUID(value string) ([]byte, error) {
	if !uuidPattern.MatchString(value) {
		return nil, ErrInvalidProtocol
	}
	decoded, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || uint64(len(decoded)) != DeviceAuthenticationV2UuidBytes {
		return nil, ErrInvalidProtocol
	}
	return decoded, nil
}

func encodeUUID(value []byte) (string, error) {
	if uint64(len(value)) != DeviceAuthenticationV2UuidBytes {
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
	decoded, err := decodeBase64URL(value, DeviceAuthenticationV2PublicKeyBytes)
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
	decoded, err := decodeBase64URL(value, DeviceAuthenticationV2SignatureBytes)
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
