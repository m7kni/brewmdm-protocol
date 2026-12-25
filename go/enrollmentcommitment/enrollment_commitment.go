package enrollmentcommitment

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
	"github.com/m7kni/brewmdm-protocol/go/internal/wirecodec"
	"github.com/m7kni/brewmdm-protocol/go/internal/wirecrypto"
)

var ErrInvalidProtocol = errors.New("invalid BrewMDM device enrollment commitment")

const (
	DeviceEnrollmentCommitmentV1Domain               = "brewmdm.device-enrollment-commitment"
	DeviceEnrollmentCommitmentV1ProofKind            = "enrollment-commitment"
	DeviceEnrollmentCommitmentV1Method               = "POST"
	DeviceEnrollmentCommitmentV1RegisteredRoute      = "/agent/v1/enrollment/complete"
	DeviceEnrollmentPlatformPrefixProposalV1SchemaID = "urn:brewmdm:protocol:device-enrollment-platform-prefix-proposal:v1"
)

type SignedEnvelope struct {
	ProtocolVersion        uint8   `json:"protocolVersion"`
	InstanceID             string  `json:"instanceId"`
	ProofKind              string  `json:"proofKind"`
	Challenge              string  `json:"challenge"`
	ChallengeID            string  `json:"challengeId"`
	DeviceID               string  `json:"deviceId"`
	KeyID                  string  `json:"keyId"`
	DeviceAuthorityVersion uint64  `json:"deviceAuthorityVersion"`
	ExpectedPolicyKeyEpoch *uint64 `json:"expectedPolicyKeyEpoch"`
	Platform               string  `json:"platform"`
	HomebrewPrefix         string  `json:"homebrewPrefix"`
	Method                 string  `json:"method"`
	RegisteredRoute        string  `json:"registeredRoute"`
	IssuedAt               uint64  `json:"issuedAt"`
	ExpiresAt              uint64  `json:"expiresAt"`
	BodyDigest             string  `json:"bodyDigest"`
}

type Challenge struct {
	MessageType string `json:"messageType"`
	SignedEnvelope
}

type Submission struct {
	MessageType            string  `json:"messageType"`
	ProtocolVersion        uint8   `json:"protocolVersion"`
	Challenge              string  `json:"challenge"`
	ChallengeID            string  `json:"challengeId"`
	DeviceID               string  `json:"deviceId"`
	KeyID                  string  `json:"keyId"`
	DeviceAuthorityVersion uint64  `json:"deviceAuthorityVersion"`
	ExpectedPolicyKeyEpoch *uint64 `json:"expectedPolicyKeyEpoch"`
	Platform               string  `json:"platform"`
	HomebrewPrefix         string  `json:"homebrewPrefix"`
	BodyDigest             string  `json:"bodyDigest"`
	Signature              string  `json:"signature"`
}

type PlatformPrefixProposal struct {
	Platform       string `json:"platform"`
	HomebrewPrefix string `json:"homebrewPrefix"`
}

func DecodePlatformPrefixProposal(raw []byte) (PlatformPrefixProposal, error) {
	object, err := strictObject(raw)
	if err != nil || !exactKeys(object, "platform", "homebrewPrefix") {
		return PlatformPrefixProposal{}, ErrInvalidProtocol
	}
	encoded, _ := json.Marshal(object)
	var value PlatformPrefixProposal
	if json.Unmarshal(encoded, &value) != nil || !validPlatformPrefix(value.Platform, value.HomebrewPrefix) {
		return PlatformPrefixProposal{}, ErrInvalidProtocol
	}
	return value, nil
}

func BuildSignedBytes(value SignedEnvelope) ([]byte, error) {
	if !validEnvelope(value) {
		return nil, ErrInvalidProtocol
	}
	return frame(envelopeFrames(value))
}

func envelopeFrames(value SignedEnvelope) [][]byte {
	instance, _ := decodeUUID(value.InstanceID)
	challenge, _ := decodeBase64(value.Challenge, DeviceEnrollmentCommitmentV1ChallengeBytes)
	challengeID, _ := decodeUUID(value.ChallengeID)
	deviceID, _ := decodeUUID(value.DeviceID)
	keyID, _ := decodeUUID(value.KeyID)
	authority, _ := unsigned64(value.DeviceAuthorityVersion)
	issued, _ := unsigned64(value.IssuedAt)
	expires, _ := unsigned64(value.ExpiresAt)
	epoch := []byte{}
	if value.ExpectedPolicyKeyEpoch != nil {
		epoch, _ = unsigned64(*value.ExpectedPolicyKeyEpoch)
	}
	digest, _ := decodeBase64(value.BodyDigest, DeviceEnrollmentCommitmentV1DigestBytes)
	return [][]byte{[]byte(DeviceEnrollmentCommitmentV1Domain), {value.ProtocolVersion}, instance, []byte(value.ProofKind), challenge, challengeID, deviceID, keyID, authority, epoch, []byte(value.Platform), []byte(value.HomebrewPrefix), []byte(value.Method), []byte(value.RegisteredRoute), issued, expires, digest}
}

func ParseSignedBytes(raw []byte) (SignedEnvelope, error) {
	values, err := parseFrames(raw)
	if err != nil || len(values) != int(DeviceEnrollmentCommitmentV1SignedFrames) || string(values[0]) != DeviceEnrollmentCommitmentV1Domain || len(values[1]) != 1 || values[1][0] != byte(DeviceEnrollmentCommitmentV1ProtocolVersion) {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	value, err := envelopeFromFrames(values)
	if err != nil || !validEnvelope(value) {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	return value, nil
}

// envelopeFromFrames decodes the common fields after the caller checks the layout and version.
func envelopeFromFrames(values [][]byte) (SignedEnvelope, error) {
	instance, e1 := encodeUUID(values[2])
	challenge, e2 := encodeBase64(values[4], DeviceEnrollmentCommitmentV1ChallengeBytes)
	challengeID, e3 := encodeUUID(values[5])
	deviceID, e4 := encodeUUID(values[6])
	keyID, e5 := encodeUUID(values[7])
	authority, e6 := readUnsigned64(values[8])
	issued, e7 := readUnsigned64(values[14])
	expires, e8 := readUnsigned64(values[15])
	digest, e9 := encodeBase64(values[16], DeviceEnrollmentCommitmentV1DigestBytes)
	if errors.Join(e1, e2, e3, e4, e5, e6, e7, e8, e9) != nil {
		return SignedEnvelope{}, ErrInvalidProtocol
	}
	var epoch *uint64
	if len(values[9]) != 0 {
		decoded, err := readUnsigned64(values[9])
		if err != nil {
			return SignedEnvelope{}, ErrInvalidProtocol
		}
		epoch = &decoded
	}
	value := SignedEnvelope{ProtocolVersion: values[1][0], InstanceID: instance, ProofKind: string(values[3]), Challenge: challenge, ChallengeID: challengeID, DeviceID: deviceID, KeyID: keyID, DeviceAuthorityVersion: authority, ExpectedPolicyKeyEpoch: epoch, Platform: string(values[10]), HomebrewPrefix: string(values[11]), Method: string(values[12]), RegisteredRoute: string(values[13]), IssuedAt: issued, ExpiresAt: expires, BodyDigest: digest}
	return value, nil
}

func VerifySignature(publicKey, signature string, envelope SignedEnvelope) (bool, error) {
	message, err := BuildSignedBytes(envelope)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	return verifyFramedSignature(publicKey, signature, message)
}

func verifyFramedSignature(publicKey, signature string, message []byte) (bool, error) {
	verified, err := wirecrypto.VerifyP256SHA256(
		publicKey, DeviceEnrollmentCommitmentV1PublicKeyBytes,
		signature, DeviceEnrollmentCommitmentV1SignatureBytes,
		message,
	)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	return verified, nil
}

func DecodeChallengeTransport(raw []byte) (Challenge, error) {
	object, err := strictObject(raw)
	if err != nil || !exactKeys(object, "messageType", "protocolVersion", "instanceId", "proofKind", "challenge", "challengeId", "deviceId", "keyId", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "platform", "homebrewPrefix", "method", "registeredRoute", "issuedAt", "expiresAt", "bodyDigest") {
		return Challenge{}, ErrInvalidProtocol
	}
	encoded, _ := json.Marshal(object)
	var result Challenge
	if json.Unmarshal(encoded, &result) != nil || result.MessageType != "enrollment-commitment-challenge" {
		return Challenge{}, ErrInvalidProtocol
	}
	if _, err := BuildSignedBytes(result.SignedEnvelope); err != nil {
		return Challenge{}, ErrInvalidProtocol
	}
	return result, nil
}

func DecodeSubmissionTransport(raw []byte) (Submission, error) {
	object, err := strictObject(raw)
	if err != nil || !exactKeys(object, "messageType", "protocolVersion", "challenge", "challengeId", "deviceId", "keyId", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "platform", "homebrewPrefix", "bodyDigest", "signature") {
		return Submission{}, ErrInvalidProtocol
	}
	encoded, _ := json.Marshal(object)
	var value Submission
	if json.Unmarshal(encoded, &value) != nil || uint64(value.ProtocolVersion) != DeviceEnrollmentCommitmentV1ProtocolVersion || !validPlatformPrefix(value.Platform, value.HomebrewPrefix) || !validSubmissionFields(value) {
		return Submission{}, ErrInvalidProtocol
	}
	return value, nil
}

func validSubmissionFields(value Submission) bool {
	if value.MessageType != "enrollment-commitment-submission" || value.DeviceAuthorityVersion < DeviceEnrollmentCommitmentV1MinimumPositiveInteger || value.DeviceAuthorityVersion > DeviceEnrollmentCommitmentV1MaximumSafeInteger {
		return false
	}
	if value.ExpectedPolicyKeyEpoch != nil && (*value.ExpectedPolicyKeyEpoch < DeviceEnrollmentCommitmentV1MinimumPositiveInteger || *value.ExpectedPolicyKeyEpoch > DeviceEnrollmentCommitmentV1MaximumSafeInteger) {
		return false
	}
	for _, id := range []string{value.ChallengeID, value.DeviceID, value.KeyID} {
		if _, err := decodeUUID(id); err != nil {
			return false
		}
	}
	if _, err := decodeBase64(value.Challenge, DeviceEnrollmentCommitmentV1ChallengeBytes); err != nil {
		return false
	}
	if _, err := decodeBase64(value.BodyDigest, DeviceEnrollmentCommitmentV1DigestBytes); err != nil {
		return false
	}
	if decodeSignature(value.Signature) != nil {
		return false
	}
	return true
}

func validEnvelope(value SignedEnvelope) bool {
	return uint64(value.ProtocolVersion) == DeviceEnrollmentCommitmentV1ProtocolVersion && validPlatformPrefix(value.Platform, value.HomebrewPrefix) && validEnvelopeFields(value)
}

func validEnvelopeFields(value SignedEnvelope) bool {
	if value.ProofKind != DeviceEnrollmentCommitmentV1ProofKind || value.Method != DeviceEnrollmentCommitmentV1Method || value.RegisteredRoute != DeviceEnrollmentCommitmentV1RegisteredRoute || uint64(len(value.Method)) > DeviceEnrollmentCommitmentV1MethodAsciiBytes || uint64(len(value.RegisteredRoute)) > DeviceEnrollmentCommitmentV1RegisteredRouteUtf8Bytes || value.DeviceAuthorityVersion < DeviceEnrollmentCommitmentV1MinimumPositiveInteger || value.DeviceAuthorityVersion > DeviceEnrollmentCommitmentV1MaximumSafeInteger || value.IssuedAt < DeviceEnrollmentCommitmentV1MinimumUnixSeconds || value.ExpiresAt <= value.IssuedAt || value.ExpiresAt > DeviceEnrollmentCommitmentV1MaximumUnixSeconds {
		return false
	}
	if value.ExpectedPolicyKeyEpoch != nil && (*value.ExpectedPolicyKeyEpoch < DeviceEnrollmentCommitmentV1MinimumPositiveInteger || *value.ExpectedPolicyKeyEpoch > DeviceEnrollmentCommitmentV1MaximumSafeInteger) {
		return false
	}
	for _, id := range []string{value.InstanceID, value.ChallengeID, value.DeviceID, value.KeyID} {
		if _, err := decodeUUID(id); err != nil {
			return false
		}
	}
	if _, err := decodeBase64(value.Challenge, DeviceEnrollmentCommitmentV1ChallengeBytes); err != nil {
		return false
	}
	_, err := decodeBase64(value.BodyDigest, DeviceEnrollmentCommitmentV1DigestBytes)
	return err == nil
}

func validPlatformPrefix(platform, prefix string) bool {
	if (platform != "macos" && platform != "linux") || !utf8.ValidString(prefix) || uint64(len(prefix)) > DeviceEnrollmentCommitmentV1HomebrewPrefixUtf8Bytes || len(prefix) < 2 || prefix[0] != '/' || strings.HasSuffix(prefix, "/") || strings.Contains(prefix, "//") {
		return false
	}
	if (platform == "macos" && prefix != "/opt/homebrew") || (platform == "linux" && prefix == "/opt/homebrew") {
		return false
	}
	for _, component := range strings.Split(prefix[1:], "/") {
		if component == "" || component == "." || component == ".." {
			return false
		}
		for _, r := range component {
			if r == 0 || r < 0x20 || (r >= 0x7f && r <= 0x9f) {
				return false
			}
		}
	}
	return true
}

func decodeSignature(value string) error {
	if _, _, _, err := wirecrypto.DecodeP1363LowSSignature(value, DeviceEnrollmentCommitmentV1SignatureBytes); err != nil {
		return ErrInvalidProtocol
	}
	return nil
}

func decodeUUID(value string) ([]byte, error) {
	raw, err := wirecodec.DecodeUUID(value)
	if err != nil || uint64(len(raw)) != DeviceEnrollmentCommitmentV1UuidBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

func encodeUUID(raw []byte) (string, error) {
	if uint64(len(raw)) != DeviceEnrollmentCommitmentV1UuidBytes {
		return "", ErrInvalidProtocol
	}
	encoded, err := wirecodec.EncodeUUID(raw)
	if err != nil {
		return "", ErrInvalidProtocol
	}
	return encoded, nil
}

func decodeBase64(value string, size uint64) ([]byte, error) {
	raw, err := wirecodec.DecodeBase64URLFixed(value, size)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

func encodeBase64(raw []byte, size uint64) (string, error) {
	encoded, err := wirecodec.EncodeBase64URLFixed(raw, size)
	if err != nil {
		return "", ErrInvalidProtocol
	}
	return encoded, nil
}

func unsigned64(value uint64) ([]byte, error) {
	raw, err := wirecodec.EncodeUint64(value, DeviceEnrollmentCommitmentV1UnsignedIntegerFrameBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

func readUnsigned64(raw []byte) (uint64, error) {
	result, err := wirecodec.DecodeUint64(raw, DeviceEnrollmentCommitmentV1UnsignedIntegerFrameBytes)
	if err != nil || result > DeviceEnrollmentCommitmentV1MaximumSafeInteger {
		return 0, ErrInvalidProtocol
	}
	return result, nil
}

func frame(values [][]byte) ([]byte, error) {
	out, err := wirecodec.ConcatenateFrames(values, DeviceEnrollmentCommitmentV1FrameLengthBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}

func parseFrames(raw []byte) ([][]byte, error) {
	return parseBoundedFrames(raw, int(DeviceEnrollmentCommitmentV1SignedFrames))
}

func parseBoundedFrames(raw []byte, limit int) ([][]byte, error) {
	frames, err := wirecodec.ParseBoundedFrames(raw, DeviceEnrollmentCommitmentV1FrameLengthBytes, limit)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return frames, nil
}

func strictObject(raw []byte) (map[string]any, error) {
	if uint64(len(raw)) > DeviceEnrollmentCommitmentV1IngressBytes || !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return nil, ErrInvalidProtocol
	}
	rules := strictjson.Tokens{
		MaximumDepth:     DeviceEnrollmentCommitmentV1NestingDepth,
		MaximumNodes:     DeviceEnrollmentCommitmentV1AggregateJsonNodes,
		ScalarsHaveDepth: true,
	}
	value, _ := rules.Decode(raw)
	object, ok := value.(map[string]any)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	return object, nil
}
func exactKeys(value map[string]any, keys ...string) bool {
	if len(value) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := value[key]; !ok {
			return false
		}
	}
	return true
}
