package enrollmentcommitment

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"regexp"
	"strings"
	"unicode/utf8"
)

var ErrInvalidProtocol = errors.New("invalid BrewMDM device enrollment commitment")

const (
	DeviceEnrollmentCommitmentV1Domain               = "brewmdm.device-enrollment-commitment"
	DeviceEnrollmentCommitmentV1ProofKind            = "enrollment-commitment"
	DeviceEnrollmentCommitmentV1Method               = "POST"
	DeviceEnrollmentCommitmentV1RegisteredRoute      = "/agent/v1/enrollment/complete"
	DeviceEnrollmentPlatformPrefixProposalV1SchemaID = "urn:brewmdm:protocol:device-enrollment-platform-prefix-proposal:v1"
)

var uuidPattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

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
	keyBytes, err := decodeBase64(publicKey, DeviceEnrollmentCommitmentV1PublicKeyBytes)
	if err != nil || len(keyBytes) == 0 || keyBytes[0] != 4 {
		return false, ErrInvalidProtocol
	}
	x, y := elliptic.Unmarshal(elliptic.P256(), keyBytes)
	if x == nil {
		return false, ErrInvalidProtocol
	}
	r, s, err := decodeSignature(signature)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	digest := sha256.Sum256(message)
	return ecdsa.Verify(&ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, digest[:], r, s), nil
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
	_, _, err := decodeSignature(value.Signature)
	return err == nil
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

func decodeSignature(value string) (*big.Int, *big.Int, error) {
	raw, err := decodeBase64(value, DeviceEnrollmentCommitmentV1SignatureBytes)
	if err != nil {
		return nil, nil, err
	}
	half := len(raw) / 2
	r := new(big.Int).SetBytes(raw[:half])
	s := new(big.Int).SetBytes(raw[half:])
	order := elliptic.P256().Params().N
	if r.Sign() <= 0 || r.Cmp(order) >= 0 || s.Sign() <= 0 || s.Cmp(order) >= 0 || s.Cmp(new(big.Int).Rsh(new(big.Int).Set(order), 1)) > 0 {
		return nil, nil, ErrInvalidProtocol
	}
	return r, s, nil
}
func decodeUUID(value string) ([]byte, error) {
	if !uuidPattern.MatchString(value) {
		return nil, ErrInvalidProtocol
	}
	raw, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || uint64(len(raw)) != DeviceEnrollmentCommitmentV1UuidBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
func encodeUUID(raw []byte) (string, error) {
	if uint64(len(raw)) != DeviceEnrollmentCommitmentV1UuidBytes {
		return "", ErrInvalidProtocol
	}
	v := hex.EncodeToString(raw)
	return v[:8] + "-" + v[8:12] + "-" + v[12:16] + "-" + v[16:20] + "-" + v[20:], nil
}
func decodeBase64(value string, size uint64) ([]byte, error) {
	if strings.ContainsAny(value, "=+/ \n\r\t") {
		return nil, ErrInvalidProtocol
	}
	raw, err := base64.RawURLEncoding.Strict().DecodeString(value)
	if err != nil || uint64(len(raw)) != size || base64.RawURLEncoding.EncodeToString(raw) != value {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
func encodeBase64(raw []byte, size uint64) (string, error) {
	if uint64(len(raw)) != size {
		return "", ErrInvalidProtocol
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}
func unsigned64(value uint64) ([]byte, error) {
	raw := make([]byte, DeviceEnrollmentCommitmentV1UnsignedIntegerFrameBytes)
	for i := len(raw) - 1; i >= 0; i-- {
		raw[i] = byte(value)
		value >>= 8
	}
	if value != 0 {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
func readUnsigned64(raw []byte) (uint64, error) {
	if uint64(len(raw)) != DeviceEnrollmentCommitmentV1UnsignedIntegerFrameBytes {
		return 0, ErrInvalidProtocol
	}
	var result uint64
	for _, b := range raw {
		result = result<<8 | uint64(b)
	}
	if result > DeviceEnrollmentCommitmentV1MaximumSafeInteger {
		return 0, ErrInvalidProtocol
	}
	return result, nil
}
func frame(values [][]byte) ([]byte, error) {
	var result []byte
	for _, value := range values {
		length := len(value)
		encoded := make([]byte, DeviceEnrollmentCommitmentV1FrameLengthBytes)
		for i := len(encoded) - 1; i >= 0; i-- {
			encoded[i] = byte(length)
			length >>= 8
		}
		if length != 0 {
			return nil, ErrInvalidProtocol
		}
		result = append(result, encoded...)
		result = append(result, value...)
	}
	return result, nil
}
func parseFrames(raw []byte) ([][]byte, error) {
	return parseBoundedFrames(raw, int(DeviceEnrollmentCommitmentV1SignedFrames))
}

func parseBoundedFrames(raw []byte, limit int) ([][]byte, error) {
	var result [][]byte
	for offset := 0; offset < len(raw); {
		if len(result) == limit || offset+int(DeviceEnrollmentCommitmentV1FrameLengthBytes) > len(raw) {
			return nil, ErrInvalidProtocol
		}
		length := 0
		for _, b := range raw[offset : offset+int(DeviceEnrollmentCommitmentV1FrameLengthBytes)] {
			length = length*256 + int(b)
		}
		offset += int(DeviceEnrollmentCommitmentV1FrameLengthBytes)
		if offset+length > len(raw) {
			return nil, ErrInvalidProtocol
		}
		result = append(result, append([]byte(nil), raw[offset:offset+length]...))
		offset += length
	}
	return result, nil
}

func strictObject(raw []byte) (map[string]any, error) {
	if uint64(len(raw)) > DeviceEnrollmentCommitmentV1IngressBytes || !utf8.Valid(raw) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) {
		return nil, ErrInvalidProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := uint64(0)
	value, err := decodeJSONValue(decoder, 1, &nodes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	if _, err := decoder.Token(); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidProtocol
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	return object, nil
}
func decodeJSONValue(decoder *json.Decoder, depth uint64, nodes *uint64) (any, error) {
	if *nodes >= DeviceEnrollmentCommitmentV1AggregateJsonNodes || depth > DeviceEnrollmentCommitmentV1NestingDepth {
		return nil, ErrInvalidProtocol
	}
	*nodes++
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return token, nil
	}
	switch delimiter {
	case '{':
		result := map[string]any{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, ErrInvalidProtocol
			}
			if _, exists := result[key]; exists {
				return nil, ErrInvalidProtocol
			}
			value, err := decodeJSONValue(decoder, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			result[key] = value
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim('}') {
			return nil, ErrInvalidProtocol
		}
		return result, nil
	case '[':
		var result []any
		for decoder.More() {
			value, err := decodeJSONValue(decoder, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			result = append(result, value)
		}
		if end, err := decoder.Token(); err != nil || end != json.Delim(']') {
			return nil, ErrInvalidProtocol
		}
		return result, nil
	default:
		return nil, ErrInvalidProtocol
	}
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
