package deviceauthv2

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
)

var locatorCodeCharacterPattern = regexp.MustCompile(`^[0-9A-HJKMNP-TV-Z]+$`)

// DecodeDeviceEnrollmentTransportV2 validates an entire v2 enrollment message before it
// reaches application-level processing.
func DecodeDeviceEnrollmentTransportV2(raw []byte) (map[string]any, error) {
	value, err := decodeTransportJSONV2(raw, DeviceAuthenticationV2EnrollmentIngressBytes)
	if err != nil || !validEnrollmentTransportV2(value) {
		return nil, ErrInvalidProtocol
	}
	return value, nil
}

// DecodeDeviceAuthenticationTransportV2 validates an entire v2 authentication message
// before it reaches application-level processing.
func DecodeDeviceAuthenticationTransportV2(raw []byte) (map[string]any, error) {
	value, err := decodeTransportJSONV2(raw, DeviceAuthenticationV2AuthenticationIngressBytes)
	if err != nil || !validAuthenticationTransportV2(value) {
		return nil, ErrInvalidProtocol
	}
	return value, nil
}

func decodeTransportJSONV2(raw []byte, maximumBytes uint64) (map[string]any, error) {
	return decodeTransportJSONV2WithMemberRules(raw, maximumBytes, false)
}

func decodeTransportJSONV2WithMemberRules(raw []byte, maximumBytes uint64, plainMemberNames bool) (map[string]any, error) {
	if uint64(len(raw)) > maximumBytes || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || !utf8.Valid(raw) {
		return nil, ErrInvalidProtocol
	}
	if err := (&deviceJSONPreflightV2{raw: raw, plainMemberNames: plainMemberNames}).run(); err != nil {
		return nil, ErrInvalidProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, ErrInvalidProtocol
	}
	var trailing any
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return nil, ErrInvalidProtocol
	}
	object, ok := value.(map[string]any)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	return object, nil
}

func validEnrollmentTransportV2(value map[string]any) bool {
	messageType, ok := textFieldV2(value, "messageType", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok || !protocolVersionV2(value) {
		return false
	}
	switch messageType {
	case "interactive-claim-initiation":
		return exactKeysV2(value, "messageType", "protocolVersion", "endpointUpdateVariant", "proposedDeviceName", "proposedPlacement", "publicKey") &&
			validEndpointUpdateVariantV2(value["endpointUpdateVariant"]) &&
			validTextKeyV2(value, "proposedDeviceName", DeviceAuthenticationV2DeviceNameUTF8Bytes) &&
			validNullableTextKeyV2(value, "proposedPlacement", DeviceAuthenticationV2PlacementUTF8Bytes) &&
			validPublicKeyFieldV2(value, "publicKey")
	case "interactive-claim-created":
		return exactKeysV2(value, append([]string{"messageType", "protocolVersion", "claimId", "claimSecret", "locatorCode", "verificationUri", "expiresAt"}, enrollmentProofKeysV2("challengeExpiresAt")...)...) &&
			validUUIDFieldV2(value, "claimId") && validFixedFieldV2(value, "claimSecret", DeviceAuthenticationV2CredentialBytes) &&
			validLocatorCodeFieldV2(value, "locatorCode") && validVerificationURIFieldV2(value, "verificationUri") &&
			validUnixFieldV2(value, "expiresAt") && validEnrollmentProofV2(value, "challengeExpiresAt")
	case "claim-consumption-challenge":
		return exactKeysV2(value, append([]string{"messageType", "protocolVersion", "claimId"}, enrollmentProofKeysV2("challengeExpiresAt")...)...) &&
			validUUIDFieldV2(value, "claimId") && validEnrollmentProofV2(value, "challengeExpiresAt")
	case "interactive-claim-status":
		status, ok := textFieldV2(value, "status", DeviceAuthenticationV2MethodAsciiBytes)
		return exactKeysV2(value, "messageType", "protocolVersion", "claimId", "status", "expiresAt") &&
			validUUIDFieldV2(value, "claimId") && ok && validClaimStatusV2(status) && validUnixFieldV2(value, "expiresAt")
	case "owner-approval-projection":
		return exactKeysV2(value, "messageType", "protocolVersion", "claimId", "locatorCode", "instanceId", "deviceId", "keyId", "keyFingerprint", "approvedDeviceName", "approvedPlacement", "expiresAt") &&
			validUUIDFieldV2(value, "claimId") && validUUIDFieldV2(value, "instanceId") && validUUIDFieldV2(value, "deviceId") && validUUIDFieldV2(value, "keyId") &&
			validFixedFieldV2(value, "keyFingerprint", DeviceAuthenticationV2DigestBytes) && validLocatorCodeFieldV2(value, "locatorCode") &&
			validTextKeyV2(value, "approvedDeviceName", DeviceAuthenticationV2DeviceNameUTF8Bytes) && validNullableTextKeyV2(value, "approvedPlacement", DeviceAuthenticationV2PlacementUTF8Bytes) &&
			validUnixFieldV2(value, "expiresAt")
	case "enrollment-completion":
		return exactKeysV2(value, "messageType", "protocolVersion", "claimId", "claimSecret", "challengeId", "deviceId", "keyId", "signature") &&
			validUUIDFieldV2(value, "claimId") && validUUIDFieldV2(value, "challengeId") && validUUIDFieldV2(value, "deviceId") && validUUIDFieldV2(value, "keyId") &&
			validFixedFieldV2(value, "claimSecret", DeviceAuthenticationV2CredentialBytes) && validSignatureFieldV2(value, "signature")
	case "preauthorized-claim-initiation", "preauthorized-claim-created", "preauthorized-claim-refused", "preauthorized-prepare-initiation", "preauthorized-prepare-created", "preauthorized-reconciliation-request", "preauthorized-reconciliation-disposition":
		return validPreauthorisedEnrollmentTransportV2(value)
	default:
		return false
	}
}

func validEndpointUpdateVariantV2(value any) bool {
	return value == string(EndpointUpdateVariantV1Test) || value == string(EndpointUpdateVariantV1Production)
}

func validAuthenticationTransportV2(value map[string]any) bool {
	messageType, ok := textFieldV2(value, "messageType", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok || !protocolVersionV2(value) {
		return false
	}
	switch messageType {
	case "proof-challenge":
		return exactKeysV2(value, append([]string{"messageType", "protocolVersion"}, proofKeysV2("expiresAt")...)...) && validProofV2(value, "expiresAt")
	case "proof-submission":
		return exactKeysV2(value, "messageType", "protocolVersion", "challenge", "challengeId", "deviceId", "keyId", "signature", "bodyDigest") &&
			validUUIDFieldV2(value, "challengeId") && validUUIDFieldV2(value, "deviceId") && validUUIDFieldV2(value, "keyId") &&
			validFixedFieldV2(value, "challenge", DeviceAuthenticationV2ChallengeBytes) && validSignatureFieldV2(value, "signature") && validFixedFieldV2(value, "bodyDigest", DeviceAuthenticationV2DigestBytes)
	case "device-session":
		return exactKeysV2(value, "messageType", "protocolVersion", "authorizationScheme", "sessionToken", "issuedAt", "idleExpiresAt", "expiresAt") &&
			value["authorizationScheme"] == "Bearer" && validFixedFieldV2(value, "sessionToken", DeviceAuthenticationV2CredentialBytes) &&
			validUnixFieldV2(value, "issuedAt") && validUnixFieldV2(value, "idleExpiresAt") && validUnixFieldV2(value, "expiresAt")
	default:
		return false
	}
}

func proofKeysV2(expiryKey string) []string {
	return []string{"proofKind", "challenge", "challengeId", "deviceId", "keyId", "method", "registeredRoute", "issuedAt", expiryKey, "bodyDigest", "instanceId"}
}

func enrollmentProofKeysV2(expiryKey string) []string { return proofKeysV2(expiryKey) }

func validEnrollmentProofV2(value map[string]any, expiryKey string) bool {
	return value["proofKind"] == "enrollment-key-possession" && value["method"] == "POST" && value["registeredRoute"] == "/agent/v1/enrollment/complete" && validProofV2(value, expiryKey)
}

func validProofV2(value map[string]any, expiryKey string) bool {
	issuedAt, ok := unixFieldV2(value, "issuedAt")
	if !ok {
		return false
	}
	expiresAt, ok := unixFieldV2(value, expiryKey)
	if !ok {
		return false
	}
	proofKind, ok := textFieldV2(value, "proofKind", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	instanceID, ok := textFieldV2(value, "instanceId", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	challenge, ok := textFieldV2(value, "challenge", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	challengeID, ok := textFieldV2(value, "challengeId", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	deviceID, ok := textFieldV2(value, "deviceId", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	keyID, ok := textFieldV2(value, "keyId", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	method, ok := textFieldV2(value, "method", DeviceAuthenticationV2MethodAsciiBytes)
	if !ok {
		return false
	}
	route, ok := textFieldV2(value, "registeredRoute", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	bodyDigest, ok := textFieldV2(value, "bodyDigest", DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	_, err := BuildSignedBytes(SignedEnvelope{
		ProtocolVersion: uint8(DeviceAuthenticationV2ProtocolVersion), InstanceID: instanceID, ProofKind: proofKind,
		Challenge: challenge, ChallengeID: challengeID, DeviceID: deviceID, KeyID: keyID, Method: method,
		RegisteredRoute: route, IssuedAt: issuedAt, ExpiresAt: expiresAt, BodyDigest: bodyDigest,
	})
	return err == nil
}

func protocolVersionV2(value map[string]any) bool {
	version, ok := unixFieldV2(value, "protocolVersion")
	return ok && version == DeviceAuthenticationV2ProtocolVersion
}

func validTextKeyV2(value map[string]any, key string, maximumBytes uint64) bool {
	_, ok := textFieldV2(value, key, maximumBytes)
	return ok
}

func validNullableTextKeyV2(value map[string]any, key string, maximumBytes uint64) bool {
	if value[key] == nil {
		return true
	}
	return validTextKeyV2(value, key, maximumBytes)
}

func validUUIDFieldV2(value map[string]any, key string) bool {
	field, ok := textFieldV2(value, key, DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	_, err := decodeUUID(field)
	return err == nil
}

func validFixedFieldV2(value map[string]any, key string, expectedBytes uint64) bool {
	field, ok := textFieldV2(value, key, DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	_, err := decodeBase64URL(field, expectedBytes)
	return err == nil
}

func validPublicKeyFieldV2(value map[string]any, key string) bool {
	field, ok := textFieldV2(value, key, DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	_, err := decodeP256PublicKey(field)
	return err == nil
}

func validSignatureFieldV2(value map[string]any, key string) bool {
	field, ok := textFieldV2(value, key, DeviceAuthenticationV2RegisteredRouteUTF8Bytes)
	if !ok {
		return false
	}
	_, _, err := decodeP1363Signature(field)
	return err == nil
}

func validLocatorCodeFieldV2(value map[string]any, key string) bool {
	field, ok := textFieldV2(value, key, DeviceAuthenticationV2LocatorCodeCharacters)
	return ok && uint64(len(field)) == DeviceAuthenticationV2LocatorCodeCharacters && locatorCodeCharacterPattern.MatchString(field)
}

func validVerificationURIFieldV2(value map[string]any, key string) bool {
	field, ok := textFieldV2(value, key, DeviceAuthenticationV2VerificationUriUTF8Bytes)
	if !ok || !strings.HasPrefix(field, "https://") || len(field) <= len("https://") {
		return false
	}
	for _, scalar := range field {
		if scalar <= 0x20 || (scalar >= 0x7f && scalar <= 0x9f) {
			return false
		}
	}
	return true
}

func validClaimStatusV2(value string) bool {
	return value == "pending" || value == "approved" || value == "rejected" || value == "expired" || value == "consumed"
}

func textFieldV2(value map[string]any, key string, maximumBytes uint64) (string, bool) {
	field, ok := value[key].(string)
	if !ok || field == "" || uint64(len([]byte(field))) > maximumBytes || containsControlCharacterV2(field) {
		return "", false
	}
	return field, true
}

func containsControlCharacterV2(value string) bool {
	for _, scalar := range value {
		if scalar <= 0x1f || (scalar >= 0x7f && scalar <= 0x9f) {
			return true
		}
	}
	return false
}

func unixFieldV2(value map[string]any, key string) (uint64, bool) {
	field, ok := value[key].(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseFloat(field.String(), 64)
	if err != nil || math.IsInf(parsed, 0) || math.IsNaN(parsed) || math.Trunc(parsed) != parsed || parsed < 0 ||
		parsed > float64(DeviceAuthenticationV2MaximumSafeInteger) || parsed > float64(DeviceAuthenticationV2MaximumUnixSeconds) {
		return 0, false
	}
	return uint64(parsed), true
}

func validUnixFieldV2(value map[string]any, key string) bool {
	_, ok := unixFieldV2(value, key)
	return ok
}

func exactKeysV2(value map[string]any, expected ...string) bool {
	if len(value) != len(expected) {
		return false
	}
	for _, key := range expected {
		if _, ok := value[key]; !ok {
			return false
		}
	}
	return true
}

// deviceJSONPreflightV2 applies the v2 limits to a transport message. Every number
// that a v2 message carries is an integer, so any other spelling is refused.
type deviceJSONPreflightV2 struct {
	raw              []byte
	plainMemberNames bool
}

func (p *deviceJSONPreflightV2) run() error {
	rules := strictjson.Preflight{
		MaximumDepth:             DeviceAuthenticationV2NestingDepth,
		MaximumNodes:             DeviceAuthenticationV2AggregateJsonNodes,
		PlainMemberNames:         p.plainMemberNames,
		CanonicalUnsignedNumbers: true,
	}
	if !rules.Valid(p.raw) {
		return ErrInvalidProtocol
	}
	return nil
}
