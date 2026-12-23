package deviceauthv2

// Dedicated pre-authorised enrollment codecs deliberately do not call BuildSignedBytes.
import (
	"bytes"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/json"
	"sort"
	"strconv"
	"unicode/utf16"
	"unicode/utf8"
)

const PreauthorisedPrepareRouteV2 = "/agent/v1/enrollment/preauthorized/prepare"
const PreauthorisedReconcileRouteV2 = "/agent/v1/enrollment/preauthorized/reconcile"
const preauthorisedPrepareDomainV2 = "brewmdm.pre-authorisation-prepare.v1"
const preauthorisedReconcileDomainV2 = "brewmdm.pre-authorisation-reconciliation-request.v1"
const preauthorisedResponseDomainV2 = "brewmdm.pre-authorisation-response.v1"
const preauthorisedRequestFramesV2 = 16
const preauthorisedResponseFramesV2 = 19

type PreauthorisedRequestV2 map[string]any
type PreauthorisedResponseV2 map[string]any

// DecodePreauthorisedEnrollmentTransportV2 strictly decodes either a
// pre-authorised enrollment message or device-enrollment approval provenance.
// Both branches share the enrollment ingress limits and duplicate-key preflight.
func DecodePreauthorisedEnrollmentTransportV2(raw []byte) (map[string]any, error) {
	value, err := decodeTransportJSONV2(raw, DeviceAuthenticationV2EnrollmentIngressBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	if _, hasMessageType := value["messageType"]; hasMessageType {
		if !validPreauthorisedEnrollmentTransportV2(value) {
			return nil, ErrInvalidProtocol
		}
		return value, nil
	}
	if err := ValidateDeviceEnrollmentApprovalProvenanceV1(value); err != nil {
		return nil, ErrInvalidProtocol
	}
	return value, nil
}

// ValidateDeviceEnrollmentApprovalProvenanceV1 closes the interactive and
// pre-authorised approval provenance branches.
func ValidateDeviceEnrollmentApprovalProvenanceV1(value map[string]any) error {
	if value["protocolVersion"] != json.Number("1") {
		return ErrInvalidProtocol
	}
	switch value["approvalSource"] {
	case "interactive":
		if !exactKeysV2(value, "protocolVersion", "approvalSource", "approvingOwnerUserId") ||
			!validUUIDFieldV2(value, "approvingOwnerUserId") {
			return ErrInvalidProtocol
		}
	case "pre-authorised":
		if !exactKeysV2(value, "protocolVersion", "approvalSource", "authorizationUseId") ||
			!validUUIDFieldV2(value, "authorizationUseId") {
			return ErrInvalidProtocol
		}
	default:
		return ErrInvalidProtocol
	}
	return nil
}

// canonicalJSONV2 emits RFC 8785 canonical JSON for the value subset frames 14,
// 17 and 18 carry. encoding/json is not usable here: it escapes HTML-significant
// scalars, orders members by UTF-8 bytes rather than UTF-16 code units, and
// copies a json.Number through verbatim in whatever form it arrived.
func canonicalJSONV2(value any) ([]byte, error) {
	var output bytes.Buffer
	if err := writeCanonicalJSONV2(&output, value); err != nil {
		return nil, err
	}
	return output.Bytes(), nil
}

func writeCanonicalJSONV2(output *bytes.Buffer, value any) error {
	switch typed := value.(type) {
	case nil:
		output.WriteString("null")
	case bool:
		if typed {
			output.WriteString("true")
		} else {
			output.WriteString("false")
		}
	case json.Number:
		text, ok := canonicalIntegerTextV2(typed)
		if !ok {
			return ErrInvalidProtocol
		}
		output.WriteString(text)
	case string:
		return writeCanonicalStringV2(output, typed)
	case []any:
		output.WriteByte('[')
		for index, element := range typed {
			if index > 0 {
				output.WriteByte(',')
			}
			if err := writeCanonicalJSONV2(output, element); err != nil {
				return err
			}
		}
		output.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Slice(keys, func(left, right int) bool { return lessCanonicalMemberV2(keys[left], keys[right]) })
		output.WriteByte('{')
		for index, key := range keys {
			if index > 0 {
				output.WriteByte(',')
			}
			if err := writeCanonicalStringV2(output, key); err != nil {
				return err
			}
			output.WriteByte(':')
			if err := writeCanonicalJSONV2(output, typed[key]); err != nil {
				return err
			}
		}
		output.WriteByte('}')
	default:
		return ErrInvalidProtocol
	}
	return nil
}

// canonicalIntegerTextV2 accepts only the canonical decimal form of an integer
// inside the safe-integer range; these frames carry no fractional value, so a
// leading zero, a sign or an exponent is a noncanonical encoding.
func canonicalIntegerTextV2(number json.Number) (string, bool) {
	parsed, err := strconv.ParseInt(string(number), 10, 64)
	if err != nil || strconv.FormatInt(parsed, 10) != string(number) ||
		parsed > int64(DeviceAuthenticationV2MaximumSafeInteger) ||
		parsed < -int64(DeviceAuthenticationV2MaximumSafeInteger) {
		return "", false
	}
	return string(number), true
}

// lessCanonicalMemberV2 orders member names by UTF-16 code unit, which Go's
// byte-wise string comparison does not reproduce above the basic plane.
func lessCanonicalMemberV2(left, right string) bool {
	leftUnits, rightUnits := utf16.Encode([]rune(left)), utf16.Encode([]rune(right))
	for index := 0; index < len(leftUnits) && index < len(rightUnits); index++ {
		if leftUnits[index] != rightUnits[index] {
			return leftUnits[index] < rightUnits[index]
		}
	}
	return len(leftUnits) < len(rightUnits)
}

func writeCanonicalStringV2(output *bytes.Buffer, value string) error {
	if !utf8.ValidString(value) {
		return ErrInvalidProtocol
	}
	const hexDigits = "0123456789abcdef"
	output.WriteByte('"')
	for _, scalar := range value {
		switch scalar {
		case '"':
			output.WriteString(`\"`)
		case '\\':
			output.WriteString(`\\`)
		case '\b':
			output.WriteString(`\b`)
		case '\f':
			output.WriteString(`\f`)
		case '\n':
			output.WriteString(`\n`)
		case '\r':
			output.WriteString(`\r`)
		case '\t':
			output.WriteString(`\t`)
		default:
			if scalar < 0x20 {
				output.WriteString(`\u00`)
				output.WriteByte(hexDigits[(scalar>>4)&0xf])
				output.WriteByte(hexDigits[scalar&0xf])
				continue
			}
			output.WriteRune(scalar)
		}
	}
	output.WriteByte('"')
	return nil
}

// preauthCanonicalFrameV2 decodes a canonical-JSON frame and proves the decoded
// value re-encodes to exactly those bytes.
func preauthCanonicalFrameV2(frame []byte) (any, bool) {
	decoder := json.NewDecoder(bytes.NewReader(frame))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		return nil, false
	}
	encoded, err := canonicalJSONV2(value)
	if err != nil || !bytes.Equal(encoded, frame) {
		return nil, false
	}
	return value, true
}

func preauthText(v any) (string, bool) { s, ok := v.(string); return s, ok && s != "" }

func preauthUUID(v any) ([]byte, bool) {
	s, ok := preauthText(v)
	if !ok {
		return nil, false
	}
	b, e := decodeUUID(s)
	return b, e == nil
}

func preauthFixed(v any, n uint64) ([]byte, bool) {
	s, ok := preauthText(v)
	if !ok {
		return nil, false
	}
	b, e := decodeBase64URL(s, n)
	return b, e == nil
}

// preauthPoint refuses anything that is not a validated 65-byte P-256 point.
func preauthPoint(v any) ([]byte, bool) {
	s, ok := preauthText(v)
	if !ok {
		return nil, false
	}
	if _, err := decodeP256PublicKey(s); err != nil {
		return nil, false
	}
	b, e := decodeBase64URL(s, DeviceAuthenticationV2PublicKeyBytes)
	return b, e == nil
}

// preauthEpoch accepts the epoch range 1..maximumSafeInteger. It deliberately
// does not reuse unixFieldV2, which caps at maximumUnixSeconds and would
// silently narrow the contract.
func preauthEpoch(v any) (uint64, bool) {
	number, ok := v.(json.Number)
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseUint(string(number), 10, 64)
	if err != nil || strconv.FormatUint(parsed, 10) != string(number) ||
		parsed < 1 || parsed > DeviceAuthenticationV2MaximumSafeInteger {
		return 0, false
	}
	return parsed, true
}

func preauthEpochs(v any) ([]byte, bool) {
	values, ok := v.([]any)
	if !ok || len(values) == 0 {
		return nil, false
	}
	previous := DeviceAuthenticationV2MaximumSafeInteger + 1
	for _, element := range values {
		current, ok := preauthEpoch(element)
		if !ok || current >= previous {
			return nil, false
		}
		previous = current
	}
	encoded, err := canonicalJSONV2(values)
	return encoded, err == nil
}

func preauthFingerprintBinds(fingerprint, publicKey []byte) bool {
	digest := sha256.Sum256(publicKey)
	return bytes.Equal(fingerprint, digest[:])
}

// preauthCoordinate holds the coordinate, proposal and key members every
// pre-authorised request and response frame vector carries in common.
type preauthCoordinate struct {
	instance, authorization, fingerprint, attempt, nonce, publicKey []byte
	variant, name                                                   string
}

func preauthCommonMembers(v map[string]any) (preauthCoordinate, bool) {
	var coordinate preauthCoordinate
	var ok bool
	if coordinate.instance, ok = preauthUUID(v["instanceId"]); !ok {
		return coordinate, false
	}
	if coordinate.authorization, ok = preauthUUID(v["authorizationId"]); !ok {
		return coordinate, false
	}
	if coordinate.fingerprint, ok = preauthFixed(v["keyFingerprint"], DeviceAuthenticationV2DigestBytes); !ok {
		return coordinate, false
	}
	if coordinate.attempt, ok = preauthFixed(v["prepareAttemptNonce"], DeviceAuthenticationV2CredentialBytes); !ok {
		return coordinate, false
	}
	if coordinate.nonce, ok = preauthFixed(v["requestNonce"], DeviceAuthenticationV2CredentialBytes); !ok {
		return coordinate, false
	}
	if coordinate.publicKey, ok = preauthPoint(v["publicKey"]); !ok {
		return coordinate, false
	}
	if !preauthFingerprintBinds(coordinate.fingerprint, coordinate.publicKey) {
		return coordinate, false
	}
	if !validEndpointUpdateVariantV2(v["endpointUpdateVariant"]) {
		return coordinate, false
	}
	if coordinate.variant, ok = preauthText(v["endpointUpdateVariant"]); !ok {
		return coordinate, false
	}
	if coordinate.name, ok = textFieldV2(v, "proposedDeviceName", DeviceAuthenticationV2DeviceNameUTF8Bytes); !ok {
		return coordinate, false
	}
	return coordinate, true
}

// preauthRequestFrames closes the request branch and returns its 16 frames.
// signed is false only for the parser, which reconstructs everything the frames
// carry and never sees the detached signature.
func preauthRequestFrames(v map[string]any, signed bool) ([][]byte, bool) {
	messageType, ok := preauthText(v["messageType"])
	if !ok {
		return nil, false
	}
	keys := []string{"messageType", "protocolVersion", "serializerVersion", "instanceId", "authorizationId",
		"keyFingerprint", "prepareAttemptNonce", "requestNonce", "endpointUpdateVariant", "proposedDeviceName",
		"publicKey", "trustedResponseSigningEpochs"}
	if signed {
		keys = append(keys, "signature")
	}
	mode, domain, route := "reconcile", preauthorisedReconcileDomainV2, PreauthorisedReconcileRouteV2
	switch messageType {
	case "preauthorized-prepare-initiation":
		if mode, ok = preauthText(v["prepareMode"]); !ok || (mode != "first" && mode != "recover") {
			return nil, false
		}
		domain, route = preauthorisedPrepareDomainV2, PreauthorisedPrepareRouteV2
		keys = append(keys, "prepareMode")
	case "preauthorized-reconciliation-request":
		if _, found := v["prepareMode"]; found {
			return nil, false
		}
	default:
		return nil, false
	}
	if v["protocolVersion"] != json.Number("2") || v["serializerVersion"] != json.Number("1") {
		return nil, false
	}
	capability := []byte{}
	if mode == "first" {
		if capability, ok = preauthFixed(v["preAuthorization"], DeviceAuthenticationV2CredentialBytes); !ok {
			return nil, false
		}
		keys = append(keys, "preAuthorization")
	} else if _, found := v["preAuthorization"]; found {
		return nil, false
	}
	if !exactKeysV2(v, keys...) {
		return nil, false
	}
	if signed && !validSignatureFieldV2(v, "signature") {
		return nil, false
	}
	coordinate, ok := preauthCommonMembers(v)
	if !ok {
		return nil, false
	}
	epochs, ok := preauthEpochs(v["trustedResponseSigningEpochs"])
	if !ok {
		return nil, false
	}
	return [][]byte{
		[]byte(domain), {2}, {1}, []byte("POST"), []byte(route), []byte(mode),
		coordinate.instance, coordinate.authorization, coordinate.fingerprint, coordinate.attempt, coordinate.nonce,
		[]byte(coordinate.variant), []byte(coordinate.name), coordinate.publicKey, epochs, capability,
	}, true
}

func BuildPreauthorisedRequestSignedBytesV2(v PreauthorisedRequestV2) ([]byte, error) {
	frames, ok := preauthRequestFrames(v, true)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	return concatenateFrames(frames)
}

func preauthUint64(value uint64) []byte {
	encoded := make([]byte, DeviceAuthenticationV2UnsignedIntegerFrameBytes)
	for index := len(encoded) - 1; index >= 0; index-- {
		encoded[index] = byte(value)
		value >>= 8
	}
	return encoded
}

func validPreauthorisedDispositionV2(value string) bool {
	return value == "replayable" || value == "terminal-consumed" ||
		value == "revoked" || value == "terminal-without-binding"
}

// validPreauthorisedClaimCreatedV2 closes the claim-created object, including
// where it is nested inside a reserved-live continuation.
func validPreauthorisedClaimCreatedV2(value any) bool {
	object, ok := value.(map[string]any)
	if !ok {
		return false
	}
	keys := append([]string{"messageType", "protocolVersion", "claimId", "authorizationUseId", "claimSecret", "expiresAt"},
		enrollmentProofKeysV2("challengeExpiresAt")...)
	return exactKeysV2(object, keys...) && object["messageType"] == "preauthorized-claim-created" &&
		protocolVersionV2(object) && validUUIDFieldV2(object, "claimId") &&
		validUUIDFieldV2(object, "authorizationUseId") &&
		validFixedFieldV2(object, "claimSecret", DeviceAuthenticationV2CredentialBytes) &&
		validUnixFieldV2(object, "expiresAt") && validEnrollmentProofV2(object, "challengeExpiresAt")
}

func validPreauthorisedCompletionChallengeV2(value any) bool {
	object, ok := value.(map[string]any)
	if !ok {
		return false
	}
	keys := append([]string{"messageType", "protocolVersion", "claimId"}, enrollmentProofKeysV2("challengeExpiresAt")...)
	return exactKeysV2(object, keys...) && object["messageType"] == "claim-consumption-challenge" &&
		protocolVersionV2(object) && validUUIDFieldV2(object, "claimId") &&
		validEnrollmentProofV2(object, "challengeExpiresAt")
}

func validPreauthorisedApprovedMembersV2(object map[string]any) bool {
	return validUUIDFieldV2(object, "claimId") && validUUIDFieldV2(object, "authorizationUseId") &&
		validUUIDFieldV2(object, "deviceId") && validUUIDFieldV2(object, "keyId") &&
		validFixedFieldV2(object, "claimSecret", DeviceAuthenticationV2CredentialBytes)
}

// validPreauthorisedContinuationV2 closes all four replay continuation phases.
func validPreauthorisedContinuationV2(value any) bool {
	object, ok := value.(map[string]any)
	if !ok {
		return false
	}
	phase, ok := preauthText(object["phase"])
	if !ok {
		return false
	}
	switch phase {
	case "bound-active":
		return exactKeysV2(object, "phase")
	case "reserved-live":
		return exactKeysV2(object, "phase", "claimCreated") && validPreauthorisedClaimCreatedV2(object["claimCreated"])
	case "approved-awaiting-completion-challenge":
		return exactKeysV2(object, "phase", "claimId", "authorizationUseId", "deviceId", "keyId", "claimSecret") &&
			validPreauthorisedApprovedMembersV2(object)
	case "approved-completion-challenge-live":
		return exactKeysV2(object, "phase", "claimId", "authorizationUseId", "deviceId", "keyId", "claimSecret", "completionChallenge") &&
			validPreauthorisedApprovedMembersV2(object) &&
			validPreauthorisedCompletionChallengeV2(object["completionChallenge"])
	default:
		return false
	}
}

func validPreauthorisedRepairV2(value any) bool {
	object, ok := value.(map[string]any)
	if !ok {
		return false
	}
	return exactKeysV2(object, "repairLinkId", "successorAuthorizationId") &&
		validUUIDFieldV2(object, "repairLinkId") && validUUIDFieldV2(object, "successorAuthorizationId")
}

// preauthResponseFrames closes the response branch and returns its 19 frames.
func preauthResponseFrames(v map[string]any, signed bool) ([][]byte, bool) {
	messageType, ok := preauthText(v["messageType"])
	if !ok {
		return nil, false
	}
	mode, ok := preauthText(v["requestMode"])
	if !ok {
		return nil, false
	}
	reconcile := messageType == "preauthorized-reconciliation-disposition"
	switch {
	case messageType == "preauthorized-prepare-created":
		if mode != "first" && mode != "recover" {
			return nil, false
		}
	case reconcile:
		if mode != "reconcile" {
			return nil, false
		}
	default:
		return nil, false
	}
	if v["protocolVersion"] != json.Number("2") || v["serializerVersion"] != json.Number("1") {
		return nil, false
	}
	disposition, ok := preauthText(v["disposition"])
	if !ok || !validPreauthorisedDispositionV2(disposition) {
		return nil, false
	}
	keys := []string{"messageType", "protocolVersion", "serializerVersion", "instanceId", "authorizationId",
		"keyFingerprint", "prepareAttemptNonce", "requestNonce", "endpointUpdateVariant", "proposedDeviceName",
		"publicKey", "requestMode", "disposition", "signingKeyEpoch"}
	if signed {
		keys = append(keys, "serverSignature")
	}
	outcome := []byte{}
	if !reconcile {
		text, ok := preauthText(v["prepareOutcome"])
		if !ok || (text != "binding-committed" && text != "terminal-without-binding") {
			return nil, false
		}
		outcome, keys = []byte(text), append(keys, "prepareOutcome")
	}
	continuation := []byte{}
	if value, found := v["continuation"]; found {
		if disposition != "replayable" || !validPreauthorisedContinuationV2(value) {
			return nil, false
		}
		encoded, err := canonicalJSONV2(value)
		if err != nil {
			return nil, false
		}
		continuation, keys = encoded, append(keys, "continuation")
	} else if disposition == "replayable" {
		return nil, false
	}
	repair := []byte{}
	if value, found := v["repair"]; found {
		if !reconcile || disposition != "terminal-consumed" || !validPreauthorisedRepairV2(value) {
			return nil, false
		}
		encoded, err := canonicalJSONV2(value)
		if err != nil {
			return nil, false
		}
		repair, keys = encoded, append(keys, "repair")
	}
	if !exactKeysV2(v, keys...) {
		return nil, false
	}
	if signed && !validSignatureFieldV2(v, "serverSignature") {
		return nil, false
	}
	coordinate, ok := preauthCommonMembers(v)
	if !ok {
		return nil, false
	}
	epoch, ok := preauthEpoch(v["signingKeyEpoch"])
	if !ok {
		return nil, false
	}
	route := PreauthorisedPrepareRouteV2
	if reconcile {
		route = PreauthorisedReconcileRouteV2
	}
	return [][]byte{
		[]byte(preauthorisedResponseDomainV2), {2}, {1}, []byte(route), []byte(mode),
		coordinate.instance, coordinate.authorization, coordinate.fingerprint, coordinate.attempt, coordinate.nonce,
		[]byte(coordinate.variant), []byte(coordinate.name), coordinate.publicKey, []byte(messageType),
		outcome, []byte(disposition), preauthUint64(epoch), continuation, repair,
	}, true
}

func BuildPreauthorisedResponseSignedBytesV2(v PreauthorisedResponseV2) ([]byte, error) {
	frames, ok := preauthResponseFrames(v, true)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	return concatenateFrames(frames)
}

// validPreauthorisedClaimInitiationMembersV2 closes the member set and checks the
// members that v2 and v3 share. The presenter pair is optional as a whole: one
// member without the other is refused.
func validPreauthorisedClaimInitiationMembersV2(v map[string]any, extraKeys ...string) bool {
	keys := append([]string{"messageType", "protocolVersion", "endpointUpdateVariant", "proposedDeviceName",
		"publicKey", "preAuthorization"}, extraKeys...)
	_, hasSerialNumber := v["serialNumber"]
	_, hasHardwareUUID := v["hardwareUuid"]
	if hasSerialNumber || hasHardwareUUID {
		keys = append(keys, "serialNumber", "hardwareUuid")
		if !validTextKeyV2(v, "serialNumber", DeviceAuthenticationV2EnrollmentPresenterSerialNumberUTF8Bytes) ||
			!validUUIDFieldV2(v, "hardwareUuid") {
			return false
		}
	}
	return exactKeysV2(v, keys...) && validEndpointUpdateVariantV2(v["endpointUpdateVariant"]) &&
		validTextKeyV2(v, "proposedDeviceName", DeviceAuthenticationV2DeviceNameUTF8Bytes) &&
		validPublicKeyFieldV2(v, "publicKey") &&
		validFixedFieldV2(v, "preAuthorization", DeviceAuthenticationV2CredentialBytes)
}

func validPreauthorisedEnrollmentTransportV2(v map[string]any) bool {
	messageType, ok := preauthText(v["messageType"])
	if !ok {
		return false
	}
	switch messageType {
	case "preauthorized-claim-initiation":
		return protocolVersionV2(v) && validPreauthorisedClaimInitiationMembersV2(v)
	case "preauthorized-claim-created":
		return validPreauthorisedClaimCreatedV2(v)
	case "preauthorized-claim-refused":
		return exactKeysV2(v, "messageType", "protocolVersion", "reason") &&
			protocolVersionV2(v) && v["reason"] == "authorization-refused"
	case "preauthorized-prepare-initiation", "preauthorized-reconciliation-request":
		_, err := BuildPreauthorisedRequestSignedBytesV2(v)
		return err == nil
	case "preauthorized-prepare-created", "preauthorized-reconciliation-disposition":
		_, err := BuildPreauthorisedResponseSignedBytesV2(v)
		return err == nil
	default:
		return false
	}
}

func VerifyPreauthorisedRequestV2(v PreauthorisedRequestV2) (bool, error) {
	raw, err := BuildPreauthorisedRequestSignedBytesV2(v)
	if err != nil {
		return false, err
	}
	keyText, ok := preauthText(v["publicKey"])
	if !ok {
		return false, ErrInvalidProtocol
	}
	key, err := decodeP256PublicKey(keyText)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	signature, ok := preauthText(v["signature"])
	if !ok {
		return false, ErrInvalidProtocol
	}
	r, s, err := decodeP1363Signature(signature)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	sum := sha256.Sum256(raw)
	return ecdsa.Verify(key, sum[:], r, s), nil
}

func VerifyPreauthorisedResponseV2(publicKey string, v PreauthorisedResponseV2) (bool, error) {
	raw, err := BuildPreauthorisedResponseSignedBytesV2(v)
	if err != nil {
		return false, err
	}
	key, err := decodeP256PublicKey(publicKey)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	signature, ok := preauthText(v["serverSignature"])
	if !ok {
		return false, ErrInvalidProtocol
	}
	r, s, err := decodeP1363Signature(signature)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	sum := sha256.Sum256(raw)
	return ecdsa.Verify(key, sum[:], r, s), nil
}

// ParsePreauthorisedRequestSignedBytesV2 strictly decodes the dedicated 16-frame
// request codec. The decoded value is re-encoded and compared with the input, so
// a frame vector that does not reproduce its own bytes is refused.
func ParsePreauthorisedRequestSignedBytesV2(raw []byte) (PreauthorisedRequestV2, error) {
	f, err := parseFrames(raw)
	if err != nil || len(f) != preauthorisedRequestFramesV2 ||
		(string(f[0]) != preauthorisedPrepareDomainV2 && string(f[0]) != preauthorisedReconcileDomainV2) ||
		len(f[1]) != 1 || f[1][0] != byte(DeviceAuthenticationV2ProtocolVersion) ||
		len(f[2]) != 1 || f[2][0] != 1 || string(f[3]) != "POST" {
		return nil, ErrInvalidProtocol
	}
	reconcile := string(f[0]) == preauthorisedReconcileDomainV2
	mode := string(f[5])
	route := PreauthorisedPrepareRouteV2
	if reconcile {
		route = PreauthorisedReconcileRouteV2
	}
	if string(f[4]) != route || (!reconcile && mode != "first" && mode != "recover") ||
		(reconcile && mode != "reconcile") || !utf8.Valid(f[11]) || !utf8.Valid(f[12]) {
		return nil, ErrInvalidProtocol
	}
	instance, err := encodeUUID(f[6])
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	authorization, err := encodeUUID(f[7])
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	fingerprint, err := encodeBase64URL(f[8], DeviceAuthenticationV2DigestBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	attempt, err := encodeBase64URL(f[9], DeviceAuthenticationV2CredentialBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	nonce, err := encodeBase64URL(f[10], DeviceAuthenticationV2CredentialBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	publicKey, err := encodeBase64URL(f[13], DeviceAuthenticationV2PublicKeyBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	epochs, ok := preauthCanonicalFrameV2(f[14])
	if !ok {
		return nil, ErrInvalidProtocol
	}
	v := PreauthorisedRequestV2{
		"messageType": "preauthorized-prepare-initiation", "protocolVersion": json.Number("2"),
		"serializerVersion": json.Number("1"), "prepareMode": mode, "instanceId": instance,
		"authorizationId": authorization, "keyFingerprint": fingerprint, "prepareAttemptNonce": attempt,
		"requestNonce": nonce, "endpointUpdateVariant": string(f[11]), "proposedDeviceName": string(f[12]),
		"publicKey": publicKey, "trustedResponseSigningEpochs": epochs,
	}
	if reconcile {
		v["messageType"] = "preauthorized-reconciliation-request"
		delete(v, "prepareMode")
	}
	if mode == "first" {
		capability, err := encodeBase64URL(f[15], DeviceAuthenticationV2CredentialBytes)
		if err != nil {
			return nil, ErrInvalidProtocol
		}
		v["preAuthorization"] = capability
	} else if len(f[15]) != 0 {
		return nil, ErrInvalidProtocol
	}
	frames, ok := preauthRequestFrames(v, false)
	if !preauthFramesEqual(frames, ok, raw) {
		return nil, ErrInvalidProtocol
	}
	return v, nil
}

// ParsePreauthorisedResponseSignedBytesV2 strictly decodes the dedicated
// 19-frame response codec under the same decode-then-re-encode equality rule.
func ParsePreauthorisedResponseSignedBytesV2(raw []byte) (PreauthorisedResponseV2, error) {
	f, err := parseFrames(raw)
	if err != nil || len(f) != preauthorisedResponseFramesV2 ||
		string(f[0]) != preauthorisedResponseDomainV2 ||
		len(f[1]) != 1 || f[1][0] != byte(DeviceAuthenticationV2ProtocolVersion) ||
		len(f[2]) != 1 || f[2][0] != 1 {
		return nil, ErrInvalidProtocol
	}
	mode := string(f[4])
	reconcile := mode == "reconcile"
	route := PreauthorisedPrepareRouteV2
	if reconcile {
		route = PreauthorisedReconcileRouteV2
	}
	if string(f[3]) != route || !utf8.Valid(f[10]) || !utf8.Valid(f[11]) || (reconcile && len(f[14]) != 0) {
		return nil, ErrInvalidProtocol
	}
	instance, err := encodeUUID(f[5])
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	authorization, err := encodeUUID(f[6])
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	fingerprint, err := encodeBase64URL(f[7], DeviceAuthenticationV2DigestBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	attempt, err := encodeBase64URL(f[8], DeviceAuthenticationV2CredentialBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	nonce, err := encodeBase64URL(f[9], DeviceAuthenticationV2CredentialBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	publicKey, err := encodeBase64URL(f[12], DeviceAuthenticationV2PublicKeyBytes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	if uint64(len(f[16])) != DeviceAuthenticationV2UnsignedIntegerFrameBytes {
		return nil, ErrInvalidProtocol
	}
	epoch, err := decodeUnsigned64(f[16])
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	v := PreauthorisedResponseV2{
		"messageType": string(f[13]), "protocolVersion": json.Number("2"), "serializerVersion": json.Number("1"),
		"instanceId": instance, "authorizationId": authorization, "keyFingerprint": fingerprint,
		"prepareAttemptNonce": attempt, "requestNonce": nonce, "endpointUpdateVariant": string(f[10]),
		"proposedDeviceName": string(f[11]), "publicKey": publicKey, "requestMode": mode,
		"disposition": string(f[15]), "signingKeyEpoch": json.Number(strconv.FormatUint(epoch, 10)),
	}
	if !reconcile {
		v["prepareOutcome"] = string(f[14])
	}
	if len(f[17]) != 0 {
		continuation, ok := preauthCanonicalFrameV2(f[17])
		if !ok {
			return nil, ErrInvalidProtocol
		}
		v["continuation"] = continuation
	}
	if len(f[18]) != 0 {
		repair, ok := preauthCanonicalFrameV2(f[18])
		if !ok {
			return nil, ErrInvalidProtocol
		}
		v["repair"] = repair
	}
	frames, ok := preauthResponseFrames(v, false)
	if !preauthFramesEqual(frames, ok, raw) {
		return nil, ErrInvalidProtocol
	}
	return v, nil
}

// preauthFramesEqual proves the decoded value re-encodes to exactly the input.
func preauthFramesEqual(frames [][]byte, ok bool, raw []byte) bool {
	if !ok {
		return false
	}
	encoded, err := concatenateFrames(frames)
	return err == nil && bytes.Equal(encoded, raw)
}
