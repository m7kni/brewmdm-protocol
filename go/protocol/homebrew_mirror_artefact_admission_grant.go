package protocol

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	homebrewMirrorArtefactGrantFormulaNamePatternV1 = regexp.MustCompile(HomebrewMirrorArtefactAdmissionGrantV1FormulaNamePattern)
	homebrewMirrorArtefactGrantBottleTagPatternV1   = regexp.MustCompile(HomebrewMirrorArtefactAdmissionGrantV1BottleTagPattern)
	homebrewMirrorArtefactGrantSHA256PatternV1      = regexp.MustCompile(HomebrewMirrorArtefactAdmissionGrantV1ArtefactSHA256Pattern)
	homebrewMirrorArtefactGrantSignaturePatternV1   = regexp.MustCompile(HomebrewMirrorArtefactAdmissionGrantV1P1363SignaturePattern)

	homebrewMirrorArtefactGrantIntegerMembersV1 = []string{
		"protocolVersion",
		"assignmentRevision",
		"signingKeyEpoch",
		"issuedAt",
		"expiresAt",
	}

	homebrewMirrorArtefactGrantStringMembersV1 = []string{
		"schemaId",
		"grantId",
		"instanceId",
		"deviceId",
		"operationId",
		"deliveryAttemptId",
		"offerDigest",
		"operation",
		"materialisationJobId",
		"materialisationJobDigest",
		"assignmentId",
		"assignmentDigest",
		"materialisationPlanId",
		"materialisationPlanDigest",
		"formulaName",
		"bottleTag",
		"artefactSha256",
		"mirrorUrl",
		"signature",
	}
)

// HomebrewMirrorArtefactAdmissionGrantTrustV1 is the pinned per-instance P-256
// policy signing root state used to verify a signed mirror admission grant
// offline.
type HomebrewMirrorArtefactAdmissionGrantTrustV1 struct {
	InstanceID            string
	DeviceID              string
	PolicyKeyEpoch        uint64
	PolicyRootPublicKey   string
	PolicyRootFingerprint string
}

// ValidHomebrewMirrorArtefactAdmissionGrantV1 validates an already-decoded
// signed grant, including the lifetime ceiling and low-S IEEE-P1363 signature
// form. Wire input must go through DecodeHomebrewMirrorArtefactAdmissionGrantV1,
// which also enforces raw JSON bounds, plain member names, canonical integers
// and duplicate-key refusal.
func ValidHomebrewMirrorArtefactAdmissionGrantV1(value HomebrewMirrorArtefactAdmissionGrantV1) bool {
	if !validHomebrewMirrorArtefactGrantUnsignedV1(value) {
		return false
	}
	_, err := decodeGrantSignatureBytesV1(value.Signature)
	return err == nil
}

// DecodeHomebrewMirrorArtefactAdmissionGrantV1 strictly decodes one signed
// mirror admission grant from its original wire bytes.
func DecodeHomebrewMirrorArtefactAdmissionGrantV1(raw []byte) (HomebrewMirrorArtefactAdmissionGrantV1, error) {
	if !validHomebrewMirrorArtefactGrantRawV1(raw) {
		return HomebrewMirrorArtefactAdmissionGrantV1{}, ErrInvalidProtocol
	}
	value, err := decodeHomebrewMirrorJSONV1[HomebrewMirrorArtefactAdmissionGrantV1](raw)
	if err != nil || !ValidHomebrewMirrorArtefactAdmissionGrantV1(value) {
		return HomebrewMirrorArtefactAdmissionGrantV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// EncodeHomebrewMirrorArtefactAdmissionGrantV1 validates and encodes one signed
// mirror admission grant in the generated field order without HTML escaping.
func EncodeHomebrewMirrorArtefactAdmissionGrantV1(value HomebrewMirrorArtefactAdmissionGrantV1) ([]byte, error) {
	if !ValidHomebrewMirrorArtefactAdmissionGrantV1(value) {
		return nil, ErrInvalidProtocol
	}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return nil, ErrInvalidProtocol
	}
	raw := bytes.TrimSuffix(output.Bytes(), []byte("\n"))
	if !validHomebrewMirrorArtefactGrantRawV1(raw) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// BuildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1 builds the exact
// 23-frame binary preimage covered by the ES256 signature. It validates every
// signed field (including the lifetime cap) without requiring Signature to be
// populated, so producers can build the preimage before signing.
func BuildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(value HomebrewMirrorArtefactAdmissionGrantV1) ([]byte, error) {
	if !validHomebrewMirrorArtefactGrantUnsignedV1(value) {
		return nil, ErrInvalidProtocol
	}
	grantID, err := decodeGrantUUIDBytesV1(value.GrantID)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	instanceID, err := decodeGrantUUIDBytesV1(value.InstanceID)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	deviceID, err := decodeGrantUUIDBytesV1(value.DeviceID)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	operationID, err := decodeGrantUUIDBytesV1(value.OperationID)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	deliveryAttemptID, err := decodeGrantUUIDBytesV1(value.DeliveryAttemptID)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	offerDigest, err := decodeGrantSHA256Base64URLBytesV1(value.OfferDigest)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	materialisationJobID, err := decodeGrantUUIDBytesV1(value.MaterialisationJobID)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	materialisationJobDigest, err := decodeGrantSHA256Base64URLBytesV1(value.MaterialisationJobDigest)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	assignmentID, err := decodeGrantUUIDBytesV1(value.AssignmentID)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	assignmentRevision, err := encodeGrantUnsigned64BytesV1(value.AssignmentRevision)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	assignmentDigest, err := decodeGrantSHA256Base64URLBytesV1(value.AssignmentDigest)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	materialisationPlanID, err := decodeGrantUUIDBytesV1(value.MaterialisationPlanID)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	materialisationPlanDigest, err := decodeGrantSHA256Base64URLBytesV1(value.MaterialisationPlanDigest)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	artefactSHA256, err := decodeGrantArtefactSHA256BytesV1(value.ArtefactSHA256)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	signingKeyEpoch, err := encodeGrantUnsigned64BytesV1(value.SigningKeyEpoch)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	issuedAt, err := encodeGrantUnsigned64BytesV1(value.IssuedAt)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	expiresAt, err := encodeGrantUnsigned64BytesV1(value.ExpiresAt)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	return concatenateGrantFramesV1([][]byte{
		[]byte(HomebrewMirrorArtefactAdmissionGrantV1Domain),
		{byte(value.ProtocolVersion)},
		grantID,
		instanceID,
		deviceID,
		operationID,
		deliveryAttemptID,
		offerDigest,
		[]byte(value.Operation),
		materialisationJobID,
		materialisationJobDigest,
		assignmentID,
		assignmentRevision,
		assignmentDigest,
		materialisationPlanID,
		materialisationPlanDigest,
		[]byte(value.FormulaName),
		[]byte(value.BottleTag),
		artefactSHA256,
		[]byte(value.MirrorURL),
		signingKeyEpoch,
		issuedAt,
		expiresAt,
	})
}

// VerifyHomebrewMirrorArtefactAdmissionGrantSignatureV1 verifies the grant's
// low-S IEEE-P1363 ES256 signature against publicKey over its 23-frame binary
// preimage. It does not check clock bounds or pinned instance/device/epoch
// bindings; use VerifyHomebrewMirrorArtefactAdmissionGrantV1 for full offline
// verification.
func VerifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(publicKey string, grant HomebrewMirrorArtefactAdmissionGrantV1) (bool, error) {
	if !ValidHomebrewMirrorArtefactAdmissionGrantV1(grant) {
		return false, ErrInvalidProtocol
	}
	signedBytes, err := BuildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(grant)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	return verifySignature(publicKey, grant.Signature, signedBytes)
}

// VerifyHomebrewMirrorArtefactAdmissionGrantV1 verifies a grant offline against
// pinned policy signing trust and an effective Unix-second clock. It enforces
// structural validity, low-S signature form, lifetime cap, half-open expiry
// (nowUnixSeconds < expiresAt), future-issue skew allowance
// (issuedAt <= nowUnixSeconds + maximumClockSkewSeconds), pinned trust
// integrity and instance/device/epoch binding, and ES256 verification.
func VerifyHomebrewMirrorArtefactAdmissionGrantV1(
	grant HomebrewMirrorArtefactAdmissionGrantV1,
	trust HomebrewMirrorArtefactAdmissionGrantTrustV1,
	nowUnixSeconds uint64,
) (bool, error) {
	if !ValidHomebrewMirrorArtefactAdmissionGrantV1(grant) ||
		nowUnixSeconds > HomebrewMirrorArtefactAdmissionGrantV1MaximumTimestampSeconds {
		return false, ErrInvalidProtocol
	}
	if _, err := decodeGrantUUIDBytesV1(trust.InstanceID); err != nil {
		return false, ErrInvalidProtocol
	}
	if _, err := decodeGrantUUIDBytesV1(trust.DeviceID); err != nil {
		return false, ErrInvalidProtocol
	}
	if trust.PolicyKeyEpoch < 1 || trust.PolicyKeyEpoch > HomebrewMirrorArtefactAdmissionGrantV1MaximumSafeInteger {
		return false, ErrInvalidProtocol
	}
	if _, err := decodeGrantSHA256Base64URLBytesV1(trust.PolicyRootFingerprint); err != nil {
		return false, ErrInvalidProtocol
	}
	fingerprint, err := ComputePolicyKeyFingerprintV2(trust.PolicyRootPublicKey)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	if fingerprint != trust.PolicyRootFingerprint ||
		grant.InstanceID != trust.InstanceID ||
		grant.DeviceID != trust.DeviceID ||
		grant.SigningKeyEpoch != trust.PolicyKeyEpoch {
		return false, nil
	}
	if nowUnixSeconds >= grant.ExpiresAt {
		return false, nil
	}
	if grant.IssuedAt > nowUnixSeconds &&
		grant.IssuedAt-nowUnixSeconds > HomebrewMirrorArtefactAdmissionGrantV1MaximumClockSkewSeconds {
		return false, nil
	}
	return VerifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(trust.PolicyRootPublicKey, grant)
}

func validHomebrewMirrorArtefactGrantUnsignedV1(value HomebrewMirrorArtefactAdmissionGrantV1) bool {
	if value.SchemaID != HomebrewMirrorArtefactAdmissionGrantV1SchemaID ||
		value.ProtocolVersion != HomebrewMirrorArtefactAdmissionGrantV1ProtocolVersion {
		return false
	}
	for _, id := range []string{
		value.GrantID,
		value.InstanceID,
		value.DeviceID,
		value.OperationID,
		value.DeliveryAttemptID,
		value.MaterialisationJobID,
		value.AssignmentID,
		value.MaterialisationPlanID,
	} {
		if _, err := decodeGrantUUIDBytesV1(id); err != nil {
			return false
		}
	}
	for _, digest := range []string{
		value.OfferDigest,
		value.MaterialisationJobDigest,
		value.AssignmentDigest,
		value.MaterialisationPlanDigest,
	} {
		if _, err := decodeGrantSHA256Base64URLBytesV1(digest); err != nil {
			return false
		}
	}
	if !validGrantOperationV1(value.Operation) ||
		value.AssignmentRevision < 1 || value.AssignmentRevision > HomebrewMirrorArtefactAdmissionGrantV1MaximumSafeInteger ||
		!validGrantFormulaNameV1(value.FormulaName) ||
		!validGrantBottleTagV1(value.BottleTag) ||
		!validGrantMirrorURLV1(value.MirrorURL) ||
		value.SigningKeyEpoch < 1 || value.SigningKeyEpoch > HomebrewMirrorArtefactAdmissionGrantV1MaximumSafeInteger ||
		value.IssuedAt > HomebrewMirrorArtefactAdmissionGrantV1MaximumTimestampSeconds ||
		value.ExpiresAt < 1 || value.ExpiresAt > HomebrewMirrorArtefactAdmissionGrantV1MaximumTimestampSeconds ||
		value.ExpiresAt <= value.IssuedAt ||
		value.ExpiresAt-value.IssuedAt > HomebrewMirrorArtefactAdmissionGrantV1MaximumLifetimeSeconds {
		return false
	}
	_, err := decodeGrantArtefactSHA256BytesV1(value.ArtefactSHA256)
	return err == nil
}

func validHomebrewMirrorArtefactGrantRawV1(raw []byte) bool {
	if uint64(len(raw)) > HomebrewMirrorArtefactAdmissionGrantV1IngressBytes ||
		bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) ||
		!utf8.Valid(raw) {
		return false
	}
	preflight := jsonPreflight{
		raw:              raw,
		maximumNodes:     int(HomebrewMirrorArtefactAdmissionGrantV1GrantAggregateJSONNodes),
		maximumDepth:     int(HomebrewMirrorArtefactAdmissionGrantV1NestingDepth),
		plainMemberNames: true,
	}
	if preflight.run() != nil {
		return false
	}
	object, ok := homebrewMirrorObjectV1(raw, homebrewMirrorArtefactAdmissionGrantFieldsV1)
	if !ok || !homebrewMirrorProtocolVersionRawV1(object["protocolVersion"]) {
		return false
	}
	for _, member := range homebrewMirrorArtefactGrantIntegerMembersV1 {
		if !canonicalHomebrewMirrorUnsignedMemberV1(object[member]) {
			return false
		}
	}
	for _, member := range homebrewMirrorArtefactGrantStringMembersV1 {
		trimmed := bytes.TrimSpace(object[member])
		if len(trimmed) < 2 || trimmed[0] != '"' {
			return false
		}
	}
	return true
}

func validGrantOperationV1(value string) bool {
	return uint64(len(value)) <= HomebrewMirrorArtefactAdmissionGrantV1OperationUTF8Bytes &&
		(value == HomebrewMirrorArtefactAdmissionGrantV1OperationInstall ||
			value == HomebrewMirrorArtefactAdmissionGrantV1OperationUpgrade)
}

func validGrantFormulaNameV1(value string) bool {
	return uint64(len(value)) <= HomebrewMirrorArtefactAdmissionGrantV1FormulaNameUTF8Bytes &&
		homebrewMirrorArtefactGrantFormulaNamePatternV1.MatchString(value)
}

func validGrantBottleTagV1(value string) bool {
	return uint64(len(value)) <= HomebrewMirrorArtefactAdmissionGrantV1BottleTagUTF8Bytes &&
		homebrewMirrorArtefactGrantBottleTagPatternV1.MatchString(value)
}

func validGrantMirrorURLV1(value string) bool {
	if uint64(len(value)) > HomebrewMirrorArtefactAdmissionGrantV1MirrorURLUTF8Bytes ||
		!canonicalHomebrewMirrorURLV1(value, HomebrewMirrorArtefactAdmissionGrantV1MirrorURLUTF8Bytes) ||
		!strings.HasPrefix(value, "https://") {
		return false
	}
	return strings.Contains(value[len("https://"):], "/")
}

func decodeGrantUUIDBytesV1(value string) ([]byte, error) {
	if uint64(len(value)) != HomebrewMirrorArtefactAdmissionGrantV1UUIDUTF8Bytes || !operationUUIDV1.MatchString(value) {
		return nil, ErrInvalidProtocol
	}
	out, err := hex.DecodeString(strings.ReplaceAll(value, "-", ""))
	if err != nil || uint64(len(out)) != HomebrewMirrorArtefactAdmissionGrantV1UUIDBytes {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}

func decodeGrantSHA256Base64URLBytesV1(value string) ([]byte, error) {
	if uint64(len(value)) != HomebrewMirrorArtefactAdmissionGrantV1SHA256Base64URLUTF8Bytes {
		return nil, ErrInvalidProtocol
	}
	out, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || uint64(len(out)) != HomebrewMirrorArtefactAdmissionGrantV1SHA256Bytes || base64.RawURLEncoding.EncodeToString(out) != value {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}

func decodeGrantArtefactSHA256BytesV1(value string) ([]byte, error) {
	if uint64(len(value)) != HomebrewMirrorArtefactAdmissionGrantV1ArtefactSHA256HexUTF8Bytes ||
		!homebrewMirrorArtefactGrantSHA256PatternV1.MatchString(value) {
		return nil, ErrInvalidProtocol
	}
	out, err := hex.DecodeString(value)
	if err != nil || uint64(len(out)) != HomebrewMirrorArtefactAdmissionGrantV1SHA256Bytes {
		return nil, ErrInvalidProtocol
	}
	return out, nil
}

func decodeGrantSignatureBytesV1(value string) ([]byte, error) {
	if uint64(len(value)) != HomebrewMirrorArtefactAdmissionGrantV1P1363SignatureTextBytes ||
		!homebrewMirrorArtefactGrantSignaturePatternV1.MatchString(value) {
		return nil, ErrInvalidProtocol
	}
	raw, err := decodeP1363Signature(value)
	if err != nil || uint64(len(raw)) != HomebrewMirrorArtefactAdmissionGrantV1SignatureBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

func encodeGrantUnsigned64BytesV1(value uint64) ([]byte, error) {
	if HomebrewMirrorArtefactAdmissionGrantV1UnsignedIntegerFrameBytes != 8 {
		return nil, ErrInvalidProtocol
	}
	output := make([]byte, HomebrewMirrorArtefactAdmissionGrantV1UnsignedIntegerFrameBytes)
	binary.BigEndian.PutUint64(output, value)
	return output, nil
}

func concatenateGrantFramesV1(frames [][]byte) ([]byte, error) {
	if uint64(len(frames)) != HomebrewMirrorArtefactAdmissionGrantV1SignedFrames ||
		HomebrewMirrorArtefactAdmissionGrantV1FrameLengthBytes != 2 {
		return nil, ErrInvalidProtocol
	}
	limit := (uint64(1) << (HomebrewMirrorArtefactAdmissionGrantV1FrameLengthBytes * 8)) - 1
	total := 0
	for _, frame := range frames {
		if uint64(len(frame)) > limit {
			return nil, ErrInvalidProtocol
		}
		total += int(HomebrewMirrorArtefactAdmissionGrantV1FrameLengthBytes) + len(frame)
	}
	output := make([]byte, 0, total)
	for _, frame := range frames {
		var prefix [2]byte
		binary.BigEndian.PutUint16(prefix[:], uint16(len(frame)))
		output = append(output, prefix[:]...)
		output = append(output, frame...)
	}
	return output, nil
}
