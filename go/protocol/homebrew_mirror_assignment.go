package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

var homebrewMirrorRFC3339PatternV1 = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-]([0-9]{2}):([0-9]{2}))$`)

type homebrewMirrorAssignmentPartialIdentityV1 struct {
	InstanceID                string
	AssignmentID              string
	AssignmentRevision        uint64
	MaterialisationPlanID     string
	MaterialisationPlanDigest string
	AssignmentDigest          string
}

// ValidHomebrewMirrorAssignmentV1 validates an already-decoded assignment.
// DecodeHomebrewMirrorAssignmentV1 must be used for wire input because this
// value-level helper cannot observe duplicate members or raw JSON limits.
func ValidHomebrewMirrorAssignmentV1(value HomebrewMirrorAssignmentV1) bool {
	return value.SchemaID == HomebrewMirrorAssignmentV1SchemaID &&
		value.ProtocolVersion == HomebrewMirrorAssignmentV1ProtocolVersion &&
		validHomebrewMirrorUUIDV1(value.InstanceID) &&
		validHomebrewMirrorUUIDV1(value.AssignmentID) &&
		validHomebrewMirrorAssignmentRevisionV1(value.AssignmentRevision) &&
		validHomebrewMirrorUUIDV1(value.MaterialisationPlanID) &&
		validHomebrewMirrorSHA256Base64URLV1(value.MaterialisationPlanDigest) &&
		ValidHomebrewMirrorConfigurationV1(value.Configuration)
}

// ValidHomebrewMirrorAssignmentReceiptV1 validates an already-decoded
// durable-retention receipt.
func ValidHomebrewMirrorAssignmentReceiptV1(value HomebrewMirrorAssignmentReceiptV1) bool {
	return value.SchemaID == HomebrewMirrorAssignmentReceiptV1SchemaID &&
		value.ProtocolVersion == HomebrewMirrorAssignmentV1ProtocolVersion &&
		validHomebrewMirrorUUIDV1(value.ReceiptID) &&
		validHomebrewMirrorUUIDV1(value.InstanceID) &&
		validHomebrewMirrorUUIDV1(value.DeviceID) &&
		validHomebrewMirrorUUIDV1(value.AssignmentID) &&
		validHomebrewMirrorAssignmentRevisionV1(value.AssignmentRevision) &&
		validHomebrewMirrorUUIDV1(value.MaterialisationPlanID) &&
		validHomebrewMirrorSHA256Base64URLV1(value.MaterialisationPlanDigest) &&
		validHomebrewMirrorSHA256Base64URLV1(value.AssignmentDigest) &&
		validHomebrewMirrorRFC3339V1(value.RetainedAt)
}

// ValidHomebrewMirrorEffectiveReportV1 validates an already-decoded effective
// state transition report. The state vocabulary is deliberately closed.
func ValidHomebrewMirrorEffectiveReportV1(value HomebrewMirrorEffectiveReportV1) bool {
	return value.SchemaID == HomebrewMirrorEffectiveReportV1SchemaID &&
		value.ProtocolVersion == HomebrewMirrorAssignmentV1ProtocolVersion &&
		validHomebrewMirrorUUIDV1(value.ReportID) &&
		validHomebrewMirrorUUIDV1(value.InstanceID) &&
		validHomebrewMirrorUUIDV1(value.DeviceID) &&
		(value.EffectiveState == HomebrewMirrorEffectiveStateSelectedV1 ||
			value.EffectiveState == HomebrewMirrorEffectiveStateClearedV1) &&
		validHomebrewMirrorUUIDV1(value.AssignmentID) &&
		validHomebrewMirrorAssignmentRevisionV1(value.AssignmentRevision) &&
		validHomebrewMirrorUUIDV1(value.MaterialisationPlanID) &&
		validHomebrewMirrorSHA256Base64URLV1(value.MaterialisationPlanDigest) &&
		validHomebrewMirrorSHA256Base64URLV1(value.AssignmentDigest) &&
		validHomebrewMirrorRFC3339V1(value.TransitionedAt)
}

// DecodeHomebrewMirrorAssignmentV1 strictly decodes one assignment body.
func DecodeHomebrewMirrorAssignmentV1(raw []byte) (HomebrewMirrorAssignmentV1, error) {
	if !validHomebrewMirrorRawV1(
		raw,
		HomebrewMirrorAssignmentV1AssignmentIngressBytes,
		HomebrewMirrorAssignmentV1AssignmentAggregateJSONNodes,
		homebrewMirrorAssignmentFieldsV1,
	) {
		return HomebrewMirrorAssignmentV1{}, ErrInvalidProtocol
	}
	object, ok := homebrewMirrorObjectV1(raw, homebrewMirrorAssignmentFieldsV1)
	if !ok || !canonicalHomebrewMirrorUnsignedMemberV1(object["protocolVersion"]) ||
		!canonicalHomebrewMirrorUnsignedMemberV1(object["assignmentRevision"]) ||
		!homebrewMirrorProtocolVersionRawV1(object["protocolVersion"]) {
		return HomebrewMirrorAssignmentV1{}, ErrInvalidProtocol
	}
	if _, err := DecodeHomebrewMirrorConfigurationV1(object["configuration"]); err != nil {
		return HomebrewMirrorAssignmentV1{}, ErrInvalidProtocol
	}
	value, err := decodeHomebrewMirrorJSONV1[HomebrewMirrorAssignmentV1](raw)
	if err != nil || !ValidHomebrewMirrorAssignmentV1(value) {
		return HomebrewMirrorAssignmentV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// DecodeHomebrewMirrorAssignmentReceiptV1 strictly decodes one retention
// receipt body.
func DecodeHomebrewMirrorAssignmentReceiptV1(raw []byte) (HomebrewMirrorAssignmentReceiptV1, error) {
	if !validHomebrewMirrorRawV1(
		raw,
		HomebrewMirrorAssignmentV1ReportIngressBytes,
		HomebrewMirrorAssignmentV1ReportAggregateJSONNodes,
		homebrewMirrorAssignmentReceiptFieldsV1,
	) {
		return HomebrewMirrorAssignmentReceiptV1{}, ErrInvalidProtocol
	}
	object, ok := homebrewMirrorObjectV1(raw, homebrewMirrorAssignmentReceiptFieldsV1)
	if !ok || !canonicalHomebrewMirrorUnsignedMemberV1(object["protocolVersion"]) ||
		!canonicalHomebrewMirrorUnsignedMemberV1(object["assignmentRevision"]) ||
		!homebrewMirrorProtocolVersionRawV1(object["protocolVersion"]) {
		return HomebrewMirrorAssignmentReceiptV1{}, ErrInvalidProtocol
	}
	value, err := decodeHomebrewMirrorJSONV1[HomebrewMirrorAssignmentReceiptV1](raw)
	if err != nil || !ValidHomebrewMirrorAssignmentReceiptV1(value) {
		return HomebrewMirrorAssignmentReceiptV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// DecodeHomebrewMirrorEffectiveReportV1 strictly decodes one selected or
// cleared effective-state report.
func DecodeHomebrewMirrorEffectiveReportV1(raw []byte) (HomebrewMirrorEffectiveReportV1, error) {
	if !validHomebrewMirrorRawV1(
		raw,
		HomebrewMirrorAssignmentV1ReportIngressBytes,
		HomebrewMirrorAssignmentV1ReportAggregateJSONNodes,
		homebrewMirrorEffectiveReportFieldsV1,
	) {
		return HomebrewMirrorEffectiveReportV1{}, ErrInvalidProtocol
	}
	object, ok := homebrewMirrorObjectV1(raw, homebrewMirrorEffectiveReportFieldsV1)
	if !ok || !canonicalHomebrewMirrorUnsignedMemberV1(object["protocolVersion"]) ||
		!canonicalHomebrewMirrorUnsignedMemberV1(object["assignmentRevision"]) ||
		!homebrewMirrorProtocolVersionRawV1(object["protocolVersion"]) {
		return HomebrewMirrorEffectiveReportV1{}, ErrInvalidProtocol
	}
	value, err := decodeHomebrewMirrorJSONV1[HomebrewMirrorEffectiveReportV1](raw)
	if err != nil || !ValidHomebrewMirrorEffectiveReportV1(value) {
		return HomebrewMirrorEffectiveReportV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// EncodeHomebrewMirrorAssignmentV1 encodes a validated assignment using the
// generated Go field order.
func EncodeHomebrewMirrorAssignmentV1(value HomebrewMirrorAssignmentV1) ([]byte, error) {
	if !ValidHomebrewMirrorAssignmentV1(value) {
		return nil, ErrInvalidProtocol
	}
	return encodeHomebrewMirrorJSONV1(value, HomebrewMirrorAssignmentV1AssignmentIngressBytes, HomebrewMirrorAssignmentV1AssignmentAggregateJSONNodes)
}

// EncodeHomebrewMirrorAssignmentReceiptV1 encodes a validated receipt.
func EncodeHomebrewMirrorAssignmentReceiptV1(value HomebrewMirrorAssignmentReceiptV1) ([]byte, error) {
	if !ValidHomebrewMirrorAssignmentReceiptV1(value) {
		return nil, ErrInvalidProtocol
	}
	return encodeHomebrewMirrorJSONV1(value, HomebrewMirrorAssignmentV1ReportIngressBytes, HomebrewMirrorAssignmentV1ReportAggregateJSONNodes)
}

// EncodeHomebrewMirrorEffectiveReportV1 encodes a validated selected or
// cleared report.
func EncodeHomebrewMirrorEffectiveReportV1(value HomebrewMirrorEffectiveReportV1) ([]byte, error) {
	if !ValidHomebrewMirrorEffectiveReportV1(value) {
		return nil, ErrInvalidProtocol
	}
	return encodeHomebrewMirrorJSONV1(value, HomebrewMirrorAssignmentV1ReportIngressBytes, HomebrewMirrorAssignmentV1ReportAggregateJSONNodes)
}

// HashHomebrewMirrorAssignmentBodyV1 hashes the exact supplied assignment
// body bytes. It intentionally does not decode, normalize, or re-serialize
// the body; callers can hash before decoding on an ingress path.
func HashHomebrewMirrorAssignmentBodyV1(raw []byte) string {
	digest := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(digest[:])
}

// ComputeHomebrewMirrorAssignmentDigestV1 computes the exact-body digest and
// rejects only an input that exceeds the assignment ingress bound. It does not
// decode or re-serialize the body.
func ComputeHomebrewMirrorAssignmentDigestV1(raw []byte) (string, error) {
	if uint64(len(raw)) > HomebrewMirrorAssignmentV1AssignmentIngressBytes {
		return "", ErrInvalidProtocol
	}
	return HashHomebrewMirrorAssignmentBodyV1(raw), nil
}

// VerifyHomebrewMirrorAssignmentDigestV1 compares a supplied digest with the
// SHA-256 of the exact supplied body bytes.
func VerifyHomebrewMirrorAssignmentDigestV1(raw []byte, digest string) bool {
	return uint64(len(raw)) <= HomebrewMirrorAssignmentV1AssignmentIngressBytes &&
		validHomebrewMirrorSHA256Base64URLV1(digest) &&
		HashHomebrewMirrorAssignmentBodyV1(raw) == digest
}

// AssignmentBodySHA256Base64URLV1 is an alias using the protocol's explicit
// digest spelling.
func AssignmentBodySHA256Base64URLV1(raw []byte) string {
	return HashHomebrewMirrorAssignmentBodyV1(raw)
}

// AssignmentBodyDigestV1 returns the SHA-256 digest of the exact body bytes.
func AssignmentBodyDigestV1(raw []byte) string {
	return HashHomebrewMirrorAssignmentBodyV1(raw)
}

// AssignmentDigestV1 returns the SHA-256 digest of the exact body bytes.
func AssignmentDigestV1(raw []byte) string {
	return HashHomebrewMirrorAssignmentBodyV1(raw)
}

// ComputeAssignmentDigestV1 computes an assignment-sized exact-body digest.
func ComputeAssignmentDigestV1(raw []byte) (string, error) {
	return ComputeHomebrewMirrorAssignmentDigestV1(raw)
}

// VerifyAssignmentDigestV1 verifies a digest against the exact body bytes.
func VerifyAssignmentDigestV1(raw []byte, digest string) bool {
	return VerifyHomebrewMirrorAssignmentDigestV1(raw, digest)
}

// HomebrewMirrorAssignmentBodyDigestV1 returns the digest of exact body bytes.
func HomebrewMirrorAssignmentBodyDigestV1(raw []byte) string {
	return HashHomebrewMirrorAssignmentBodyV1(raw)
}

// HomebrewMirrorAssignmentBodySHA256Base64URLV1 returns the digest of exact
// body bytes as unpadded base64url.
func HomebrewMirrorAssignmentBodySHA256Base64URLV1(raw []byte) string {
	return HashHomebrewMirrorAssignmentBodyV1(raw)
}

// HomebrewMirrorAssignmentDigestV1 returns the digest of exact body bytes.
func HomebrewMirrorAssignmentDigestV1(raw []byte) string {
	return HashHomebrewMirrorAssignmentBodyV1(raw)
}

// HomebrewMirrorAssignmentIdentityFromAssignmentV1 returns the identity that
// a decoded assignment carries when paired with its exact-body digest.
func homebrewMirrorAssignmentPartialIdentityFromAssignmentV1(value HomebrewMirrorAssignmentV1, assignmentDigest string) homebrewMirrorAssignmentPartialIdentityV1 {
	return homebrewMirrorAssignmentPartialIdentityV1{
		InstanceID:                value.InstanceID,
		AssignmentID:              value.AssignmentID,
		AssignmentRevision:        value.AssignmentRevision,
		MaterialisationPlanID:     value.MaterialisationPlanID,
		MaterialisationPlanDigest: value.MaterialisationPlanDigest,
		AssignmentDigest:          assignmentDigest,
	}
}

// HomebrewMirrorAssignmentIdentityFromReceiptV1 returns the identity repeated
// by a decoded durable-retention receipt.
func homebrewMirrorAssignmentPartialIdentityFromReceiptV1(value HomebrewMirrorAssignmentReceiptV1) homebrewMirrorAssignmentPartialIdentityV1 {
	return homebrewMirrorAssignmentPartialIdentityV1{
		InstanceID:                value.InstanceID,
		AssignmentID:              value.AssignmentID,
		AssignmentRevision:        value.AssignmentRevision,
		MaterialisationPlanID:     value.MaterialisationPlanID,
		MaterialisationPlanDigest: value.MaterialisationPlanDigest,
		AssignmentDigest:          value.AssignmentDigest,
	}
}

// HomebrewMirrorAssignmentIdentityFromEffectiveReportV1 returns the identity
// repeated by a decoded effective-state report.
func homebrewMirrorAssignmentPartialIdentityFromEffectiveReportV1(value HomebrewMirrorEffectiveReportV1) homebrewMirrorAssignmentPartialIdentityV1 {
	return homebrewMirrorAssignmentPartialIdentityV1{
		InstanceID:                value.InstanceID,
		AssignmentID:              value.AssignmentID,
		AssignmentRevision:        value.AssignmentRevision,
		MaterialisationPlanID:     value.MaterialisationPlanID,
		MaterialisationPlanDigest: value.MaterialisationPlanDigest,
		AssignmentDigest:          value.AssignmentDigest,
	}
}

// SameHomebrewMirrorAssignmentIdentityV1 compares every immutable identity
// member, including the exact assignment-body digest.
func sameHomebrewMirrorAssignmentPartialIdentityV1(left, right homebrewMirrorAssignmentPartialIdentityV1) bool {
	return left == right
}

// MatchesHomebrewMirrorAssignmentIdentityV1 compares an assignment identity
// with evidence retained or reported by expectedDeviceID.
func MatchesHomebrewMirrorAssignmentIdentityV1(assignment HomebrewMirrorAssignmentV1, assignmentDigest string, value any, expectedDeviceID string) bool {
	if !ValidHomebrewMirrorAssignmentV1(assignment) ||
		!validHomebrewMirrorSHA256Base64URLV1(assignmentDigest) ||
		!validHomebrewMirrorUUIDV1(expectedDeviceID) {
		return false
	}
	left := homebrewMirrorAssignmentPartialIdentityFromAssignmentV1(assignment, assignmentDigest)
	switch typed := value.(type) {
	case HomebrewMirrorAssignmentReceiptV1:
		return ValidHomebrewMirrorAssignmentReceiptV1(typed) && typed.DeviceID == expectedDeviceID && sameHomebrewMirrorAssignmentPartialIdentityV1(left, homebrewMirrorAssignmentPartialIdentityFromReceiptV1(typed))
	case HomebrewMirrorEffectiveReportV1:
		return ValidHomebrewMirrorEffectiveReportV1(typed) && typed.DeviceID == expectedDeviceID && sameHomebrewMirrorAssignmentPartialIdentityV1(left, homebrewMirrorAssignmentPartialIdentityFromEffectiveReportV1(typed))
	default:
		return false
	}
}

func validHomebrewMirrorRawV1(raw []byte, maximumBytes, maximumNodes uint64, fields []string) bool {
	if uint64(len(raw)) > maximumBytes ||
		!utf8.Valid(raw) ||
		!validOperationJSONStructureV1(raw, HomebrewMirrorAssignmentV1NestingDepth, maximumNodes) ||
		hasDuplicateOperationJSONKeys(raw) {
		return false
	}
	_, ok := homebrewMirrorObjectV1(raw, fields)
	return ok
}

func homebrewMirrorObjectV1(raw []byte, fields []string) (map[string]json.RawMessage, bool) {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object, fields...) {
		return nil, false
	}
	return object, true
}

func decodeHomebrewMirrorJSONV1[T any](raw []byte) (T, error) {
	var value T
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if decoder.Decode(&value) != nil {
		return value, ErrInvalidProtocol
	}
	var extra any
	if !errors.Is(decoder.Decode(&extra), io.EOF) {
		return value, ErrInvalidProtocol
	}
	return value, nil
}

func encodeHomebrewMirrorJSONV1[T any](value T, maximumBytes, maximumNodes uint64) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil || !validHomebrewMirrorRawV1(raw, maximumBytes, maximumNodes, homebrewMirrorFieldsForEncodedValueV1(value)) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

func homebrewMirrorFieldsForEncodedValueV1(value any) []string {
	switch value.(type) {
	case HomebrewMirrorAssignmentV1:
		return homebrewMirrorAssignmentFieldsV1
	case HomebrewMirrorAssignmentReceiptV1:
		return homebrewMirrorAssignmentReceiptFieldsV1
	case HomebrewMirrorEffectiveReportV1:
		return homebrewMirrorEffectiveReportFieldsV1
	default:
		return nil
	}
}

func canonicalHomebrewMirrorUnsignedMemberV1(raw json.RawMessage) bool {
	value := bytes.TrimSpace(raw)
	if len(value) == 0 || (len(value) > 1 && value[0] == '0') {
		return false
	}
	for _, character := range value {
		if character < '0' || character > '9' {
			return false
		}
	}
	return true
}

func homebrewMirrorProtocolVersionRawV1(raw json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(raw), []byte("1"))
}

func validHomebrewMirrorAssignmentRevisionV1(value uint64) bool {
	return value >= 1 && value <= HomebrewMirrorAssignmentV1MaximumSafeInteger
}

func validHomebrewMirrorUUIDV1(value string) bool {
	return uint64(len([]byte(value))) == HomebrewMirrorAssignmentV1UUIDUTF8Bytes &&
		operationUUIDV1.MatchString(value)
}

func validHomebrewMirrorSHA256Base64URLV1(value string) bool {
	if uint64(len([]byte(value))) != HomebrewMirrorAssignmentV1SHA256Base64URLUTF8Bytes {
		return false
	}
	decoded, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(decoded) == sha256.Size && base64.RawURLEncoding.EncodeToString(decoded) == value
}

func validHomebrewMirrorRFC3339V1(value string) bool {
	match := homebrewMirrorRFC3339PatternV1.FindStringSubmatch(value)
	if match == nil {
		return false
	}
	offsetHour, offsetMinute := 0, 0
	if len(value) > 0 && value[len(value)-1] != 'Z' {
		offsetHour, _ = strconv.Atoi(match[1])
		offsetMinute, _ = strconv.Atoi(match[2])
	}
	if offsetHour > 23 || offsetMinute > 59 {
		return false
	}
	_, err := time.Parse(time.RFC3339, value)
	return err == nil
}
