package protocol

import (
	"encoding/json"
	"regexp"
	"strings"
	"unicode/utf8"
)

var (
	homebrewMirrorArtefactFormulaNamePatternV1   = regexp.MustCompile(HomebrewMirrorArtefactAdmissionV1FormulaNamePattern)
	homebrewMirrorArtefactBottleTagPatternV1     = regexp.MustCompile(HomebrewMirrorArtefactAdmissionV1BottleTagPattern)
	homebrewMirrorArtefactSHA256PatternV1        = regexp.MustCompile(HomebrewMirrorArtefactAdmissionV1ArtefactSHA256Pattern)
	homebrewMirrorArtefactIntegerMembersOfferV1  = []string{"protocolVersion"}
	homebrewMirrorArtefactIntegerMembersRecordV1 = []string{"protocolVersion", "assignmentRevision"}
)

// ValidHomebrewMirrorArtefactOfferRequestV1 validates an already-decoded offer
// request. Wire input must go through DecodeHomebrewMirrorArtefactOfferRequestV1,
// which also sees duplicate members and raw JSON bounds.
func ValidHomebrewMirrorArtefactOfferRequestV1(value HomebrewMirrorArtefactOfferRequestV1) bool {
	return value.SchemaID == HomebrewMirrorArtefactOfferRequestV1SchemaID &&
		value.ProtocolVersion == HomebrewMirrorArtefactAdmissionV1ProtocolVersion &&
		validHomebrewMirrorArtefactUUIDV1(value.OperationID) &&
		validHomebrewMirrorArtefactUUIDV1(value.DeliveryAttemptID) &&
		validHomebrewMirrorArtefactDigestV1(value.OfferDigest) &&
		ValidHomebrewMirrorArtefactBottleTagV1(value.BottleTag)
}

// ValidHomebrewMirrorArtefactAdmissionV1 validates an already-decoded admission
// record.
func ValidHomebrewMirrorArtefactAdmissionV1(value HomebrewMirrorArtefactAdmissionV1) bool {
	return value.SchemaID == HomebrewMirrorArtefactAdmissionV1SchemaID &&
		value.ProtocolVersion == HomebrewMirrorArtefactAdmissionV1ProtocolVersion &&
		validHomebrewMirrorArtefactUUIDV1(value.OperationID) &&
		validHomebrewMirrorArtefactUUIDV1(value.DeliveryAttemptID) &&
		validHomebrewMirrorArtefactDigestV1(value.OfferDigest) &&
		validHomebrewMirrorArtefactUUIDV1(value.MaterialisationJobID) &&
		validHomebrewMirrorArtefactDigestV1(value.MaterialisationJobDigest) &&
		validHomebrewMirrorArtefactUUIDV1(value.AssignmentID) &&
		value.AssignmentRevision >= 1 && value.AssignmentRevision <= HomebrewMirrorArtefactAdmissionV1MaximumSafeInteger &&
		validHomebrewMirrorArtefactDigestV1(value.AssignmentDigest) &&
		validHomebrewMirrorArtefactUUIDV1(value.MaterialisationPlanID) &&
		validHomebrewMirrorArtefactDigestV1(value.MaterialisationPlanDigest) &&
		ValidHomebrewMirrorArtefactFormulaNameV1(value.FormulaName) &&
		ValidHomebrewMirrorArtefactBottleTagV1(value.BottleTag) &&
		validHomebrewMirrorArtefactSHA256V1(value.ArtefactSHA256) &&
		ValidHomebrewMirrorArtefactURLV1(value.MirrorURL)
}

// ValidHomebrewMirrorArtefactFormulaNameV1 reports whether value is a fully
// qualified formula identity within the limits file's bound.
func ValidHomebrewMirrorArtefactFormulaNameV1(value string) bool {
	return uint64(len(value)) <= HomebrewMirrorArtefactAdmissionV1FormulaNameUTF8Bytes &&
		homebrewMirrorArtefactFormulaNamePatternV1.MatchString(value)
}

// ValidHomebrewMirrorArtefactBottleTagV1 reports whether value is a Homebrew
// bottle tag within the limits file's bound.
func ValidHomebrewMirrorArtefactBottleTagV1(value string) bool {
	return uint64(len(value)) <= HomebrewMirrorArtefactAdmissionV1BottleTagUTF8Bytes &&
		homebrewMirrorArtefactBottleTagPatternV1.MatchString(value)
}

// ValidHomebrewMirrorArtefactURLV1 reports whether value is a canonical Cut 1
// mirror URL that names an object: it has at least one path segment.
func ValidHomebrewMirrorArtefactURLV1(value string) bool {
	if uint64(len(value)) > HomebrewMirrorArtefactAdmissionV1MirrorURLUTF8Bytes ||
		!canonicalHomebrewMirrorURLV1(value, HomebrewMirrorArtefactAdmissionV1MirrorURLUTF8Bytes) ||
		!strings.HasPrefix(value, "https://") {
		return false
	}
	return strings.Contains(value[len("https://"):], "/")
}

// DecodeHomebrewMirrorArtefactOfferRequestV1 strictly decodes one offer request.
func DecodeHomebrewMirrorArtefactOfferRequestV1(raw []byte) (HomebrewMirrorArtefactOfferRequestV1, error) {
	if !validHomebrewMirrorArtefactRawV1(raw, HomebrewMirrorArtefactAdmissionV1OfferRequestAggregateJSONNodes, homebrewMirrorArtefactOfferRequestFieldsV1, homebrewMirrorArtefactIntegerMembersOfferV1) {
		return HomebrewMirrorArtefactOfferRequestV1{}, ErrInvalidProtocol
	}
	value, err := decodeHomebrewMirrorJSONV1[HomebrewMirrorArtefactOfferRequestV1](raw)
	if err != nil || !ValidHomebrewMirrorArtefactOfferRequestV1(value) {
		return HomebrewMirrorArtefactOfferRequestV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// DecodeHomebrewMirrorArtefactAdmissionV1 strictly decodes one admission record,
// whether it arrives as an offer response or as an admission request body.
func DecodeHomebrewMirrorArtefactAdmissionV1(raw []byte) (HomebrewMirrorArtefactAdmissionV1, error) {
	if !validHomebrewMirrorArtefactRawV1(raw, HomebrewMirrorArtefactAdmissionV1AdmissionAggregateJSONNodes, homebrewMirrorArtefactAdmissionFieldsV1, homebrewMirrorArtefactIntegerMembersRecordV1) {
		return HomebrewMirrorArtefactAdmissionV1{}, ErrInvalidProtocol
	}
	value, err := decodeHomebrewMirrorJSONV1[HomebrewMirrorArtefactAdmissionV1](raw)
	if err != nil || !ValidHomebrewMirrorArtefactAdmissionV1(value) {
		return HomebrewMirrorArtefactAdmissionV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// EncodeHomebrewMirrorArtefactOfferRequestV1 encodes a validated offer request.
func EncodeHomebrewMirrorArtefactOfferRequestV1(value HomebrewMirrorArtefactOfferRequestV1) ([]byte, error) {
	if !ValidHomebrewMirrorArtefactOfferRequestV1(value) {
		return nil, ErrInvalidProtocol
	}
	raw, err := json.Marshal(value)
	if err != nil || !validHomebrewMirrorArtefactRawV1(raw, HomebrewMirrorArtefactAdmissionV1OfferRequestAggregateJSONNodes, homebrewMirrorArtefactOfferRequestFieldsV1, homebrewMirrorArtefactIntegerMembersOfferV1) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// EncodeHomebrewMirrorArtefactAdmissionV1 encodes a validated admission record.
func EncodeHomebrewMirrorArtefactAdmissionV1(value HomebrewMirrorArtefactAdmissionV1) ([]byte, error) {
	if !ValidHomebrewMirrorArtefactAdmissionV1(value) {
		return nil, ErrInvalidProtocol
	}
	raw, err := json.Marshal(value)
	if err != nil || !validHomebrewMirrorArtefactRawV1(raw, HomebrewMirrorArtefactAdmissionV1AdmissionAggregateJSONNodes, homebrewMirrorArtefactAdmissionFieldsV1, homebrewMirrorArtefactIntegerMembersRecordV1) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// HomebrewMirrorArtefactAdmissionAnswersV1 reports whether admission is the
// answer to request: the same operation, delivery attempt, offer and bottle tag.
func HomebrewMirrorArtefactAdmissionAnswersV1(request HomebrewMirrorArtefactOfferRequestV1, admission HomebrewMirrorArtefactAdmissionV1) bool {
	return ValidHomebrewMirrorArtefactOfferRequestV1(request) && ValidHomebrewMirrorArtefactAdmissionV1(admission) &&
		request.OperationID == admission.OperationID && request.DeliveryAttemptID == admission.DeliveryAttemptID &&
		request.OfferDigest == admission.OfferDigest && request.BottleTag == admission.BottleTag
}

func validHomebrewMirrorArtefactRawV1(raw []byte, maximumNodes uint64, fields, integerMembers []string) bool {
	if uint64(len(raw)) > HomebrewMirrorArtefactAdmissionV1IngressBytes ||
		!utf8.Valid(raw) ||
		!validOperationJSONStructureV1(raw, HomebrewMirrorArtefactAdmissionV1NestingDepth, maximumNodes) ||
		hasDuplicateOperationJSONKeys(raw) {
		return false
	}
	object, ok := homebrewMirrorObjectV1(raw, fields)
	if !ok || !homebrewMirrorProtocolVersionRawV1(object["protocolVersion"]) {
		return false
	}
	for _, member := range integerMembers {
		if !canonicalHomebrewMirrorUnsignedMemberV1(object[member]) {
			return false
		}
	}
	return true
}

func validHomebrewMirrorArtefactUUIDV1(value string) bool {
	return uint64(len(value)) == HomebrewMirrorArtefactAdmissionV1UUIDUTF8Bytes && operationUUIDV1.MatchString(value)
}

func validHomebrewMirrorArtefactDigestV1(value string) bool {
	return uint64(len(value)) == HomebrewMirrorArtefactAdmissionV1SHA256Base64URLUTF8Bytes && validHomebrewMirrorSHA256Base64URLV1(value)
}

func validHomebrewMirrorArtefactSHA256V1(value string) bool {
	return uint64(len(value)) == HomebrewMirrorArtefactAdmissionV1ArtefactSHA256HexUTF8Bytes && homebrewMirrorArtefactSHA256PatternV1.MatchString(value)
}
