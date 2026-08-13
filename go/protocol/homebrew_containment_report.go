package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"sort"
	"unicode/utf8"
)

const HomebrewContainmentReportV1Domain = "brewmdm.homebrew-containment-report"

type HomebrewContainmentOutcomeV1 string

const HomebrewPolicyOperationV1TapAdd HomebrewPolicyOperationV1 = "tap-add"
const HomebrewPackageKindV1Tap HomebrewPackageKindV1 = "tap"

const (
	HomebrewContainmentOutcomeV1PolicyUnavailableOrCorrupt       HomebrewContainmentOutcomeV1 = "policy-unavailable-or-corrupt"
	HomebrewContainmentOutcomeV1TargetDenied                     HomebrewContainmentOutcomeV1 = "target-denied"
	HomebrewContainmentOutcomeV1PredictionUnavailableOrAmbiguous HomebrewContainmentOutcomeV1 = "prediction-unavailable-or-ambiguous"
	HomebrewContainmentOutcomeV1PredictedMemberDenied            HomebrewContainmentOutcomeV1 = "predicted-member-denied"
	HomebrewContainmentOutcomeV1PreStateChanged                  HomebrewContainmentOutcomeV1 = "pre-state-changed"
	HomebrewContainmentOutcomeV1ExecutedContained                HomebrewContainmentOutcomeV1 = "executed-contained"
	HomebrewContainmentOutcomeV1ExecutedWithAdmittedDivergence   HomebrewContainmentOutcomeV1 = "executed-with-admitted-divergence"
	HomebrewContainmentOutcomeV1ExecutionFailedContained         HomebrewContainmentOutcomeV1 = "execution-failed-contained"
	HomebrewContainmentOutcomeV1ContainmentBreach                HomebrewContainmentOutcomeV1 = "containment-breach"
	HomebrewContainmentOutcomeV1ContainmentUnknown               HomebrewContainmentOutcomeV1 = "containment-unknown"
)

type HomebrewContainmentChangeKindV1 string

const (
	HomebrewContainmentChangeKindV1Added   HomebrewContainmentChangeKindV1 = "added"
	HomebrewContainmentChangeKindV1Changed HomebrewContainmentChangeKindV1 = "changed"
	HomebrewContainmentChangeKindV1Removed HomebrewContainmentChangeKindV1 = "removed"
)

type HomebrewContainmentAdmissionV1 string

const (
	HomebrewContainmentAdmissionV1Admitted HomebrewContainmentAdmissionV1 = "admitted"
	HomebrewContainmentAdmissionV1Denied   HomebrewContainmentAdmissionV1 = "denied"
)

type HomebrewContainmentChangeV1 struct {
	Reference HomebrewPackageReferenceV1      `json:"reference"`
	Change    HomebrewContainmentChangeKindV1 `json:"change"`
	Admission HomebrewContainmentAdmissionV1  `json:"admission"`
}
type HomebrewContainmentReportV1 struct {
	SchemaID                    string                        `json:"schemaId"`
	ProtocolVersion             uint64                        `json:"protocolVersion"`
	ExecutionID                 string                        `json:"executionId"`
	Operation                   HomebrewPolicyOperationV1     `json:"operation"`
	Target                      HomebrewPackageReferenceV1    `json:"target"`
	EffectiveRevision           uint64                        `json:"effectiveRevision"`
	AuthenticatedEnvelopeDigest string                        `json:"authenticatedEnvelopeDigest"`
	PlanDigest                  string                        `json:"planDigest"`
	PreStateDigest              string                        `json:"preStateDigest"`
	PostStateDigest             *string                       `json:"postStateDigest"`
	Outcome                     HomebrewContainmentOutcomeV1  `json:"outcome"`
	UnexpectedChanges           []HomebrewContainmentChangeV1 `json:"unexpectedChanges"`
}

func CanonicalizeHomebrewContainmentChangesV1(changes []HomebrewContainmentChangeV1) ([]HomebrewContainmentChangeV1, error) {
	result := append([]HomebrewContainmentChangeV1(nil), changes...)
	sort.Slice(result, func(i, j int) bool { return compareContainmentChange(result[i], result[j]) < 0 })
	for i, value := range result {
		if !validContainmentChange(value) || (i > 0 && compareContainmentChange(result[i-1], value) == 0) {
			return nil, ErrInvalidProtocol
		}
	}
	return result, nil
}

func BuildHomebrewContainmentReportBytesV1(report HomebrewContainmentReportV1) ([]byte, error) {
	if !validContainmentReport(report) {
		return nil, ErrInvalidProtocol
	}
	executionID, err := decodeUUID(report.ExecutionID)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	authenticated, _ := decodeBase64URL32(report.AuthenticatedEnvelopeDigest)
	plan, _ := decodeBase64URL32(report.PlanDigest)
	pre, _ := decodeBase64URL32(report.PreStateDigest)
	post := []byte{}
	if report.PostStateDigest != nil {
		post, _ = decodeBase64URL32(*report.PostStateDigest)
	}
	frames := [][]byte{[]byte(HomebrewContainmentReportV1Domain), {byte(HomebrewContainmentReportV1ProtocolVersion)}, executionID, []byte(report.Operation), []byte(report.Target.Kind), []byte(report.Target.Identity), containmentUnsignedInteger(report.EffectiveRevision), authenticated, plan, pre, post, []byte(report.Outcome)}
	for _, change := range report.UnexpectedChanges {
		frames = append(frames, []byte(change.Reference.Kind), []byte(change.Reference.Identity), []byte(change.Change), []byte(change.Admission))
	}
	return concatenateContainmentFrames(frames)
}
func HashHomebrewContainmentReportV1(report HomebrewContainmentReportV1) ([sha256.Size]byte, error) {
	raw, err := BuildHomebrewContainmentReportBytesV1(report)
	if err != nil {
		return [sha256.Size]byte{}, err
	}
	return sha256.Sum256(raw), nil
}
func VerifyHomebrewContainmentReportV1(report HomebrewContainmentReportV1, digest string) (bool, error) {
	expected, err := decodeBase64URL32(digest)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	actual, err := HashHomebrewContainmentReportV1(report)
	if err != nil {
		return false, err
	}
	return bytes.Equal(actual[:], expected), nil
}

func DecodeHomebrewContainmentReportV1(raw []byte) (HomebrewContainmentReportV1, error) {
	if uint64(len(raw)) > HomebrewContainmentReportV1IngressBytes || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || !utf8.Valid(raw) {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	preflight := jsonPreflight{raw: raw, maximumNodes: int(HomebrewContainmentReportV1AggregateJSONNodes), maximumDepth: int(HomebrewContainmentReportV1NestingDepth)}
	if preflight.run() != nil {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object, "schemaId", "protocolVersion", "executionId", "operation", "target", "effectiveRevision", "authenticatedEnvelopeDigest", "planDigest", "preStateDigest", "postStateDigest", "outcome", "unexpectedChanges") {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	var target map[string]json.RawMessage
	if json.Unmarshal(object["target"], &target) != nil || !exactRawKeys(target, "kind", "identity") {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	var changes []json.RawMessage
	if json.Unmarshal(object["unexpectedChanges"], &changes) != nil || uint64(len(changes)) > HomebrewContainmentReportV1UnexpectedChanges {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	for _, rawChange := range changes {
		var change map[string]json.RawMessage
		if json.Unmarshal(rawChange, &change) != nil || !exactRawKeys(change, "reference", "change", "admission") {
			return HomebrewContainmentReportV1{}, ErrInvalidProtocol
		}
		var reference map[string]json.RawMessage
		if json.Unmarshal(change["reference"], &reference) != nil || !exactRawKeys(reference, "kind", "identity") {
			return HomebrewContainmentReportV1{}, ErrInvalidProtocol
		}
	}
	generic := json.NewDecoder(bytes.NewReader(raw))
	generic.UseNumber()
	var untyped any
	if generic.Decode(&untyped) != nil {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	var trailing any
	if err := generic.Decode(&trailing); !errors.Is(err, io.EOF) {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	normalized, err := normalizeJSONIntegers(untyped)
	if err != nil {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	normalizedRaw, err := json.Marshal(normalized)
	if err != nil {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(normalizedRaw))
	decoder.DisallowUnknownFields()
	var report HomebrewContainmentReportV1
	if decoder.Decode(&report) != nil || !validContainmentReport(report) {
		return HomebrewContainmentReportV1{}, ErrInvalidProtocol
	}
	return report, nil
}

func validContainmentReport(value HomebrewContainmentReportV1) bool {
	if value.SchemaID != HomebrewContainmentReportV1SchemaID || value.ProtocolVersion != HomebrewContainmentReportV1ProtocolVersion || !validContainmentOperationTarget(value.Operation, value.Target) || value.EffectiveRevision < HomebrewContainmentReportV1MinimumEffectiveRevision || value.EffectiveRevision > HomebrewContainmentReportV1MaximumSafeInteger || !validContainmentOutcome(value.Outcome) || uint64(len(value.UnexpectedChanges)) > HomebrewContainmentReportV1UnexpectedChanges {
		return false
	}
	if _, err := decodeUUID(value.ExecutionID); err != nil {
		return false
	}
	for _, digest := range []string{value.AuthenticatedEnvelopeDigest, value.PlanDigest, value.PreStateDigest} {
		if _, err := decodeBase64URL32(digest); err != nil {
			return false
		}
	}
	if value.PostStateDigest != nil {
		if _, err := decodeBase64URL32(*value.PostStateDigest); err != nil {
			return false
		}
	}
	for i, change := range value.UnexpectedChanges {
		if !validContainmentChange(change) || (i > 0 && compareContainmentChange(value.UnexpectedChanges[i-1], change) >= 0) {
			return false
		}
	}
	containsDenied := false
	for _, change := range value.UnexpectedChanges {
		containsDenied = containsDenied || change.Admission == HomebrewContainmentAdmissionV1Denied
	}
	if (containsDenied && value.Outcome != HomebrewContainmentOutcomeV1ContainmentBreach) || (value.Outcome == HomebrewContainmentOutcomeV1ContainmentBreach && !containsDenied) || (value.Outcome == HomebrewContainmentOutcomeV1ContainmentUnknown && value.PostStateDigest != nil) || ((value.Outcome == HomebrewContainmentOutcomeV1ExecutedContained || value.Outcome == HomebrewContainmentOutcomeV1ExecutedWithAdmittedDivergence) && containsDenied) {
		return false
	}
	return true
}
func validContainmentOperationTarget(operation HomebrewPolicyOperationV1, target HomebrewPackageReferenceV1) bool {
	if operation == HomebrewPolicyOperationV1TapAdd {
		return target.Kind == HomebrewPackageKindV1Tap && uint64(len(target.Identity)) <= TapOperationV1TapNameUTF8Bytes && tapNameV1.MatchString(target.Identity)
	}
	return validHomebrewPolicyOperationV1(operation) && target.Kind != HomebrewPackageKindV1Tap && validContainmentReference(target)
}
func validContainmentOutcome(v HomebrewContainmentOutcomeV1) bool {
	switch v {
	case HomebrewContainmentOutcomeV1PolicyUnavailableOrCorrupt, HomebrewContainmentOutcomeV1TargetDenied, HomebrewContainmentOutcomeV1PredictionUnavailableOrAmbiguous, HomebrewContainmentOutcomeV1PredictedMemberDenied, HomebrewContainmentOutcomeV1PreStateChanged, HomebrewContainmentOutcomeV1ExecutedContained, HomebrewContainmentOutcomeV1ExecutedWithAdmittedDivergence, HomebrewContainmentOutcomeV1ExecutionFailedContained, HomebrewContainmentOutcomeV1ContainmentBreach, HomebrewContainmentOutcomeV1ContainmentUnknown:
		return true
	}
	return false
}
func validContainmentChange(v HomebrewContainmentChangeV1) bool {
	return validContainmentReference(v.Reference) && (v.Change == HomebrewContainmentChangeKindV1Added || v.Change == HomebrewContainmentChangeKindV1Changed || v.Change == HomebrewContainmentChangeKindV1Removed) && (v.Admission == HomebrewContainmentAdmissionV1Admitted || v.Admission == HomebrewContainmentAdmissionV1Denied)
}
func validContainmentReference(v HomebrewPackageReferenceV1) bool {
	return uint64(len(v.Identity)) <= HomebrewContainmentReportV1PackageIdentityUTF8Bytes && validHomebrewPackageReferenceV1(v)
}
func compareContainmentChange(a, b HomebrewContainmentChangeV1) int {
	return compareHomebrewPackageReferenceV1(a.Reference, b.Reference)
}
func EncodeHomebrewContainmentReportDigestV1(value [sha256.Size]byte) string {
	return base64.RawURLEncoding.EncodeToString(value[:])
}

func containmentUnsignedInteger(value uint64) []byte {
	output := make([]byte, HomebrewContainmentReportV1UnsignedIntegerFrameBytes)
	for index := len(output) - 1; index >= 0; index-- {
		output[index] = byte(value)
		value >>= 8
	}
	return output
}

func concatenateContainmentFrames(frames [][]byte) ([]byte, error) {
	width := int(HomebrewContainmentReportV1FrameLengthBytes)
	var output []byte
	for _, frame := range frames {
		remaining := len(frame)
		prefix := make([]byte, width)
		for index := len(prefix) - 1; index >= 0; index-- {
			prefix[index] = byte(remaining)
			remaining >>= 8
		}
		if remaining != 0 {
			return nil, ErrInvalidProtocol
		}
		output = append(output, prefix...)
		output = append(output, frame...)
	}
	return output, nil
}
