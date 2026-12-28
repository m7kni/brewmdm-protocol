package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
)

// UbuntuSecurityUpdateRefusalV1 is why a signed Ubuntu security update request
// or record was refused. Code is one of the closed refusalReason values. It
// unwraps to ErrInvalidProtocol.
type UbuntuSecurityUpdateRefusalV1 struct{ Code string }

func (refusal *UbuntuSecurityUpdateRefusalV1) Error() string {
	return "ubuntu security update refused: " + refusal.Code
}

func (refusal *UbuntuSecurityUpdateRefusalV1) Unwrap() error { return ErrInvalidProtocol }

func refuseUbuntuSecurityUpdate(code string) error {
	return &UbuntuSecurityUpdateRefusalV1{Code: code}
}

// UbuntuSecurityUpdateEnvelopeV1 is the outer signed transport. Payload and
// Signature are canonical unpadded base64url.
type UbuntuSecurityUpdateEnvelopeV1 struct {
	SchemaVersion uint64 `json:"schemaVersion"`
	Payload       string `json:"payload"`
	Signature     string `json:"signature"`
}

// UbuntuSecurityUpdatePlanPackageV1 is one reviewed package upgrade in a signed
// request payload.
type UbuntuSecurityUpdatePlanPackageV1 struct {
	Name         string `json:"name"`
	Architecture string `json:"architecture"`
	Installed    string `json:"installed"`
	Candidate    string `json:"candidate"`
	Component    string `json:"component"`
	SHA256       string `json:"sha256"`
	Selection    string `json:"selection"`
}

// UbuntuSecurityUpdatePayloadV1 is the canonical signed package upgrade plan
// for one Ubuntu 24.04 host.
type UbuntuSecurityUpdatePayloadV1 struct {
	InstanceID      string                              `json:"instanceId"`
	SigningKeyEpoch uint64                              `json:"signingKeyEpoch"`
	DeviceID        string                              `json:"deviceId"`
	DeviceKeySHA256 string                              `json:"deviceKeySha256"`
	RunID           string                              `json:"runId"`
	ObservationID   string                              `json:"observationId"`
	IndexExpiresAt  string                              `json:"indexExpiresAt"`
	Distribution    string                              `json:"distribution"`
	Release         string                              `json:"release"`
	Suite           string                              `json:"suite"`
	Origin          string                              `json:"origin"`
	IssuedAt        uint64                              `json:"issuedAt"`
	ExpiresAt       uint64                              `json:"expiresAt"`
	Packages        []UbuntuSecurityUpdatePlanPackageV1 `json:"packages"`
}

// UbuntuSecurityUpdatePackageRefV1 names a linked dependency package by its
// (name, architecture) identity.
type UbuntuSecurityUpdatePackageRefV1 struct {
	Name         string `json:"name"`
	Architecture string `json:"architecture"`
}

// UbuntuSecurityUpdateCandidateV1 is one noble-security update candidate in a
// complete host assessment.
type UbuntuSecurityUpdateCandidateV1 struct {
	Name             string                             `json:"name"`
	Architecture     string                             `json:"architecture"`
	Installed        string                             `json:"installed"`
	Candidate        string                             `json:"candidate"`
	Component        string                             `json:"component"`
	SHA256           string                             `json:"sha256"`
	Eligibility      string                             `json:"eligibility"`
	PlanStatus       string                             `json:"planStatus"`
	RequiredUpgrades []UbuntuSecurityUpdatePackageRefV1 `json:"requiredUpgrades"`
	BlockReason      *string                            `json:"blockReason,omitempty"`
}

// UbuntuSecurityUpdateAssessmentV1 is the discriminated offline noble-security
// assessment inside UbuntuSecurityUpdateStatusV1.
type UbuntuSecurityUpdateAssessmentV1 struct {
	State          string                             `json:"state"`
	ObservationID  *string                            `json:"observationId,omitempty"`
	ObservedAt     *string                            `json:"observedAt,omitempty"`
	IndexDate      *string                            `json:"indexDate,omitempty"`
	IndexExpiresAt *string                            `json:"indexExpiresAt,omitempty"`
	Updates        *[]UbuntuSecurityUpdateCandidateV1 `json:"updates,omitempty"`
}

// UbuntuSecurityUpdateStatusV1 is the unsigned host readiness and assessment
// report sent on the device session.
type UbuntuSecurityUpdateStatusV1 struct {
	SchemaVersion  uint64                           `json:"schemaVersion"`
	RunnerVersion  string                           `json:"runnerVersion"`
	SwitchState    string                           `json:"switchState"`
	TrustState     string                           `json:"trustState"`
	KeyEpoch       *uint64                          `json:"keyEpoch,omitempty"`
	KeyFingerprint *string                          `json:"keyFingerprint,omitempty"`
	LastRefusal    *string                          `json:"lastRefusal,omitempty"`
	RebootRequired *bool                            `json:"rebootRequired"`
	Assessment     UbuntuSecurityUpdateAssessmentV1 `json:"assessment"`
}

// UbuntuSecurityUpdatePackageOutcomeV1 is the per-package transaction record
// inside UbuntuSecurityUpdateResultV1.
type UbuntuSecurityUpdatePackageOutcomeV1 struct {
	Name              string  `json:"name"`
	Architecture      string  `json:"architecture"`
	ExpectedInstalled string  `json:"expectedInstalled"`
	ExpectedCandidate string  `json:"expectedCandidate"`
	ObservedBefore    *string `json:"observedBefore"`
	ObservedAfter     *string `json:"observedAfter"`
	Status            string  `json:"status"`
}

// UbuntuSecurityUpdateResultV1 is unsigned execution evidence matched by the
// server to its persisted signed request under device-session authentication.
type UbuntuSecurityUpdateResultV1 struct {
	SchemaVersion        uint64                                 `json:"schemaVersion"`
	RunID                string                                 `json:"runId"`
	InstanceID           string                                 `json:"instanceId"`
	DeviceID             string                                 `json:"deviceId"`
	DeviceKeySHA256      string                                 `json:"deviceKeySha256"`
	RequestDigest        string                                 `json:"requestDigest"`
	Outcome              string                                 `json:"outcome"`
	RefusalReason        *string                                `json:"refusalReason,omitempty"`
	StartedAt            *uint64                                `json:"startedAt,omitempty"`
	FinishedAt           uint64                                 `json:"finishedAt"`
	RebootRequiredBefore *bool                                  `json:"rebootRequiredBefore"`
	RebootRequiredAfter  *bool                                  `json:"rebootRequiredAfter"`
	DpkgExitCode         *uint64                                `json:"dpkgExitCode,omitempty"`
	Packages             []UbuntuSecurityUpdatePackageOutcomeV1 `json:"packages"`
}

// UbuntuSecurityUpdateTrustV1 holds the verifier-owned server and host trust
// bindings that are never taken from the incoming envelope.
type UbuntuSecurityUpdateTrustV1 struct {
	InstanceID      string
	SigningKeyEpoch uint64
	PublicKey       string
	DeviceID        string
	DeviceKeySHA256 string
}

// AuthenticatedUbuntuSecurityUpdateV1 is a signed request that passed
// signature, payload, server, host and time verification. RequestDigest is the
// unpadded base64url SHA-256 of the exact decoded payload bytes that were signed.
type AuthenticatedUbuntuSecurityUpdateV1 struct {
	Payload       UbuntuSecurityUpdatePayloadV1
	RequestDigest string
}

var (
	ubuntuSecurityUpdateSHA256Hex     = regexp.MustCompile(`^[0-9a-f]{64}$`)
	ubuntuSecurityUpdateRunnerVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]*$`)
)

// UbuntuSecurityUpdateDeviceKeySHA256V1 returns the unpadded base64url SHA-256
// of the host's 65-byte uncompressed P-256 X9.63 public key.
func UbuntuSecurityUpdateDeviceKeySHA256V1(publicKey string) (string, error) {
	return ComputePolicyKeyFingerprintV2(publicKey)
}

// BuildUbuntuSecurityUpdateSignedBytesV1 frames the domain string and exact
// payload bytes, each prefixed by its 4-byte big-endian length.
func BuildUbuntuSecurityUpdateSignedBytesV1(payload []byte) ([]byte, error) {
	if len(payload) == 0 || uint64(len(payload)) > UbuntuSecurityUpdateV1PayloadBytes {
		return nil, ErrInvalidProtocol
	}
	var out []byte
	for _, field := range [][]byte{[]byte(UbuntuSecurityUpdateV1SignatureDomain), payload} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(field))) // #nosec G115 -- bounded by payloadBytes above.
		out = append(out, field...)
	}
	return out, nil
}

// EncodeUbuntuSecurityUpdatePayloadV1 validates a payload and returns the exact
// UTF-8 JSON bytes to sign. It verifies round-trip equality so encoding/json
// cannot silently substitute invalid UTF-8.
func EncodeUbuntuSecurityUpdatePayloadV1(value UbuntuSecurityUpdatePayloadV1) ([]byte, error) {
	raw, err := encodeUbuntuSecurityUpdate(value)
	if err != nil {
		return nil, err
	}
	written, err := DecodeUbuntuSecurityUpdatePayloadV1(raw)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(written, value) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// EncodeUbuntuSecurityUpdateEnvelopeV1 wraps signed payload bytes and a low-S
// ECDSA P-256 signature into the wire envelope.
func EncodeUbuntuSecurityUpdateEnvelopeV1(payload []byte, signature string) ([]byte, error) {
	if len(payload) == 0 || uint64(len(payload)) > UbuntuSecurityUpdateV1PayloadBytes {
		return nil, ErrInvalidProtocol
	}
	if _, err := decodeP1363Signature(signature); err != nil {
		return nil, err
	}
	raw, err := encodeUbuntuSecurityUpdate(UbuntuSecurityUpdateEnvelopeV1{
		SchemaVersion: UbuntuSecurityUpdateV1FormatVersion,
		Payload:       encodeBase64URL(payload),
		Signature:     signature,
	})
	if err != nil || uint64(len(raw)) > UbuntuSecurityUpdateV1EnvelopeBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// AuthenticateUbuntuSecurityUpdateV1 verifies the low-S ECDSA P-256 signature
// over the framed raw payload bytes BEFORE parsing payload as JSON, then checks
// server binding, host binding and time bounds. Every refusal is an
// *UbuntuSecurityUpdateRefusalV1 wrapping ErrInvalidProtocol.
func AuthenticateUbuntuSecurityUpdateV1(raw []byte, trust UbuntuSecurityUpdateTrustV1, nowMilliseconds uint64) (AuthenticatedUbuntuSecurityUpdateV1, error) {
	var envelope UbuntuSecurityUpdateEnvelopeV1
	malformed := refuseUbuntuSecurityUpdate(UbuntuSecurityUpdateV1RefusalReasonMalformed)
	if decodeUbuntuSecurityUpdate(raw, UbuntuSecurityUpdateV1EnvelopeBytes, &envelope) != nil || envelope.SchemaVersion != UbuntuSecurityUpdateV1FormatVersion {
		return AuthenticatedUbuntuSecurityUpdateV1{}, malformed
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Payload)
	if err != nil || len(payload) == 0 || uint64(len(payload)) > UbuntuSecurityUpdateV1PayloadBytes || encodeBase64URL(payload) != envelope.Payload {
		return AuthenticatedUbuntuSecurityUpdateV1{}, malformed
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Signature)
	if err != nil || len(signature) != int(effectivePolicySignatureBytes) || encodeBase64URL(signature) != envelope.Signature {
		return AuthenticatedUbuntuSecurityUpdateV1{}, malformed
	}
	signed, err := BuildUbuntuSecurityUpdateSignedBytesV1(payload)
	if err != nil {
		return AuthenticatedUbuntuSecurityUpdateV1{}, malformed
	}
	if verified, err := verifySignature(trust.PublicKey, envelope.Signature, signed); err != nil || !verified {
		return AuthenticatedUbuntuSecurityUpdateV1{}, refuseUbuntuSecurityUpdate(UbuntuSecurityUpdateV1RefusalReasonSignatureInvalid)
	}
	value, err := DecodeUbuntuSecurityUpdatePayloadV1(payload)
	switch {
	case err != nil:
		return AuthenticatedUbuntuSecurityUpdateV1{}, malformed
	case value.InstanceID != trust.InstanceID || value.SigningKeyEpoch != trust.SigningKeyEpoch:
		return AuthenticatedUbuntuSecurityUpdateV1{}, refuseUbuntuSecurityUpdate(UbuntuSecurityUpdateV1RefusalReasonWrongServer)
	case value.DeviceID != trust.DeviceID || value.DeviceKeySHA256 != trust.DeviceKeySHA256:
		return AuthenticatedUbuntuSecurityUpdateV1{}, refuseUbuntuSecurityUpdate(UbuntuSecurityUpdateV1RefusalReasonWrongHost)
	case value.IssuedAt > nowMilliseconds && value.IssuedAt-nowMilliseconds > UbuntuSecurityUpdateV1FutureSkewMilliseconds:
		return AuthenticatedUbuntuSecurityUpdateV1{}, refuseUbuntuSecurityUpdate(UbuntuSecurityUpdateV1RefusalReasonIssuedInFuture)
	case nowMilliseconds >= value.ExpiresAt:
		return AuthenticatedUbuntuSecurityUpdateV1{}, refuseUbuntuSecurityUpdate(UbuntuSecurityUpdateV1RefusalReasonExpired)
	}
	digest := sha256.Sum256(payload)
	return AuthenticatedUbuntuSecurityUpdateV1{Payload: value, RequestDigest: encodeBase64URL(digest[:])}, nil
}

// DecodeUbuntuSecurityUpdatePayloadV1 strictly validates a decoded payload
// without verifying any signature. Use AuthenticateUbuntuSecurityUpdateV1 before
// acting on a request.
func DecodeUbuntuSecurityUpdatePayloadV1(raw []byte) (UbuntuSecurityUpdatePayloadV1, error) {
	var value UbuntuSecurityUpdatePayloadV1
	if decodeUbuntuSecurityUpdate(raw, UbuntuSecurityUpdateV1PayloadBytes, &value) != nil || !validUbuntuSecurityUpdatePayload(value) {
		return UbuntuSecurityUpdatePayloadV1{}, refuseUbuntuSecurityUpdate(UbuntuSecurityUpdateV1RefusalReasonMalformed)
	}
	return value, nil
}

// DecodeUbuntuSecurityUpdateStatusV1 strictly validates one host status report.
func DecodeUbuntuSecurityUpdateStatusV1(raw []byte) (UbuntuSecurityUpdateStatusV1, error) {
	var value UbuntuSecurityUpdateStatusV1
	if decodeUbuntuSecurityUpdate(raw, UbuntuSecurityUpdateV1StatusBytes, &value) != nil || !validUbuntuSecurityUpdateStatus(value) {
		return UbuntuSecurityUpdateStatusV1{}, refuseUbuntuSecurityUpdate(UbuntuSecurityUpdateV1RefusalReasonMalformed)
	}
	return value, nil
}

// EncodeUbuntuSecurityUpdateStatusV1 validates and encodes one host status report.
func EncodeUbuntuSecurityUpdateStatusV1(value UbuntuSecurityUpdateStatusV1) ([]byte, error) {
	raw, err := encodeUbuntuSecurityUpdate(value)
	if err != nil {
		return nil, err
	}
	written, err := DecodeUbuntuSecurityUpdateStatusV1(raw)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(written, value) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// DecodeUbuntuSecurityUpdateResultV1 strictly validates one execution result.
func DecodeUbuntuSecurityUpdateResultV1(raw []byte) (UbuntuSecurityUpdateResultV1, error) {
	var value UbuntuSecurityUpdateResultV1
	if decodeUbuntuSecurityUpdate(raw, UbuntuSecurityUpdateV1ResultBytes, &value) != nil || !validUbuntuSecurityUpdateResult(value) {
		return UbuntuSecurityUpdateResultV1{}, refuseUbuntuSecurityUpdate(UbuntuSecurityUpdateV1RefusalReasonMalformed)
	}
	return value, nil
}

// EncodeUbuntuSecurityUpdateResultV1 validates and encodes one execution result.
func EncodeUbuntuSecurityUpdateResultV1(value UbuntuSecurityUpdateResultV1) ([]byte, error) {
	raw, err := encodeUbuntuSecurityUpdate(value)
	if err != nil {
		return nil, err
	}
	written, err := DecodeUbuntuSecurityUpdateResultV1(raw)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(written, value) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

func encodeUbuntuSecurityUpdate(value any) ([]byte, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return nil, ErrInvalidProtocol
	}
	return bytes.TrimSuffix(output.Bytes(), []byte("\n")), nil
}

func decodeUbuntuSecurityUpdate(raw []byte, maximumBytes uint64, value any) error {
	rules := strictjson.Preflight{
		MaximumDepth:             UbuntuSecurityUpdateV1NestingDepth,
		MaximumNodes:             UbuntuSecurityUpdateV1AggregateJsonNodes,
		PlainMemberNames:         true,
		CanonicalUnsignedNumbers: true,
	}
	if uint64(len(raw)) > maximumBytes || !utf8.Valid(raw) || !rules.Valid(raw) ||
		!validPolicyShapeV4(raw, reflect.TypeOf(value).Elem(), false) || json.Unmarshal(raw, value) != nil {
		return ErrInvalidProtocol
	}
	return nil
}

func ubuntuSecurityUpdateIntegers(values ...uint64) bool {
	return !slices.ContainsFunc(values, func(value uint64) bool {
		return value > UbuntuSecurityUpdateV1MaximumInteger
	})
}

func validUbuntuSecurityUpdateUUIDs(ids ...string) bool {
	return !slices.ContainsFunc(ids, func(id string) bool {
		_, err := decodeUUID(id)
		return err != nil || id == zeroScriptUUID
	})
}

func validUbuntuSecurityUpdateDigest(value string) bool {
	_, err := decodeBase64URL32(value)
	return err == nil
}

func validUbuntuSecurityUpdatePackageID(name, arch string) bool {
	return uint64(len(name)) <= UbuntuSecurityUpdateV1PackageNameUtf8Bytes &&
		ubuntuPackageNameV5.MatchString(name) &&
		uint64(len(arch)) <= UbuntuSecurityUpdateV1PackageArchitectureUtf8Bytes &&
		ubuntuArchitectureV5.MatchString(arch)
}

func validUbuntuSecurityUpdateVersion(value string) bool {
	return uint64(len(value)) <= UbuntuSecurityUpdateV1PackageVersionUtf8Bytes &&
		ubuntuVersionV5.MatchString(value)
}

func validUbuntuSecurityUpdateComponent(value string) bool {
	return uint64(len(value)) <= UbuntuSecurityUpdateV1ComponentUtf8Bytes &&
		slices.Contains(ubuntuSecurityUpdateV1ComponentValues, value)
}

func validUbuntuSecurityUpdateReason(value string, allowed []string) bool {
	return uint64(len(value)) <= UbuntuSecurityUpdateV1ReasonUtf8Bytes &&
		slices.Contains(allowed, value)
}

func packageIdentityLess(leftName, leftArch, rightName, rightArch string) bool {
	return leftName < rightName || (leftName == rightName && leftArch < rightArch)
}

func validUbuntuSecurityUpdatePayload(value UbuntuSecurityUpdatePayloadV1) bool {
	if !validUbuntuSecurityUpdateUUIDs(value.InstanceID, value.DeviceID, value.RunID, value.ObservationID) ||
		value.SigningKeyEpoch == 0 || !ubuntuSecurityUpdateIntegers(value.SigningKeyEpoch, value.IssuedAt, value.ExpiresAt) ||
		!validUbuntuSecurityUpdateDigest(value.DeviceKeySHA256) ||
		value.Distribution != UbuntuSecurityUpdateV1Distribution ||
		value.Release != UbuntuSecurityUpdateV1Release ||
		value.Suite != UbuntuSecurityUpdateV1Suite ||
		value.Origin != UbuntuSecurityUpdateV1Origin ||
		value.ExpiresAt <= value.IssuedAt ||
		value.ExpiresAt-value.IssuedAt > UbuntuSecurityUpdateV1MaximumRequestLifetimeMilliseconds {
		return false
	}
	if _, ok := utcSecondV5(value.IndexExpiresAt); !ok {
		return false
	}
	if len(value.Packages) == 0 || uint64(len(value.Packages)) > UbuntuSecurityUpdateV1MaximumPackagesPerPlan {
		return false
	}
	for i, pkg := range value.Packages {
		if !validUbuntuSecurityUpdatePackageID(pkg.Name, pkg.Architecture) ||
			!validUbuntuSecurityUpdateVersion(pkg.Installed) ||
			!validUbuntuSecurityUpdateVersion(pkg.Candidate) ||
			pkg.Installed == pkg.Candidate ||
			!validUbuntuSecurityUpdateComponent(pkg.Component) ||
			!ubuntuSecurityUpdateSHA256Hex.MatchString(pkg.SHA256) ||
			!slices.Contains(ubuntuSecurityUpdateV1SelectionValues, pkg.Selection) {
			return false
		}
		if i > 0 {
			prev := value.Packages[i-1]
			if !packageIdentityLess(prev.Name, prev.Architecture, pkg.Name, pkg.Architecture) {
				return false
			}
		}
	}
	return true
}

func validUbuntuSecurityUpdateStatus(value UbuntuSecurityUpdateStatusV1) bool {
	if value.SchemaVersion != UbuntuSecurityUpdateV1FormatVersion ||
		uint64(len(value.RunnerVersion)) > UbuntuSecurityUpdateV1RunnerVersionUtf8Bytes ||
		!ubuntuSecurityUpdateRunnerVersion.MatchString(value.RunnerVersion) ||
		!slices.Contains(ubuntuSecurityUpdateV1SwitchStateValues, value.SwitchState) ||
		!slices.Contains(ubuntuSecurityUpdateV1TrustStateValues, value.TrustState) {
		return false
	}
	ready := value.TrustState == UbuntuSecurityUpdateV1TrustStateReady
	if (value.KeyEpoch != nil) != ready || (value.KeyFingerprint != nil) != ready {
		return false
	}
	if ready && (*value.KeyEpoch == 0 || !ubuntuSecurityUpdateIntegers(*value.KeyEpoch) || !validUbuntuSecurityUpdateDigest(*value.KeyFingerprint)) {
		return false
	}
	if value.LastRefusal != nil && !validUbuntuSecurityUpdateReason(*value.LastRefusal, ubuntuSecurityUpdateV1RefusalReasonValues) {
		return false
	}
	return validUbuntuSecurityUpdateAssessment(value.Assessment)
}

func validUbuntuSecurityUpdateAssessment(assessment UbuntuSecurityUpdateAssessmentV1) bool {
	switch assessment.State {
	case UbuntuSecurityUpdateV1AssessmentStateStale, UbuntuSecurityUpdateV1AssessmentStateUnavailable:
		return assessment.ObservationID == nil && assessment.ObservedAt == nil &&
			assessment.IndexDate == nil && assessment.IndexExpiresAt == nil && assessment.Updates == nil
	case UbuntuSecurityUpdateV1AssessmentStateComplete:
		if assessment.ObservationID == nil || assessment.ObservedAt == nil ||
			assessment.IndexDate == nil || assessment.IndexExpiresAt == nil || assessment.Updates == nil {
			return false
		}
	default:
		return false
	}
	if !validUbuntuSecurityUpdateUUIDs(*assessment.ObservationID) {
		return false
	}
	observedAt, ok := utcSecondV5(*assessment.ObservedAt)
	if !ok {
		return false
	}
	indexDate, ok := utcSecondV5(*assessment.IndexDate)
	if !ok || indexDate.After(observedAt) {
		return false
	}
	indexExpiresAt, ok := utcSecondV5(*assessment.IndexExpiresAt)
	if !ok || !indexExpiresAt.After(observedAt) {
		return false
	}
	updates := *assessment.Updates
	if uint64(len(updates)) > UbuntuSecurityUpdateV1MaximumUpdatesInStatus {
		return false
	}
	eligibilityByID := make(map[[2]string]string, len(updates))
	for _, row := range updates {
		key := [2]string{row.Name, row.Architecture}
		if _, duplicate := eligibilityByID[key]; duplicate {
			return false
		}
		if !validUbuntuSecurityUpdatePackageID(row.Name, row.Architecture) ||
			!validUbuntuSecurityUpdateVersion(row.Installed) ||
			!validUbuntuSecurityUpdateVersion(row.Candidate) ||
			row.Installed == row.Candidate ||
			!validUbuntuSecurityUpdateComponent(row.Component) ||
			!ubuntuSecurityUpdateSHA256Hex.MatchString(row.SHA256) ||
			!slices.Contains(ubuntuSecurityUpdateV1EligibilityValues, row.Eligibility) ||
			!slices.Contains(ubuntuSecurityUpdateV1PlanStatusValues, row.PlanStatus) {
			return false
		}
		eligibilityByID[key] = row.Eligibility
	}
	for _, row := range updates {
		if row.PlanStatus == UbuntuSecurityUpdateV1PlanStatusReady {
			if row.Eligibility != UbuntuSecurityUpdateV1EligibilityEligible || row.BlockReason != nil ||
				uint64(len(row.RequiredUpgrades)) > UbuntuSecurityUpdateV1MaximumRequiredUpgradesPerPackage {
				return false
			}
			for i, ref := range row.RequiredUpgrades {
				if !validUbuntuSecurityUpdatePackageID(ref.Name, ref.Architecture) ||
					(ref.Name == row.Name && ref.Architecture == row.Architecture) {
					return false
				}
				if i > 0 {
					prev := row.RequiredUpgrades[i-1]
					if !packageIdentityLess(prev.Name, prev.Architecture, ref.Name, ref.Architecture) {
						return false
					}
				}
				if eligibilityByID[[2]string{ref.Name, ref.Architecture}] != UbuntuSecurityUpdateV1EligibilityEligible {
					return false
				}
			}
		} else {
			if len(row.RequiredUpgrades) != 0 {
				return false
			}
			if row.BlockReason != nil && !validUbuntuSecurityUpdateReason(*row.BlockReason, ubuntuSecurityUpdateV1BlockReasonValues) {
				return false
			}
		}
	}
	return true
}

func validUbuntuSecurityUpdateResult(value UbuntuSecurityUpdateResultV1) bool {
	if value.SchemaVersion != UbuntuSecurityUpdateV1FormatVersion ||
		!validUbuntuSecurityUpdateUUIDs(value.RunID, value.InstanceID, value.DeviceID) ||
		!validUbuntuSecurityUpdateDigest(value.DeviceKeySHA256) ||
		!validUbuntuSecurityUpdateDigest(value.RequestDigest) ||
		!slices.Contains(ubuntuSecurityUpdateV1OutcomeValues, value.Outcome) ||
		!ubuntuSecurityUpdateIntegers(value.FinishedAt) {
		return false
	}
	needsRefusal := value.Outcome == UbuntuSecurityUpdateV1OutcomeRefused || value.Outcome == UbuntuSecurityUpdateV1OutcomeUnavailable
	if (value.RefusalReason != nil) != needsRefusal {
		return false
	}
	if needsRefusal && !validUbuntuSecurityUpdateReason(*value.RefusalReason, ubuntuSecurityUpdateV1RefusalReasonValues) {
		return false
	}
	started := value.Outcome == UbuntuSecurityUpdateV1OutcomeSucceeded ||
		value.Outcome == UbuntuSecurityUpdateV1OutcomeFailed ||
		value.Outcome == UbuntuSecurityUpdateV1OutcomeOutcomeUnknown
	if (value.StartedAt != nil) != started {
		return false
	}
	if started && (!ubuntuSecurityUpdateIntegers(*value.StartedAt) || *value.StartedAt > value.FinishedAt) {
		return false
	}
	if !started && value.DpkgExitCode != nil {
		return false
	}
	if value.DpkgExitCode != nil && *value.DpkgExitCode > UbuntuSecurityUpdateV1DpkgExitCode {
		return false
	}
	if len(value.Packages) == 0 || uint64(len(value.Packages)) > UbuntuSecurityUpdateV1MaximumPackagesPerPlan {
		return false
	}
	for i, pkg := range value.Packages {
		if !validUbuntuSecurityUpdatePackageID(pkg.Name, pkg.Architecture) ||
			!validUbuntuSecurityUpdateVersion(pkg.ExpectedInstalled) ||
			!validUbuntuSecurityUpdateVersion(pkg.ExpectedCandidate) ||
			pkg.ExpectedInstalled == pkg.ExpectedCandidate ||
			(pkg.ObservedBefore != nil && !validUbuntuSecurityUpdateVersion(*pkg.ObservedBefore)) ||
			(pkg.ObservedAfter != nil && !validUbuntuSecurityUpdateVersion(*pkg.ObservedAfter)) ||
			!slices.Contains(ubuntuSecurityUpdateV1PackageOutcomeStatusValues, pkg.Status) {
			return false
		}
		if i > 0 {
			prev := value.Packages[i-1]
			if !packageIdentityLess(prev.Name, prev.Architecture, pkg.Name, pkg.Architecture) {
				return false
			}
		}
	}
	return true
}
