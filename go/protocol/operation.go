package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"sort"

	catalogueprotocol "github.com/m7kni/brewmdm-protocol/go/catalogue"
)

const OperationDomainV1 = "brewmdm.operation"

const (
	OperationTargetSnapshotV1SchemaID         = "urn:brewmdm:protocol:operation-target-snapshot:v1"
	OperationRequestV1SchemaID                = "urn:brewmdm:protocol:operation-request:v1"
	CommandRequestV1SchemaID                  = "urn:brewmdm:protocol:command-request:v1"
	OperationOfferV1SchemaID                  = "urn:brewmdm:protocol:operation-offer:v1"
	CommandOfferV1SchemaID                    = "urn:brewmdm:protocol:command-offer:v1"
	OperationAcknowledgementRequestV1SchemaID = "urn:brewmdm:protocol:operation-acknowledgement-request:v1"
	OperationAcknowledgementReceiptV1SchemaID = "urn:brewmdm:protocol:operation-acknowledgement-receipt:v1"
	OperationStartRequestV1SchemaID           = "urn:brewmdm:protocol:operation-start-request:v1"
	OperationStartReceiptV1SchemaID           = "urn:brewmdm:protocol:operation-start-receipt:v1"
	OperationOutputChunkV1SchemaID            = "urn:brewmdm:protocol:operation-output-chunk:v1"
	OperationOutputChunkReceiptV1SchemaID     = "urn:brewmdm:protocol:operation-output-chunk-receipt:v1"
	OperationOutputManifestV1SchemaID         = "urn:brewmdm:protocol:operation-output-manifest:v1"
	OperationOutputSummaryV1SchemaID          = "urn:brewmdm:protocol:operation-output-summary:v1"
	CommandResultV1SchemaID                   = "urn:brewmdm:protocol:command-result:v1"
	CommandResultReceiptV1SchemaID            = "urn:brewmdm:protocol:command-result-receipt:v1"
	OperationResultV1SchemaID                 = "urn:brewmdm:protocol:operation-result:v1"
	OperationResultReceiptV1SchemaID          = "urn:brewmdm:protocol:operation-result-receipt:v1"
	OperationFailureRequestV1SchemaID         = "urn:brewmdm:protocol:operation-failure-request:v1"
	OperationFailureReceiptV1SchemaID         = "urn:brewmdm:protocol:operation-failure-receipt:v1"
	OperationJournalRecordV1SchemaID          = "urn:brewmdm:protocol:operation-journal-record:v1"
)

type PolicyIdentityV1 struct {
	EffectiveRevision           uint64 `json:"effectiveRevision"`
	AuthenticatedEnvelopeDigest string `json:"authenticatedEnvelopeDigest"`
}
type TargetBindingV1 struct {
	EndpointID           string `json:"endpointId"`
	DeviceKeyID          string `json:"deviceKeyId"`
	DeviceKeyFingerprint string `json:"deviceKeyFingerprint"`
	AuthorityVersion     uint64 `json:"authorityVersion"`
}
type OperationTargetSnapshotEntryV1 struct {
	TargetBinding  TargetBindingV1  `json:"targetBinding"`
	PolicyIdentity PolicyIdentityV1 `json:"policyIdentity"`
}
type OperationBaseV1 struct {
	SchemaID        string `json:"schemaId"`
	ProtocolVersion uint64 `json:"protocolVersion"`
}
type OperationTargetSnapshotV1 struct {
	OperationBaseV1
	Targets []OperationTargetSnapshotEntryV1 `json:"targets"`
}
type OperationLocalMacOSUserV1 = catalogueprotocol.CatalogueLocalMacOSUserV1
type OperationRequestCreatorV1 struct {
	Kind      string                     `json:"kind"`
	UserID    *string                    `json:"userId,omitempty"`
	DeviceID  *string                    `json:"deviceId,omitempty"`
	LocalUser *OperationLocalMacOSUserV1 `json:"localUser,omitempty"`
}
type OperationRequestV1 struct {
	OperationBaseV1
	OperationID          string                       `json:"operationId"`
	Operation            HomebrewPolicyOperationV1    `json:"operation"`
	Target               HomebrewPackageReferenceV1   `json:"target"`
	CaskUpgradePolicy    *HomebrewCaskUpgradePolicyV1 `json:"caskUpgradePolicy,omitempty"`
	TargetSnapshotDigest string                       `json:"targetSnapshotDigest"`
	Creator              OperationRequestCreatorV1    `json:"creator"`
	CreatedAt            uint64                       `json:"createdAt"`
}
type CommandRequestV1 struct {
	OperationBaseV1
	OperationID          string                      `json:"operationId"`
	Subcommand           string                      `json:"subcommand"`
	Mutating             bool                        `json:"mutating"`
	Target               *HomebrewPackageReferenceV1 `json:"target"`
	Flags                []string                    `json:"flags"`
	TargetSnapshotDigest string                      `json:"targetSnapshotDigest"`
	Creator              OperationRequestCreatorV1   `json:"creator"`
	CreatedAt            uint64                      `json:"createdAt"`
}

func ValidOperationRequestCreatorV1(value OperationRequestCreatorV1) bool {
	switch value.Kind {
	case "console-user":
		return value.UserID != nil && value.DeviceID == nil && value.LocalUser == nil && operationUUIDV1.MatchString(*value.UserID)
	case "device-self-service":
		return value.UserID == nil && value.DeviceID != nil && value.LocalUser != nil &&
			operationUUIDV1.MatchString(*value.DeviceID) && value.LocalUser.Kind == "local-macos-user" &&
			value.LocalUser.UID >= catalogueprotocol.CatalogueV1LocalUserUIDMinimum &&
			value.LocalUser.UID <= catalogueprotocol.CatalogueV1LocalUserUIDMaximum &&
			value.LocalUser.AuditSessionID >= int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMinimum) &&
			value.LocalUser.AuditSessionID <= int64(catalogueprotocol.CatalogueV1LocalUserAuditSessionIDMaximum)
	default:
		return false
	}
}

type OperationOfferV1 struct {
	OperationBaseV1
	OperationID       string                       `json:"operationId"`
	DeliveryAttemptID string                       `json:"deliveryAttemptId"`
	RequestDigest     string                       `json:"requestDigest"`
	TargetBinding     TargetBindingV1              `json:"targetBinding"`
	Operation         HomebrewPolicyOperationV1    `json:"operation"`
	Target            HomebrewPackageReferenceV1   `json:"target"`
	CaskUpgradePolicy *HomebrewCaskUpgradePolicyV1 `json:"caskUpgradePolicy,omitempty"`
	PolicyIdentity    PolicyIdentityV1             `json:"policyIdentity"`
	OfferedAt         uint64                       `json:"offeredAt"`
	LeaseExpiresAt    uint64                       `json:"leaseExpiresAt"`
	OfferDigest       string                       `json:"offerDigest"`
}
type CommandOfferV1 struct {
	OperationBaseV1
	OperationID       string                      `json:"operationId"`
	DeliveryAttemptID string                      `json:"deliveryAttemptId"`
	RequestDigest     string                      `json:"requestDigest"`
	TargetBinding     TargetBindingV1             `json:"targetBinding"`
	Subcommand        string                      `json:"subcommand"`
	Mutating          bool                        `json:"mutating"`
	Target            *HomebrewPackageReferenceV1 `json:"target"`
	Flags             []string                    `json:"flags"`
	PolicyIdentity    PolicyIdentityV1            `json:"policyIdentity"`
	OfferedAt         uint64                      `json:"offeredAt"`
	LeaseExpiresAt    uint64                      `json:"leaseExpiresAt"`
	OfferDigest       string                      `json:"offerDigest"`
}

// OperationOfferDraftV1 is the exact digest-excluded offer preimage. The
// builder fixes the protocol envelope and computes OfferDigest; callers never
// supply a placeholder digest.
type OperationOfferDraftV1 struct {
	OperationID       string                       `json:"operationId"`
	DeliveryAttemptID string                       `json:"deliveryAttemptId"`
	RequestDigest     string                       `json:"requestDigest"`
	TargetBinding     TargetBindingV1              `json:"targetBinding"`
	Operation         HomebrewPolicyOperationV1    `json:"operation"`
	Target            HomebrewPackageReferenceV1   `json:"target"`
	CaskUpgradePolicy *HomebrewCaskUpgradePolicyV1 `json:"caskUpgradePolicy,omitempty"`
	PolicyIdentity    PolicyIdentityV1             `json:"policyIdentity"`
	OfferedAt         uint64                       `json:"offeredAt"`
	LeaseExpiresAt    uint64                       `json:"leaseExpiresAt"`
}
type CommandOfferDraftV1 struct {
	OperationID       string                      `json:"operationId"`
	DeliveryAttemptID string                      `json:"deliveryAttemptId"`
	RequestDigest     string                      `json:"requestDigest"`
	TargetBinding     TargetBindingV1             `json:"targetBinding"`
	Subcommand        string                      `json:"subcommand"`
	Mutating          bool                        `json:"mutating"`
	Target            *HomebrewPackageReferenceV1 `json:"target"`
	Flags             []string                    `json:"flags"`
	PolicyIdentity    PolicyIdentityV1            `json:"policyIdentity"`
	OfferedAt         uint64                      `json:"offeredAt"`
	LeaseExpiresAt    uint64                      `json:"leaseExpiresAt"`
}
type OperationAcknowledgementRequestV1 struct {
	OperationBaseV1
	OperationID       string `json:"operationId"`
	DeliveryAttemptID string `json:"deliveryAttemptId"`
	OfferDigest       string `json:"offerDigest"`
	JournalDigest     string `json:"journalDigest"`
	AcknowledgedAt    uint64 `json:"acknowledgedAt"`
}
type OperationAcknowledgementReceiptV1 struct {
	OperationBaseV1
	OperationID       string `json:"operationId"`
	DeliveryAttemptID string `json:"deliveryAttemptId"`
	OfferDigest       string `json:"offerDigest"`
	JournalDigest     string `json:"journalDigest"`
	State             string `json:"state"`
	AcceptedAt        uint64 `json:"acceptedAt"`
}
type OperationStartRequestV1 struct {
	OperationBaseV1
	OperationID       string           `json:"operationId"`
	DeliveryAttemptID string           `json:"deliveryAttemptId"`
	OfferDigest       string           `json:"offerDigest"`
	JournalDigest     string           `json:"journalDigest"`
	PolicyIdentity    PolicyIdentityV1 `json:"policyIdentity"`
	PreStateDigest    string           `json:"preStateDigest"`
	RequestedAt       uint64           `json:"requestedAt"`
}
type OperationStartReceiptV1 struct {
	OperationBaseV1
	OperationID       string           `json:"operationId"`
	DeliveryAttemptID string           `json:"deliveryAttemptId"`
	OfferDigest       string           `json:"offerDigest"`
	State             string           `json:"state"`
	PolicyIdentity    PolicyIdentityV1 `json:"policyIdentity"`
	AcceptedAt        uint64           `json:"acceptedAt"`
}
type OperationOutputChunkV1 struct {
	OperationBaseV1
	OperationID       string `json:"operationId"`
	DeliveryAttemptID string `json:"deliveryAttemptId"`
	OfferDigest       string `json:"offerDigest"`
	Ordinal           uint64 `json:"ordinal"`
	PayloadDigest     string `json:"payloadDigest"`
	Payload           string `json:"payload"`
}
type OperationOutputChunkReceiptV1 struct {
	OperationBaseV1
	OperationID       string `json:"operationId"`
	DeliveryAttemptID string `json:"deliveryAttemptId"`
	OfferDigest       string `json:"offerDigest"`
	Ordinal           uint64 `json:"ordinal"`
	PayloadDigest     string `json:"payloadDigest"`
	AcceptedAt        uint64 `json:"acceptedAt"`
}
type OperationOutputManifestV1 struct {
	OperationBaseV1
	Disposition     string   `json:"disposition"`
	ChunkDigests    []string `json:"chunkDigests"`
	AggregateDigest string   `json:"aggregateDigest"`
	RedactedBytes   uint64   `json:"redactedBytes"`
	Truncated       bool     `json:"truncated"`
}

// OperationOutputSummaryV1 is the only redacted payload that may be captured
// in an operation output manifest. Its categories deliberately carry no raw
// process output.
type OperationOutputSummaryV1 struct {
	OperationBaseV1
	StdoutCategories []string `json:"stdoutCategories"`
	StderrCategories []string `json:"stderrCategories"`
	Termination      string   `json:"termination"`
}
type CommandResultV1 struct {
	OperationBaseV1
	OperationID       string                    `json:"operationId"`
	DeliveryAttemptID string                    `json:"deliveryAttemptId"`
	OfferDigest       string                    `json:"offerDigest"`
	JournalDigest     string                    `json:"journalDigest"`
	ExitStatus        uint64                    `json:"exitStatus"`
	OutputManifest    OperationOutputManifestV1 `json:"outputManifest"`
	CompletedAt       uint64                    `json:"completedAt"`
}
type CommandResultReceiptV1 struct {
	OperationBaseV1
	OperationID          string `json:"operationId"`
	DeliveryAttemptID    string `json:"deliveryAttemptId"`
	OfferDigest          string `json:"offerDigest"`
	OutputManifestDigest string `json:"outputManifestDigest"`
	TargetState          string `json:"targetState"`
	AcceptedAt           uint64 `json:"acceptedAt"`
}
type OperationResultV1 struct {
	OperationBaseV1
	OperationID             string                    `json:"operationId"`
	DeliveryAttemptID       string                    `json:"deliveryAttemptId"`
	OfferDigest             string                    `json:"offerDigest"`
	JournalDigest           string                    `json:"journalDigest"`
	PostStateDigest         *string                   `json:"postStateDigest"`
	ContainmentReportDigest string                    `json:"containmentReportDigest"`
	OutputManifest          OperationOutputManifestV1 `json:"outputManifest"`
	CompletedAt             uint64                    `json:"completedAt"`
}
type OperationResultReceiptV1 struct {
	OperationBaseV1
	OperationID             string `json:"operationId"`
	DeliveryAttemptID       string `json:"deliveryAttemptId"`
	OfferDigest             string `json:"offerDigest"`
	ContainmentReportDigest string `json:"containmentReportDigest"`
	OutputManifestDigest    string `json:"outputManifestDigest"`
	TargetState             string `json:"targetState"`
	AcceptedAt              uint64 `json:"acceptedAt"`
}
type OperationFailureRequestV1 struct {
	OperationBaseV1
	OperationID       string `json:"operationId"`
	DeliveryAttemptID string `json:"deliveryAttemptId"`
	OfferDigest       string `json:"offerDigest"`
	JournalDigest     string `json:"journalDigest"`
	Stage             string `json:"stage"`
	FailureReason     string `json:"failureReason"`
	FailedAt          uint64 `json:"failedAt"`
}
type OperationFailureReceiptV1 struct {
	OperationBaseV1
	OperationID       string `json:"operationId"`
	DeliveryAttemptID string `json:"deliveryAttemptId"`
	OfferDigest       string `json:"offerDigest"`
	JournalDigest     string `json:"journalDigest"`
	Stage             string `json:"stage"`
	FailureReason     string `json:"failureReason"`
	TargetState       string `json:"targetState"`
	AcceptedAt        uint64 `json:"acceptedAt"`
}
type OperationJournalRecordV1 struct {
	OperationBaseV1
	OperationID             string           `json:"operationId"`
	DeliveryAttemptID       string           `json:"deliveryAttemptId"`
	OfferDigest             string           `json:"offerDigest"`
	TargetBinding           TargetBindingV1  `json:"targetBinding"`
	Phase                   string           `json:"phase"`
	PolicyIdentity          PolicyIdentityV1 `json:"policyIdentity"`
	PreStateDigest          *string          `json:"preStateDigest"`
	StartReceiptDigest      *string          `json:"startReceiptDigest"`
	ContainmentReportDigest *string          `json:"containmentReportDigest"`
	ResultDigest            *string          `json:"resultDigest"`
	TerminalDisposition     *string          `json:"terminalDisposition"`
	FailureReason           *string          `json:"failureReason"`
	OutputCaptureStarted    bool             `json:"outputCaptureStarted"`
	NextOutputOrdinal       uint64           `json:"nextOutputOrdinal"`
	UpdatedAt               uint64           `json:"updatedAt"`
}

var operationUUIDV1 = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
var operationIdentityV1 = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$`)

func NewOperationRequestV1() OperationRequestV1 {
	return OperationRequestV1{OperationBaseV1: OperationBaseV1{SchemaID: OperationRequestV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion}}
}
func BuildOperationBytesV1(value any) ([]byte, error) {
	schemaID, err := validateOperationV1(value)
	if err != nil {
		return nil, err
	}
	canonical, err := canonicalOperationJSON(value)
	if err != nil {
		return nil, err
	}
	return frameOperationV1([][]byte{[]byte(OperationDomainV1), []byte(schemaID), canonical}, operationFrameLengthBytesV1(schemaID))
}
func HashOperationV1(value any) ([32]byte, error) {
	var zero [32]byte
	bytes, err := BuildOperationBytesV1(value)
	if err != nil {
		return zero, err
	}
	return sha256.Sum256(bytes), nil
}
func EncodeOperationDigestV1(value [32]byte) string {
	return base64.RawURLEncoding.EncodeToString(value[:])
}
func BuildOperationOfferBytesV1(value OperationOfferDraftV1) ([]byte, error) {
	if !validOperationOfferDraftV1(value) {
		return nil, fmt.Errorf("invalid operation")
	}
	raw, err := canonicalOperationJSON(struct {
		OperationBaseV1
		OperationOfferDraftV1
	}{
		OperationBaseV1:       OperationBaseV1{SchemaID: OperationOfferV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		OperationOfferDraftV1: value,
	})
	if err != nil {
		return nil, err
	}
	var object map[string]any
	if json.Unmarshal(raw, &object) != nil {
		return nil, fmt.Errorf("invalid operation")
	}
	delete(object, "offerDigest")
	raw, err = json.Marshal(object)
	if err != nil {
		return nil, err
	}
	return frameOperationV1([][]byte{[]byte(OperationDomainV1), []byte(OperationOfferV1SchemaID), raw}, OperationCommandFrameLengthBytes)
}
func validOperationOfferDraftV1(value OperationOfferDraftV1) bool {
	return operationUUIDV1.MatchString(value.OperationID) &&
		operationUUIDV1.MatchString(value.DeliveryAttemptID) &&
		validDigestV1(value.RequestDigest) &&
		validateBindingV1(value.TargetBinding) == nil &&
		operationKindV1(value.Operation) &&
		validOperationTargetV1(value.Operation, value.Target) &&
		validCaskUpgradeChoiceV1(value.Operation, value.Target, value.CaskUpgradePolicy) &&
		validPolicyV1(value.PolicyIdentity) &&
		safeOperationIntegerV1(value.OfferedAt) &&
		safeOperationIntegerV1(value.LeaseExpiresAt) &&
		value.LeaseExpiresAt > value.OfferedAt &&
		value.LeaseExpiresAt-value.OfferedAt <= OperationTransportOfferLeaseSeconds
}
func HashOperationOfferV1(value OperationOfferDraftV1) ([32]byte, error) {
	var zero [32]byte
	bytes, err := BuildOperationOfferBytesV1(value)
	if err != nil {
		return zero, err
	}
	return sha256.Sum256(bytes), nil
}

// BuildOperationOfferV1 constructs a fully validated wire offer from its exact
// digest-excluded preimage.
func BuildOperationOfferV1(value OperationOfferDraftV1) (OperationOfferV1, error) {
	var zero OperationOfferV1
	hash, err := HashOperationOfferV1(value)
	if err != nil {
		return zero, err
	}
	offer := OperationOfferV1{
		OperationBaseV1:   OperationBaseV1{SchemaID: OperationOfferV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		OperationID:       value.OperationID,
		DeliveryAttemptID: value.DeliveryAttemptID,
		RequestDigest:     value.RequestDigest,
		TargetBinding:     value.TargetBinding,
		Operation:         value.Operation,
		Target:            value.Target,
		CaskUpgradePolicy: value.CaskUpgradePolicy,
		PolicyIdentity:    value.PolicyIdentity,
		OfferedAt:         value.OfferedAt,
		LeaseExpiresAt:    value.LeaseExpiresAt,
		OfferDigest:       EncodeOperationDigestV1(hash),
	}
	if _, err := validateOperationV1(offer); err != nil || !VerifyOperationOfferDigestV1(offer) {
		return zero, fmt.Errorf("invalid operation")
	}
	return offer, nil
}
func VerifyOperationOfferDigestV1(value OperationOfferV1) bool {
	if _, err := validateOperationV1(value); err != nil {
		return false
	}
	hash, err := HashOperationOfferV1(OperationOfferDraftV1{OperationID: value.OperationID, DeliveryAttemptID: value.DeliveryAttemptID, RequestDigest: value.RequestDigest, TargetBinding: value.TargetBinding, Operation: value.Operation, Target: value.Target, CaskUpgradePolicy: value.CaskUpgradePolicy, PolicyIdentity: value.PolicyIdentity, OfferedAt: value.OfferedAt, LeaseExpiresAt: value.LeaseExpiresAt})
	return err == nil && EncodeOperationDigestV1(hash) == value.OfferDigest
}

func BuildCommandOfferBytesV1(value CommandOfferDraftV1) ([]byte, error) {
	if !validCommandOfferDraftV1(value) {
		return nil, fmt.Errorf("invalid operation")
	}
	raw, err := canonicalOperationJSON(struct {
		OperationBaseV1
		CommandOfferDraftV1
	}{
		OperationBaseV1:     OperationBaseV1{SchemaID: CommandOfferV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		CommandOfferDraftV1: value,
	})
	if err != nil {
		return nil, err
	}
	return frameOperationV1([][]byte{[]byte(OperationDomainV1), []byte(CommandOfferV1SchemaID), raw}, OperationCommandFrameLengthBytes)
}

func validCommandOfferDraftV1(value CommandOfferDraftV1) bool {
	return operationUUIDV1.MatchString(value.OperationID) &&
		operationUUIDV1.MatchString(value.DeliveryAttemptID) &&
		validDigestV1(value.RequestDigest) &&
		validateBindingV1(value.TargetBinding) == nil &&
		validCommandV1(value.Subcommand, value.Mutating, value.Target, value.Flags) &&
		validPolicyV1(value.PolicyIdentity) &&
		safeOperationIntegerV1(value.OfferedAt) &&
		safeOperationIntegerV1(value.LeaseExpiresAt) &&
		value.LeaseExpiresAt > value.OfferedAt &&
		value.LeaseExpiresAt-value.OfferedAt <= OperationTransportOfferLeaseSeconds
}

func HashCommandOfferV1(value CommandOfferDraftV1) ([32]byte, error) {
	var zero [32]byte
	bytes, err := BuildCommandOfferBytesV1(value)
	if err != nil {
		return zero, err
	}
	return sha256.Sum256(bytes), nil
}

func BuildCommandOfferV1(value CommandOfferDraftV1) (CommandOfferV1, error) {
	var zero CommandOfferV1
	hash, err := HashCommandOfferV1(value)
	if err != nil {
		return zero, err
	}
	offer := CommandOfferV1{
		OperationBaseV1:   OperationBaseV1{SchemaID: CommandOfferV1SchemaID, ProtocolVersion: OperationCommandProtocolVersion},
		OperationID:       value.OperationID,
		DeliveryAttemptID: value.DeliveryAttemptID,
		RequestDigest:     value.RequestDigest,
		TargetBinding:     value.TargetBinding,
		Subcommand:        value.Subcommand,
		Mutating:          value.Mutating,
		Target:            value.Target,
		Flags:             value.Flags,
		PolicyIdentity:    value.PolicyIdentity,
		OfferedAt:         value.OfferedAt,
		LeaseExpiresAt:    value.LeaseExpiresAt,
		OfferDigest:       EncodeOperationDigestV1(hash),
	}
	if _, err := validateOperationV1(offer); err != nil || !VerifyCommandOfferDigestV1(offer) {
		return zero, fmt.Errorf("invalid operation")
	}
	return offer, nil
}

func VerifyCommandOfferDigestV1(value CommandOfferV1) bool {
	if _, err := validateOperationV1(value); err != nil {
		return false
	}
	hash, err := HashCommandOfferV1(CommandOfferDraftV1{OperationID: value.OperationID, DeliveryAttemptID: value.DeliveryAttemptID, RequestDigest: value.RequestDigest, TargetBinding: value.TargetBinding, Subcommand: value.Subcommand, Mutating: value.Mutating, Target: value.Target, Flags: value.Flags, PolicyIdentity: value.PolicyIdentity, OfferedAt: value.OfferedAt, LeaseExpiresAt: value.LeaseExpiresAt})
	return err == nil && EncodeOperationDigestV1(hash) == value.OfferDigest
}

func DecodeOperationTargetSnapshotV1(raw []byte) (OperationTargetSnapshotV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationTargetSnapshotV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationRequestV1(raw []byte) (OperationRequestV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationRequestV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeCommandRequestV1(raw []byte) (CommandRequestV1, error) {
	return decodeOperationTypedV1(raw, func(v CommandRequestV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationOfferV1(raw []byte) (OperationOfferV1, error) {
	if uint64(len(raw)) > OperationTransportOfferIngressBytes {
		return OperationOfferV1{}, fmt.Errorf("invalid operation")
	}
	value, err := decodeOperationTypedV1(raw, func(v OperationOfferV1) bool { _, err := validateOperationV1(v); return err == nil })
	if err != nil || !VerifyOperationOfferDigestV1(value) {
		return OperationOfferV1{}, fmt.Errorf("invalid operation")
	}
	return value, nil
}
func DecodeCommandOfferV1(raw []byte) (CommandOfferV1, error) {
	if uint64(len(raw)) > OperationTransportOfferIngressBytes {
		return CommandOfferV1{}, fmt.Errorf("invalid operation")
	}
	value, err := decodeOperationTypedV1(raw, func(v CommandOfferV1) bool { _, err := validateOperationV1(v); return err == nil })
	if err != nil || !VerifyCommandOfferDigestV1(value) {
		return CommandOfferV1{}, fmt.Errorf("invalid operation")
	}
	return value, nil
}
func DecodeOperationAcknowledgementRequestV1(raw []byte) (OperationAcknowledgementRequestV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationAcknowledgementRequestV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationAcknowledgementReceiptV1(raw []byte) (OperationAcknowledgementReceiptV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationAcknowledgementReceiptV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationStartRequestV1(raw []byte) (OperationStartRequestV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationStartRequestV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationStartReceiptV1(raw []byte) (OperationStartReceiptV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationStartReceiptV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationOutputChunkV1(raw []byte) (OperationOutputChunkV1, error) {
	return decodeOperationOutputTypedV1(raw, func(v OperationOutputChunkV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationOutputChunkReceiptV1(raw []byte) (OperationOutputChunkReceiptV1, error) {
	return decodeOperationOutputTypedV1(raw, func(v OperationOutputChunkReceiptV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationOutputManifestV1(raw []byte) (OperationOutputManifestV1, error) {
	return decodeOperationOutputTypedV1(raw, func(v OperationOutputManifestV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationOutputSummaryV1(raw []byte) (OperationOutputSummaryV1, error) {
	value, err := decodeOperationOutputTypedV1(raw, func(v OperationOutputSummaryV1) bool { _, err := validateOperationV1(v); return err == nil })
	if err != nil {
		return OperationOutputSummaryV1{}, err
	}
	canonical, err := canonicalOperationJSON(value)
	if err != nil || !bytes.Equal(raw, canonical) {
		return OperationOutputSummaryV1{}, fmt.Errorf("invalid operation")
	}
	return value, nil
}
func DecodeCommandResultV1(raw []byte) (CommandResultV1, error) {
	return decodeOperationTypedV1(raw, func(v CommandResultV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeCommandResultReceiptV1(raw []byte) (CommandResultReceiptV1, error) {
	return decodeOperationTypedV1(raw, func(v CommandResultReceiptV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationResultV1(raw []byte) (OperationResultV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationResultV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationResultReceiptV1(raw []byte) (OperationResultReceiptV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationResultReceiptV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationFailureRequestV1(raw []byte) (OperationFailureRequestV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationFailureRequestV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationFailureReceiptV1(raw []byte) (OperationFailureReceiptV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationFailureReceiptV1) bool { _, err := validateOperationV1(v); return err == nil })
}
func DecodeOperationJournalRecordV1(raw []byte) (OperationJournalRecordV1, error) {
	return decodeOperationTypedV1(raw, func(v OperationJournalRecordV1) bool { _, err := validateOperationV1(v); return err == nil })
}

func decodeOperationTypedV1[T any](raw []byte, valid func(T) bool) (T, error) {
	return decodeOperationTypedWithLimitsV1(raw, valid, OperationTransportMessageIngressBytes, OperationCommandNestingDepth, OperationCommandAggregateJsonNodes)
}
func decodeOperationTypedWithLimitsV1[T any](raw []byte, valid func(T) bool, maximumBytes, maximumDepth, maximumNodes uint64) (T, error) {
	var zero T
	if uint64(len(raw)) > maximumBytes || !validOperationJSONStructureV1(raw, maximumDepth, maximumNodes) || hasDuplicateOperationJSONKeys(raw) || !validOperationRawKeysV1(raw) {
		return zero, fmt.Errorf("invalid operation")
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	var value T
	if err := decoder.Decode(&value); err != nil || !valid(value) {
		return zero, fmt.Errorf("invalid operation")
	}
	var extra any
	if err := decoder.Decode(&extra); err != io.EOF {
		return zero, fmt.Errorf("invalid operation")
	}
	return value, nil
}
func validOperationRawKeysV1(raw []byte) bool {
	var root map[string]json.RawMessage
	if json.Unmarshal(raw, &root) != nil {
		return false
	}
	schemaRaw, ok := root["schemaId"]
	if !ok {
		return false
	}
	var schema string
	if json.Unmarshal(schemaRaw, &schema) != nil {
		return false
	}
	fields := map[string][]string{
		OperationTargetSnapshotV1SchemaID: {"schemaId", "protocolVersion", "targets"}, OperationRequestV1SchemaID: {"schemaId", "protocolVersion", "operationId", "operation", "target", "targetSnapshotDigest", "creator", "createdAt"}, CommandRequestV1SchemaID: {"schemaId", "protocolVersion", "operationId", "subcommand", "mutating", "target", "flags", "targetSnapshotDigest", "creator", "createdAt"}, OperationOfferV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "requestDigest", "targetBinding", "operation", "target", "policyIdentity", "offeredAt", "leaseExpiresAt", "offerDigest"}, CommandOfferV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "requestDigest", "targetBinding", "subcommand", "mutating", "target", "flags", "policyIdentity", "offeredAt", "leaseExpiresAt", "offerDigest"}, OperationAcknowledgementRequestV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "acknowledgedAt"}, OperationAcknowledgementReceiptV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "state", "acceptedAt"}, OperationStartRequestV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "policyIdentity", "preStateDigest", "requestedAt"}, OperationStartReceiptV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "state", "policyIdentity", "acceptedAt"}, OperationOutputChunkV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "ordinal", "payloadDigest", "payload"}, OperationOutputChunkReceiptV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "ordinal", "payloadDigest", "acceptedAt"}, OperationOutputManifestV1SchemaID: {"schemaId", "protocolVersion", "disposition", "chunkDigests", "aggregateDigest", "redactedBytes", "truncated"}, OperationOutputSummaryV1SchemaID: {"schemaId", "protocolVersion", "stdoutCategories", "stderrCategories", "termination"}, CommandResultV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "exitStatus", "outputManifest", "completedAt"}, CommandResultReceiptV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "outputManifestDigest", "targetState", "acceptedAt"}, OperationResultV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "postStateDigest", "containmentReportDigest", "outputManifest", "completedAt"}, OperationResultReceiptV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "containmentReportDigest", "outputManifestDigest", "targetState", "acceptedAt"}, OperationFailureRequestV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "stage", "failureReason", "failedAt"}, OperationFailureReceiptV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "stage", "failureReason", "targetState", "acceptedAt"}, OperationJournalRecordV1SchemaID: {"schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "targetBinding", "phase", "policyIdentity", "preStateDigest", "startReceiptDigest", "containmentReportDigest", "resultDigest", "terminalDisposition", "failureReason", "outputCaptureStarted", "nextOutputOrdinal", "updatedAt"},
	}
	expected := fields[schema]
	// caskUpgradePolicy is required exactly when the record is a cask upgrade and
	// forbidden otherwise, so the contract cannot express a silent default.
	// Appending it to the exact key set enforces both halves in one place.
	if schema == OperationRequestV1SchemaID || schema == OperationOfferV1SchemaID {
		if operationRawCaskUpgradeV1(root) {
			expected = append(append([]string(nil), expected...), "caskUpgradePolicy")
			var policy string
			if json.Unmarshal(root["caskUpgradePolicy"], &policy) != nil || !validCaskUpgradePolicyV1(HomebrewCaskUpgradePolicyV1(policy)) {
				return false
			}
		}
	}
	if !exactOperationRawKeysV1(root, expected) {
		return false
	}
	for _, key := range expected {
		if operationRawNullV1(root[key]) && !operationNullableRawFieldV1(schema, key) {
			return false
		}
	}
	if creatorRaw, ok := root["creator"]; ok {
		var creator map[string]json.RawMessage
		if json.Unmarshal(creatorRaw, &creator) != nil {
			return false
		}
		var kind string
		if json.Unmarshal(creator["kind"], &kind) != nil {
			return false
		}
		switch kind {
		case "console-user":
			if !exactOperationRawKeysV1(creator, []string{"kind", "userId"}) {
				return false
			}
		case "device-self-service":
			if !exactOperationRawKeysV1(creator, []string{"kind", "deviceId", "localUser"}) {
				return false
			}
			var localUser map[string]json.RawMessage
			if json.Unmarshal(creator["localUser"], &localUser) != nil || !exactOperationRawKeysV1(localUser, []string{"kind", "uid", "auditSessionId"}) {
				return false
			}
			for _, value := range localUser {
				if operationRawNullV1(value) {
					return false
				}
			}
		default:
			return false
		}
		for _, value := range creator {
			if operationRawNullV1(value) {
				return false
			}
		}
	}
	for key, keys := range map[string][]string{"target": {"kind", "identity"}, "targetBinding": {"endpointId", "deviceKeyId", "deviceKeyFingerprint", "authorityVersion"}, "policyIdentity": {"effectiveRevision", "authenticatedEnvelopeDigest"}, "outputManifest": {"schemaId", "protocolVersion", "disposition", "chunkDigests", "aggregateDigest", "redactedBytes", "truncated"}} {
		if nested, ok := root[key]; ok {
			if operationRawNullV1(nested) && key == "target" && (schema == CommandRequestV1SchemaID || schema == CommandOfferV1SchemaID) {
				continue
			}
			var object map[string]json.RawMessage
			if json.Unmarshal(nested, &object) != nil || !exactOperationRawKeysV1(object, keys) {
				return false
			}
			for _, nestedKey := range keys {
				if operationRawNullV1(object[nestedKey]) {
					return false
				}
			}
		}
	}
	if targets, ok := root["targets"]; ok {
		var values []map[string]json.RawMessage
		if json.Unmarshal(targets, &values) != nil {
			return false
		}
		for _, value := range values {
			if !exactOperationRawKeysV1(value, []string{"targetBinding", "policyIdentity"}) {
				return false
			}
			var binding, policy map[string]json.RawMessage
			if json.Unmarshal(value["targetBinding"], &binding) != nil || json.Unmarshal(value["policyIdentity"], &policy) != nil || !exactOperationRawKeysV1(binding, []string{"endpointId", "deviceKeyId", "deviceKeyFingerprint", "authorityVersion"}) || !exactOperationRawKeysV1(policy, []string{"effectiveRevision", "authenticatedEnvelopeDigest"}) {
				return false
			}
			for _, nested := range []map[string]json.RawMessage{binding, policy} {
				for _, item := range nested {
					if operationRawNullV1(item) {
						return false
					}
				}
			}
		}
	}
	return true
}
func operationRawCaskUpgradeV1(root map[string]json.RawMessage) bool {
	var operation string
	if json.Unmarshal(root["operation"], &operation) != nil || operation != string(HomebrewPolicyOperationV1Upgrade) {
		return false
	}
	var target struct {
		Kind string `json:"kind"`
	}
	return json.Unmarshal(root["target"], &target) == nil && target.Kind == string(HomebrewPackageKindV1Cask)
}
func operationRawNullV1(value json.RawMessage) bool {
	return bytes.Equal(bytes.TrimSpace(value), []byte("null"))
}
func operationNullableRawFieldV1(schema, field string) bool {
	if (schema == CommandRequestV1SchemaID || schema == CommandOfferV1SchemaID) && field == "target" {
		return true
	}
	if schema == OperationResultV1SchemaID {
		return field == "postStateDigest"
	}
	if schema == OperationJournalRecordV1SchemaID {
		return field == "preStateDigest" || field == "startReceiptDigest" || field == "containmentReportDigest" || field == "resultDigest" || field == "terminalDisposition" || field == "failureReason"
	}
	return false
}
func exactOperationRawKeysV1(value map[string]json.RawMessage, expected []string) bool {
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
func decodeOperationOutputTypedV1[T any](raw []byte, valid func(T) bool) (T, error) {
	return decodeOperationTypedWithLimitsV1(raw, valid, OperationOutputIngressBytes, OperationOutputNestingDepth, OperationOutputAggregateJsonNodes)
}
func validOperationJSONStructureV1(raw []byte, maximumDepth, maximumNodes uint64) bool {
	return (&jsonPreflight{raw: raw, maximumDepth: int(maximumDepth), maximumNodes: int(maximumNodes)}).run() == nil
}
func hasDuplicateOperationJSONKeys(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	if err := walkOperationJSONValue(decoder); err != nil {
		return true
	}
	_, err := decoder.Token()
	return err != io.EOF
}
func walkOperationJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return err
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		keys := map[string]struct{}{}
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return err
			}
			name, ok := key.(string)
			if !ok {
				return fmt.Errorf("invalid operation")
			}
			if _, exists := keys[name]; exists {
				return fmt.Errorf("invalid operation")
			}
			keys[name] = struct{}{}
			if err := walkOperationJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	case '[':
		for decoder.More() {
			if err := walkOperationJSONValue(decoder); err != nil {
				return err
			}
		}
		_, err := decoder.Token()
		return err
	}
	return fmt.Errorf("invalid operation")
}

func validateOperationV1(value any) (string, error) {
	var schemaID string
	switch v := value.(type) {
	case OperationTargetSnapshotV1:
		schemaID = v.SchemaID
		if v.SchemaID != OperationTargetSnapshotV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion {
			return "", fmt.Errorf("invalid operation")
		}
		if len(v.Targets) == 0 || uint64(len(v.Targets)) > OperationCommandOperationTargets {
			return "", fmt.Errorf("invalid operation")
		}
		previous := ""
		for _, target := range v.Targets {
			if err := validateBindingV1(target.TargetBinding); err != nil || !validPolicyV1(target.PolicyIdentity) || target.TargetBinding.EndpointID <= previous {
				return "", fmt.Errorf("invalid operation")
			}
			previous = target.TargetBinding.EndpointID
		}
	case OperationRequestV1:
		schemaID = v.SchemaID
		if v.SchemaID != OperationRequestV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion {
			return "", fmt.Errorf("invalid operation")
		}
		if err := validateUUIDDigestV1(v.OperationID, "", v.TargetSnapshotDigest); err != nil || !operationKindV1(v.Operation) || !validOperationTargetV1(v.Operation, v.Target) || !validCaskUpgradeChoiceV1(v.Operation, v.Target, v.CaskUpgradePolicy) || !ValidOperationRequestCreatorV1(v.Creator) || !safeOperationIntegerV1(v.CreatedAt) {
			return "", fmt.Errorf("invalid operation")
		}
	case CommandRequestV1:
		schemaID = v.SchemaID
		if v.SchemaID != CommandRequestV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion || validateUUIDDigestV1(v.OperationID, "", v.TargetSnapshotDigest) != nil || !validCommandV1(v.Subcommand, v.Mutating, v.Target, v.Flags) || !ValidOperationRequestCreatorV1(v.Creator) || !safeOperationIntegerV1(v.CreatedAt) {
			return "", fmt.Errorf("invalid operation")
		}
	case OperationOfferV1:
		schemaID = v.SchemaID
		if v.SchemaID != OperationOfferV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion {
			return "", fmt.Errorf("invalid operation")
		}
		if err := validateUUIDDigestV1(v.OperationID, v.DeliveryAttemptID, v.RequestDigest, v.OfferDigest); err != nil || !operationKindV1(v.Operation) || !validOperationTargetV1(v.Operation, v.Target) || !validCaskUpgradeChoiceV1(v.Operation, v.Target, v.CaskUpgradePolicy) || !validPolicyV1(v.PolicyIdentity) || validateBindingV1(v.TargetBinding) != nil || !safeOperationIntegerV1(v.OfferedAt) || !safeOperationIntegerV1(v.LeaseExpiresAt) || v.LeaseExpiresAt <= v.OfferedAt || v.LeaseExpiresAt-v.OfferedAt > OperationTransportOfferLeaseSeconds {
			return "", fmt.Errorf("invalid operation")
		}
	case CommandOfferV1:
		schemaID = v.SchemaID
		if v.SchemaID != CommandOfferV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion || validateUUIDDigestV1(v.OperationID, v.DeliveryAttemptID, v.RequestDigest, v.OfferDigest) != nil || !validCommandV1(v.Subcommand, v.Mutating, v.Target, v.Flags) || !validPolicyV1(v.PolicyIdentity) || validateBindingV1(v.TargetBinding) != nil || !safeOperationIntegerV1(v.OfferedAt) || !safeOperationIntegerV1(v.LeaseExpiresAt) || v.LeaseExpiresAt <= v.OfferedAt || v.LeaseExpiresAt-v.OfferedAt > OperationTransportOfferLeaseSeconds {
			return "", fmt.Errorf("invalid operation")
		}
	case OperationOutputManifestV1:
		schemaID = v.SchemaID
		if v.SchemaID != OperationOutputManifestV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion {
			return "", fmt.Errorf("invalid operation")
		}
		if !validManifestV1(v) {
			return "", fmt.Errorf("invalid operation")
		}
	case OperationOutputSummaryV1:
		schemaID = v.SchemaID
		if v.SchemaID != OperationOutputSummaryV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion || !validOutputSummaryV1(v) {
			return "", fmt.Errorf("invalid operation")
		}
	case CommandResultV1:
		schemaID = v.SchemaID
		if v.SchemaID != CommandResultV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion || v.ExitStatus > OperationCommandExitStatusMaximum || !safeOperationIntegerV1(v.CompletedAt) || !validManifestV1(v.OutputManifest) {
			return "", fmt.Errorf("invalid operation")
		}
		if err := validateUUIDDigestV1(v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.JournalDigest); err != nil {
			return "", fmt.Errorf("invalid operation")
		}
	case OperationResultV1:
		schemaID = v.SchemaID
		if v.SchemaID != OperationResultV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion {
			return "", fmt.Errorf("invalid operation")
		}
		if err := validateUUIDDigestV1(v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.JournalDigest, v.ContainmentReportDigest); err != nil || !validManifestV1(v.OutputManifest) || !safeOperationIntegerV1(v.CompletedAt) {
			return "", fmt.Errorf("invalid operation")
		}
		if v.PostStateDigest != nil && !validDigestV1(*v.PostStateDigest) {
			return "", fmt.Errorf("invalid operation")
		}
	case OperationFailureRequestV1:
		schemaID = v.SchemaID
		if v.SchemaID != OperationFailureRequestV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion || !validFailureV1(v.Stage, v.FailureReason) || !safeOperationIntegerV1(v.FailedAt) {
			return "", fmt.Errorf("invalid operation")
		}
		if err := validateUUIDDigestV1(v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.JournalDigest); err != nil {
			return "", fmt.Errorf("invalid operation")
		}
	case OperationFailureReceiptV1:
		schemaID = v.SchemaID
		if v.SchemaID != OperationFailureReceiptV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion || v.TargetState != "failed" || !validFailureV1(v.Stage, v.FailureReason) || !safeOperationIntegerV1(v.AcceptedAt) {
			return "", fmt.Errorf("invalid operation")
		}
		if err := validateUUIDDigestV1(v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.JournalDigest); err != nil {
			return "", fmt.Errorf("invalid operation")
		}
	case OperationJournalRecordV1:
		schemaID = v.SchemaID
		if v.SchemaID != OperationJournalRecordV1SchemaID || v.ProtocolVersion != OperationCommandProtocolVersion {
			return "", fmt.Errorf("invalid operation")
		}
		if err := validateUUIDDigestV1(v.OperationID, v.DeliveryAttemptID, v.OfferDigest); err != nil || validateBindingV1(v.TargetBinding) != nil || !validPolicyV1(v.PolicyIdentity) || !validJournalV1(v) {
			return "", fmt.Errorf("invalid operation")
		}
	default:
		schemaID = operationSchemaIDForSimpleV1(value)
		if schemaID == "" {
			return "", fmt.Errorf("invalid operation")
		}
	}
	if schemaID == "" || !operationSchemasV1()[schemaID] {
		return "", fmt.Errorf("invalid operation")
	}
	return schemaID, nil
}
func operationSchemaIDForSimpleV1(value any) string {
	switch v := value.(type) {
	case OperationAcknowledgementRequestV1:
		if v.SchemaID == OperationAcknowledgementRequestV1SchemaID && v.ProtocolVersion == OperationCommandProtocolVersion && validSimpleV1(v.SchemaID, v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.JournalDigest) && safeOperationIntegerV1(v.AcknowledgedAt) {
			return v.SchemaID
		}
	case OperationAcknowledgementReceiptV1:
		if v.SchemaID == OperationAcknowledgementReceiptV1SchemaID && v.ProtocolVersion == OperationCommandProtocolVersion && v.State == "acknowledged" && validSimpleV1(v.SchemaID, v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.JournalDigest) && safeOperationIntegerV1(v.AcceptedAt) {
			return v.SchemaID
		}
	case OperationStartRequestV1:
		if v.SchemaID == OperationStartRequestV1SchemaID && v.ProtocolVersion == OperationCommandProtocolVersion && validSimpleV1(v.SchemaID, v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.JournalDigest, v.PreStateDigest) && validPolicyV1(v.PolicyIdentity) && safeOperationIntegerV1(v.RequestedAt) {
			return v.SchemaID
		}
	case OperationStartReceiptV1:
		if v.SchemaID == OperationStartReceiptV1SchemaID && v.ProtocolVersion == OperationCommandProtocolVersion && v.State == "running" && validSimpleV1(v.SchemaID, v.OperationID, v.DeliveryAttemptID, v.OfferDigest) && validPolicyV1(v.PolicyIdentity) && safeOperationIntegerV1(v.AcceptedAt) {
			return v.SchemaID
		}
	case OperationOutputChunkV1:
		payload, err := base64.RawURLEncoding.DecodeString(v.Payload)
		if v.SchemaID == OperationOutputChunkV1SchemaID && v.ProtocolVersion == OperationCommandProtocolVersion && v.Ordinal == 0 && err == nil && uint64(len(payload)) <= OperationOutputChunkBytes && base64.RawURLEncoding.EncodeToString(payload) == v.Payload && validSimpleV1(v.SchemaID, v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.PayloadDigest) && EncodeOperationDigestV1(sha256.Sum256(payload)) == v.PayloadDigest {
			if _, summaryErr := DecodeOperationOutputSummaryV1(payload); summaryErr != nil {
				return ""
			}
			return v.SchemaID
		}
	case OperationOutputChunkReceiptV1:
		if v.SchemaID == OperationOutputChunkReceiptV1SchemaID && v.ProtocolVersion == OperationCommandProtocolVersion && v.Ordinal == 0 && validSimpleV1(v.SchemaID, v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.PayloadDigest) && safeOperationIntegerV1(v.AcceptedAt) {
			return v.SchemaID
		}
	case OperationResultReceiptV1:
		if v.SchemaID == OperationResultReceiptV1SchemaID && v.ProtocolVersion == OperationCommandProtocolVersion && (v.TargetState == "succeeded" || v.TargetState == "failed") && validSimpleV1(v.SchemaID, v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.ContainmentReportDigest, v.OutputManifestDigest) && safeOperationIntegerV1(v.AcceptedAt) {
			return v.SchemaID
		}
	case CommandResultReceiptV1:
		if v.SchemaID == CommandResultReceiptV1SchemaID && v.ProtocolVersion == OperationCommandProtocolVersion && (v.TargetState == "succeeded" || v.TargetState == "failed") && validSimpleV1(v.SchemaID, v.OperationID, v.DeliveryAttemptID, v.OfferDigest, v.OutputManifestDigest) && safeOperationIntegerV1(v.AcceptedAt) {
			return v.SchemaID
		}
	}
	return ""
}
func operationSchemasV1() map[string]bool {
	return map[string]bool{OperationTargetSnapshotV1SchemaID: true, OperationRequestV1SchemaID: true, CommandRequestV1SchemaID: true, OperationOfferV1SchemaID: true, CommandOfferV1SchemaID: true, OperationAcknowledgementRequestV1SchemaID: true, OperationAcknowledgementReceiptV1SchemaID: true, OperationStartRequestV1SchemaID: true, OperationStartReceiptV1SchemaID: true, OperationOutputChunkV1SchemaID: true, OperationOutputChunkReceiptV1SchemaID: true, OperationOutputManifestV1SchemaID: true, OperationOutputSummaryV1SchemaID: true, CommandResultV1SchemaID: true, CommandResultReceiptV1SchemaID: true, OperationResultV1SchemaID: true, OperationResultReceiptV1SchemaID: true, OperationFailureRequestV1SchemaID: true, OperationFailureReceiptV1SchemaID: true, OperationJournalRecordV1SchemaID: true}
}
func validFailureV1(stage, reason string) bool {
	if stage == "prelaunch" {
		return reason == "target-authority-changed" || reason == "policy-refresh-unavailable" || reason == "policy-changed" || reason == "authoritative-state-unavailable" || reason == "mirror-admission-refused" || reason == "mirror-admission-unavailable"
	}
	return stage == "post-start" && (reason == "target-authority-changed" || reason == "policy-changed" || reason == "authoritative-state-unavailable" || reason == "report-construction-or-reservation-unavailable")
}
func validSimpleV1(schema string, values ...string) bool {
	if !operationSchemasV1()[schema] {
		return false
	}
	for index, value := range values {
		if index < 2 {
			if !operationUUIDV1.MatchString(value) {
				return false
			}
		} else if !validDigestV1(value) {
			return false
		}
	}
	return true
}
func validateUUIDDigestV1(operation, attempt string, digests ...string) error {
	if !operationUUIDV1.MatchString(operation) {
		return fmt.Errorf("invalid")
	}
	if attempt != "" && !operationUUIDV1.MatchString(attempt) {
		return fmt.Errorf("invalid")
	}
	for _, digest := range digests {
		if !validDigestV1(digest) {
			return fmt.Errorf("invalid")
		}
	}
	return nil
}
func validDigestV1(value string) bool {
	bytes, err := base64.RawURLEncoding.DecodeString(value)
	return err == nil && len(bytes) == int(OperationCommandDigestBytes) && base64.RawURLEncoding.EncodeToString(bytes) == value
}
func validateBindingV1(value TargetBindingV1) error {
	if !operationUUIDV1.MatchString(value.EndpointID) || !operationUUIDV1.MatchString(value.DeviceKeyID) || !validDigestV1(value.DeviceKeyFingerprint) || !safeOperationIntegerV1(value.AuthorityVersion) {
		return fmt.Errorf("invalid")
	}
	return nil
}
func validPolicyV1(value PolicyIdentityV1) bool {
	return safeOperationIntegerV1(value.EffectiveRevision) && validDigestV1(value.AuthenticatedEnvelopeDigest)
}

// HomebrewCaskUpgradePolicyV1 is the operator's explicit answer to Homebrew's
// --greedy question. Homebrew skips a cask whose application updates itself
// unless --greedy is given, and nothing in this contract distinguishes a cask
// with real versioning from one that updates itself: reference carries only
// kind and identity. Both behaviours are legitimate fleet policy, so the choice
// is carried rather than guessed, and there is deliberately no default.
type HomebrewCaskUpgradePolicyV1 string

const (
	// HomebrewCaskUpgradePolicyV1SkipSelfUpdating maps to brew upgrade --cask.
	HomebrewCaskUpgradePolicyV1SkipSelfUpdating HomebrewCaskUpgradePolicyV1 = "skip-self-updating"
	// HomebrewCaskUpgradePolicyV1IncludeSelfUpdating maps to brew upgrade --cask --greedy.
	HomebrewCaskUpgradePolicyV1IncludeSelfUpdating HomebrewCaskUpgradePolicyV1 = "include-self-updating"
)

func validCaskUpgradePolicyV1(value HomebrewCaskUpgradePolicyV1) bool {
	return value == HomebrewCaskUpgradePolicyV1SkipSelfUpdating || value == HomebrewCaskUpgradePolicyV1IncludeSelfUpdating
}

// validCaskUpgradeChoiceV1 enforces both halves of the contract: a cask upgrade
// must carry a policy, and nothing else may carry one.
func validCaskUpgradeChoiceV1(operation HomebrewPolicyOperationV1, target HomebrewPackageReferenceV1, policy *HomebrewCaskUpgradePolicyV1) bool {
	if target.Kind == HomebrewPackageKindV1Cask && operation == HomebrewPolicyOperationV1Upgrade {
		return policy != nil && validCaskUpgradePolicyV1(*policy)
	}
	return policy == nil
}

func validOperationTargetV1(operation HomebrewPolicyOperationV1, target HomebrewPackageReferenceV1) bool {
	return (target.Kind == HomebrewPackageKindV1Formula || target.Kind == HomebrewPackageKindV1Cask) && uint64(len(target.Identity)) <= OperationCommandPackageIdentityUtf8Bytes && operationIdentityV1.MatchString(target.Identity) && (target.Kind != HomebrewPackageKindV1Cask || operation == HomebrewPolicyOperationV1Upgrade || operation == HomebrewPolicyOperationV1Uninstall)
}
func validCommandV1(subcommand string, mutating bool, target *HomebrewPackageReferenceV1, flags []string) bool {
	commands := map[string]bool{"config": false, "deps": false, "doctor": false, "info": false, "leaves": false, "list": false, "outdated": false, "search": false, "tap-info": false, "uses": false, "cleanup": true, "link": true, "unlink": true, "pin": true, "unpin": true, "update": true}
	expected, ok := commands[subcommand]
	if !ok || expected != mutating || len(flags) != 0 {
		return false
	}
	if (subcommand == "info" || subcommand == "deps" || subcommand == "uses") && target == nil {
		return false
	}
	return target == nil || (target.Kind == HomebrewPackageKindV1Formula || target.Kind == HomebrewPackageKindV1Cask) && uint64(len(target.Identity)) <= OperationCommandPackageIdentityUtf8Bytes && operationIdentityV1.MatchString(target.Identity)
}
func safeOperationIntegerV1(value uint64) bool { return value <= OperationCommandMaximumSafeInteger }
func operationKindV1(value HomebrewPolicyOperationV1) bool {
	return value == HomebrewPolicyOperationV1Install || value == HomebrewPolicyOperationV1Upgrade || value == HomebrewPolicyOperationV1Uninstall
}
func validManifestV1(value OperationOutputManifestV1) bool {
	if value.SchemaID != OperationOutputManifestV1SchemaID || value.ProtocolVersion != OperationCommandProtocolVersion || uint64(len(value.ChunkDigests)) > OperationOutputChunkCount || value.RedactedBytes > OperationOutputTotalBytes || !validDigestV1(value.AggregateDigest) {
		return false
	}
	for _, digest := range value.ChunkDigests {
		if !validDigestV1(digest) {
			return false
		}
	}
	if value.Disposition != "not-captured" && value.Disposition != "captured" && value.Disposition != "truncated" {
		return false
	}
	if value.Disposition == "not-captured" && value.AggregateDigest != EncodeOperationDigestV1(sha256.Sum256(nil)) {
		return false
	}
	return (value.Disposition != "not-captured" || len(value.ChunkDigests) == 0 && value.RedactedBytes == 0 && !value.Truncated) && (value.Disposition != "captured" || len(value.ChunkDigests) == 1 && !value.Truncated) && (value.Disposition != "truncated" || len(value.ChunkDigests) == 1 && value.Truncated)
}

func validOutputSummaryV1(value OperationOutputSummaryV1) bool {
	return validOutputCategoriesV1(value.StdoutCategories) && validOutputCategoriesV1(value.StderrCategories) && validOutputVocabularyV1(value.Termination, operationOutputSummaryTerminationsV1)
}
func validOutputCategoriesV1(values []string) bool {
	previous := ""
	for _, value := range values {
		if value <= previous || !validOutputVocabularyV1(value, operationOutputSummaryCategoriesV1) {
			return false
		}
		previous = value
	}
	return true
}
func validOutputVocabularyV1(value string, vocabulary []string) bool {
	for _, candidate := range vocabulary {
		if value == candidate {
			return true
		}
	}
	return false
}

// VerifyOperationOutputManifestV1 binds a manifest to contiguous, already-redacted chunks.
func VerifyOperationOutputManifestV1(manifest OperationOutputManifestV1, chunks []OperationOutputChunkV1, operationID, deliveryAttemptID, offerDigest string) bool {
	if !validManifestV1(manifest) || len(chunks) != len(manifest.ChunkDigests) {
		return false
	}
	if manifest.Disposition == "not-captured" {
		return operationUUIDV1.MatchString(operationID) && operationUUIDV1.MatchString(deliveryAttemptID) && validDigestV1(offerDigest)
	}
	payload := make([]byte, 0)
	for ordinal, chunk := range chunks {
		if chunk.Ordinal != uint64(ordinal) || operationSchemaIDForSimpleV1(chunk) == "" || chunk.OperationID != operationID || chunk.DeliveryAttemptID != deliveryAttemptID || chunk.OfferDigest != offerDigest || chunk.PayloadDigest != manifest.ChunkDigests[ordinal] {
			return false
		}
		decoded, err := base64.RawURLEncoding.DecodeString(chunk.Payload)
		if err != nil {
			return false
		}
		payload = append(payload, decoded...)
	}
	if uint64(len(payload)) != manifest.RedactedBytes || EncodeOperationDigestV1(sha256.Sum256(payload)) != manifest.AggregateDigest {
		return false
	}
	_, err := DecodeOperationOutputSummaryV1(payload)
	return err == nil
}
func validJournalV1(value OperationJournalRecordV1) bool {
	if value.NextOutputOrdinal > OperationOutputChunkCount || !safeOperationIntegerV1(value.NextOutputOrdinal) || !safeOperationIntegerV1(value.UpdatedAt) {
		return false
	}
	if !value.OutputCaptureStarted && value.NextOutputOrdinal != 0 {
		return false
	}
	required := map[string][]bool{"received": {false, false, false, false}, "preflight-accepted": {true, false, false, false}, "start-accepted": {true, true, false, false}}
	needs, ok := required[value.Phase]
	if value.Phase != "terminal" && (!ok || (value.Phase == "received" || value.Phase == "preflight-accepted") && value.NextOutputOrdinal != 0) {
		return false
	}
	values := []*string{value.PreStateDigest, value.StartReceiptDigest, value.ContainmentReportDigest, value.ResultDigest}
	for index, item := range values {
		if item != nil && !validDigestV1(*item) || value.Phase != "terminal" && (item != nil) != needs[index] {
			return false
		}
	}
	if value.StartReceiptDigest == nil && value.NextOutputOrdinal != 0 {
		return false
	}
	if value.OutputCaptureStarted && value.StartReceiptDigest == nil {
		return false
	}
	if value.Phase != "terminal" {
		return value.TerminalDisposition == nil && value.FailureReason == nil
	}
	if value.TerminalDisposition == nil {
		return false
	}
	disposition := *value.TerminalDisposition
	failureReason := value.FailureReason
	validReason := func() bool {
		return failureReason != nil && (*failureReason == "target-authority-changed" || *failureReason == "policy-refresh-unavailable" || *failureReason == "policy-changed" || *failureReason == "authoritative-state-unavailable" || *failureReason == "report-construction-or-reservation-unavailable" || *failureReason == "mirror-admission-refused" || *failureReason == "mirror-admission-unavailable")
	}
	switch disposition {
	case "prelaunch-failed":
		return validReason() && value.StartReceiptDigest == nil && value.ContainmentReportDigest == nil && value.ResultDigest == nil && value.NextOutputOrdinal == 0
	case "post-start-failed":
		// The mirror admission reasons happen before start (protocol batch
		// 2026-11-29), so a post-start journal can never carry them.
		return validReason() && *failureReason != "mirror-admission-refused" && *failureReason != "mirror-admission-unavailable" &&
			value.PreStateDigest != nil && value.StartReceiptDigest != nil && value.ResultDigest == nil
	case "report-pending":
		return failureReason == nil && value.ContainmentReportDigest != nil && value.ResultDigest == nil
	case "result-pending", "completed":
		return failureReason == nil && value.PreStateDigest != nil && value.ContainmentReportDigest != nil && value.ResultDigest != nil
	default:
		return false
	}
}
func canonicalOperationJSON(value any) ([]byte, error) {
	raw, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	var generic any
	if err := json.Unmarshal(raw, &generic); err != nil {
		return nil, err
	}
	return json.Marshal(generic)
}
func operationOutputSchemaV1(schemaID string) bool {
	return schemaID == OperationOutputChunkV1SchemaID || schemaID == OperationOutputChunkReceiptV1SchemaID || schemaID == OperationOutputManifestV1SchemaID || schemaID == OperationOutputSummaryV1SchemaID
}
func operationFrameLengthBytesV1(schemaID string) uint64 {
	if operationOutputSchemaV1(schemaID) {
		return OperationOutputFrameLengthBytes
	}
	return OperationCommandFrameLengthBytes
}
func frameOperationV1(values [][]byte, frameLengthBytes uint64) ([]byte, error) {
	if frameLengthBytes == 0 || frameLengthBytes > 8 {
		return nil, fmt.Errorf("invalid operation frame width")
	}
	maximum := ^uint64(0)
	if frameLengthBytes < 8 {
		maximum = (uint64(1) << (frameLengthBytes * 8)) - 1
	}
	output := bytes.Buffer{}
	for _, value := range values {
		if uint64(len(value)) > maximum {
			return nil, fmt.Errorf("operation frame too long")
		}
		prefix := make([]byte, int(frameLengthBytes))
		length := uint64(len(value))
		for index := len(prefix) - 1; index >= 0; index-- {
			prefix[index] = byte(length)
			length >>= 8
		}
		output.Write(prefix)
		output.Write(value)
	}
	return output.Bytes(), nil
}
func CanonicalizeOperationTargetBindingsV1(values []TargetBindingV1) []TargetBindingV1 {
	result := append([]TargetBindingV1(nil), values...)
	sort.Slice(result, func(i, j int) bool { return result[i].EndpointID < result[j].EndpointID })
	return result
}
