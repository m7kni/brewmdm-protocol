package protocol

import (
	"reflect"
	"regexp"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

var projectionIssuedAtUTC = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?Z$`)

// CanonicalizeEffectivePolicyPayloadV10 renders the full payload and refuses
// contradictory projection states or terms this tier cannot read.
func CanonicalizeEffectivePolicyPayloadV10(payload EffectivePolicyPayloadV10) ([]byte, error) {
	if payload.SchemaRevision != EffectivePolicyPayloadSchemaRevisionV10 ||
		(payload.LocalHomebrewWrites != nil && *payload.LocalHomebrewWrites != LocalHomebrewWritesDenyV1) ||
		payload.VersionCeilings != nil || payload.ManagedScripts != nil {
		return nil, ErrInvalidProtocol
	}
	switch payload.VersionLockProjection {
	case VersionLockProjectionAssignedV10:
		if payload.VersionLockAssignment == nil || !projectionIssuedAtUTC.MatchString(payload.VersionLockAssignment.IssuedAt) {
			return nil, ErrInvalidProtocol
		}
	case VersionLockProjectionNoneV10, VersionLockProjectionConflictV10:
		if payload.VersionLockAssignment != nil {
			return nil, ErrInvalidProtocol
		}
	default:
		return nil, ErrInvalidProtocol
	}
	inherited := EffectivePolicyPayloadV6{
		SchemaRevision: EffectivePolicyV6PayloadSchemaRevision, Formulae: payload.Formulae, Casks: payload.Casks,
		ForbiddenLicences: payload.ForbiddenLicences, ForbiddenPackages: payload.ForbiddenPackages,
		AllowedTaps: payload.AllowedTaps, AdministratorContact: payload.AdministratorContact,
		UpgradeSafety: payload.UpgradeSafety, VersionLockAssignment: payload.VersionLockAssignment,
	}
	if !validPayloadV6(inherited) {
		return nil, ErrInvalidProtocol
	}
	return canonicalReaderPolicyPayload(payload)
}

// DecodeEffectivePolicyTransportV10 validates original bytes, projection and
// signature membership, but not trust. Use AuthenticateEffectivePolicyV10 at ingress and restore.
func DecodeEffectivePolicyTransportV10(raw []byte, capabilities []string) (EffectivePolicyBundleV10, error) {
	var value EffectivePolicyBundleV10
	if err := decodeStrictJSON(raw, &value); err != nil || !validPolicyShapeV4(raw, reflect.TypeOf(value), false) {
		return EffectivePolicyBundleV10{}, ErrInvalidProtocol
	}
	if _, err := EncodeEffectivePolicyTransportV10(value, capabilities); err != nil {
		return EffectivePolicyBundleV10{}, err
	}
	return value, nil
}

// EncodeEffectivePolicyTransportV10 emits the complete projection transport with
// exactly one signature, retaining legal empty inherited arrays and any deny.
func EncodeEffectivePolicyTransportV10(value EffectivePolicyBundleV10, capabilities []string) ([]byte, error) {
	payload, err := boundProjectionPayloadV10(value, capabilities)
	if err != nil {
		return nil, err
	}
	return encodeReaderPolicyTransport(effectivePolicyReaderBundle[EffectivePolicyPayloadV10](value), payload)
}

// BuildEffectivePolicySignedBytesV10 frames the complete projection commitment,
// including before a signature exists. Use the strict encoder for final signature membership.
func BuildEffectivePolicySignedBytesV10(value EffectivePolicyBundleV10, capabilities []string) ([]byte, error) {
	payload, err := boundProjectionPayloadV10(value, capabilities)
	bundle := effectivePolicyReaderBundle[EffectivePolicyPayloadV10](value)
	if err != nil || budgetReaderPolicyForSigning(bundle, payload) != nil {
		return nil, ErrInvalidProtocol
	}
	return readerPolicySignedBytes(bundle)
}

func boundProjectionPayloadV10(value EffectivePolicyBundleV10, capabilities []string) ([]byte, error) {
	assignment := value.Payload.VersionLockAssignment
	if !deviceauthv2.ValidGroupProjectionReaderSetV8(capabilities) || !supportsAssignment(assignment, capabilities, value.EffectiveRevision) {
		return nil, ErrInvalidProtocol
	}
	if assignment != nil {
		issuedAt, ok := timestamp(assignment.IssuedAt)
		if !ok || issuedAt.Unix() < 0 || uint64(issuedAt.Unix()) != value.IssuedAt {
			return nil, ErrInvalidProtocol
		}
	}
	payload, err := CanonicalizeEffectivePolicyPayloadV10(value.Payload)
	if err != nil || bindReaderPolicyPayload(effectivePolicyReaderBundle[EffectivePolicyPayloadV10](value), EffectivePolicySchemaIDV10, EffectivePolicyProtocolVersionV10, payload) != nil {
		return nil, ErrInvalidProtocol
	}
	return payload, nil
}

// AuthenticatedVersionLockProjectionV10 carries the verified projection for
// binding existing assignment receipts. A zero value cannot bind a receipt.
type AuthenticatedVersionLockProjectionV10 struct {
	identity   PolicyIdentityV1
	instanceID string
	deviceID   string
	projection VersionLockProjectionV10
	assignment VersionLockAssignmentV1
}

// Identity returns the verified operation identity (zero if not authenticated).
func (policy AuthenticatedVersionLockProjectionV10) Identity() PolicyIdentityV1 {
	return policy.identity
}

// AuthenticateEffectivePolicyV10 verifies original transport with the trusted
// active key and winning session's exact v8 set. Lifecycle, origin, delivery,
// selection, manifest validity and revision floors remain caller duties.
func AuthenticateEffectivePolicyV10(raw []byte, capabilities []string, trust ActiveEffectivePolicyTrust) (EffectivePolicyBundleV10, AuthenticatedVersionLockProjectionV10, error) {
	value, err := DecodeEffectivePolicyTransportV10(raw, capabilities)
	if err != nil {
		return EffectivePolicyBundleV10{}, AuthenticatedVersionLockProjectionV10{}, err
	}
	identity, err := authenticateReaderPolicy(effectivePolicyReaderBundle[EffectivePolicyPayloadV10](value), trust)
	if err != nil {
		return EffectivePolicyBundleV10{}, AuthenticatedVersionLockProjectionV10{}, err
	}
	verified := AuthenticatedVersionLockProjectionV10{identity: identity, instanceID: value.InstanceID, deviceID: value.DeviceID, projection: value.Payload.VersionLockProjection}
	if value.Payload.VersionLockAssignment != nil {
		verified.assignment = *value.Payload.VersionLockAssignment
	}
	return value, verified, nil
}

// VerifyVersionLockAssignmentReceiptBindingV10 checks existing receipt coordinates
// against an authenticated assigned projection. Neither none nor conflict can bind
// a receipt. The caller must check the current matched enrolment and delivery.
func VerifyVersionLockAssignmentReceiptBindingV10(policy AuthenticatedVersionLockProjectionV10, instanceID, deviceID string, revision uint64, manifestDigest, snapshotID string) error {
	if policy.projection != VersionLockProjectionAssignedV10 || policy.instanceID != instanceID || policy.deviceID != deviceID ||
		policy.identity.EffectiveRevision != revision || policy.assignment.ManifestDigest != manifestDigest || policy.assignment.SnapshotID != snapshotID {
		return ErrInvalidProtocol
	}
	return nil
}
