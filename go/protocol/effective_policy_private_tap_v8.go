package protocol

import (
	"crypto/sha256"
	"reflect"
	"slices"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// CanonicalizeEffectivePolicyPayloadV8 renders the full sealed payload, retaining
// provenance and present empty arrays. An explicit empty TapTrust withdraws trust.
func CanonicalizeEffectivePolicyPayloadV8(payload EffectivePolicyPayloadV8) ([]byte, error) {
	inherited := EffectivePolicyPayloadV6{
		SchemaRevision: EffectivePolicyV6PayloadSchemaRevision, Formulae: payload.Formulae, Casks: payload.Casks,
		ForbiddenLicences: payload.ForbiddenLicences, ForbiddenPackages: payload.ForbiddenPackages,
		AllowedTaps: payload.AllowedTaps, AdministratorContact: payload.AdministratorContact,
		UpgradeSafety: payload.UpgradeSafety, VersionLockAssignment: payload.VersionLockAssignment,
		VersionCeilings: payload.VersionCeilings, ManagedScripts: payload.ManagedScripts,
	}
	if payload.SchemaRevision != EffectivePolicyV8PayloadSchemaRevision || !validPayloadV6(inherited) ||
		payload.TapTrust == nil || ValidateTapTrustV1(payload.TapTrust) != nil {
		return nil, ErrInvalidProtocol
	}
	return canonicalReaderPolicyPayload(payload)
}

// DecodePrivateTapPolicyTransportV8 validates original bytes for tier T, not the
// signature. Use AuthenticatePrivateTapPolicyV8 before any use or restore.
func DecodePrivateTapPolicyTransportV8(raw []byte, capabilities []string) (EffectivePolicyBundleV8, error) {
	var value EffectivePolicyBundleV8
	if err := decodeStrictJSON(raw, &value); err != nil || !validPolicyShapeV4(raw, reflect.TypeOf(value), false) {
		return EffectivePolicyBundleV8{}, ErrInvalidProtocol
	}
	if _, err := EncodePrivateTapPolicyTransportV8(value, capabilities); err != nil {
		return EffectivePolicyBundleV8{}, err
	}
	return value, nil
}

// EncodePrivateTapPolicyTransportV8 emits the complete tier T transport, requiring
// exactly one signature and preserving legal empty inherited arrays.
func EncodePrivateTapPolicyTransportV8(value EffectivePolicyBundleV8, capabilities []string) ([]byte, error) {
	payload, err := boundPrivateTapPayloadV8(value, capabilities)
	if err != nil {
		return nil, err
	}
	return encodeReaderPolicyTransport(effectivePolicyReaderBundle[EffectivePolicyPayloadV8](value), payload)
}

// BuildPrivateTapPolicySignedBytesV8 frames the complete tier T commitment, including
// before a signature exists. Use the strict encoder for final signature membership.
func BuildPrivateTapPolicySignedBytesV8(value EffectivePolicyBundleV8, capabilities []string) ([]byte, error) {
	payload, err := boundPrivateTapPayloadV8(value, capabilities)
	bundle := effectivePolicyReaderBundle[EffectivePolicyPayloadV8](value)
	if err != nil || budgetReaderPolicyForSigning(bundle, payload) != nil {
		return nil, ErrInvalidProtocol
	}
	return readerPolicySignedBytes(bundle)
}

func boundPrivateTapPayloadV8(value EffectivePolicyBundleV8, capabilities []string) ([]byte, error) {
	p := value.Payload
	if !deviceauthv2.ValidPrivateTapReaderSetV7(capabilities) ||
		(p.UpgradeSafety != nil && !slices.Contains(capabilities, deviceauthv2.UpgradeSafetyReaderCapabilityV1)) ||
		(p.VersionCeilings != nil && !slices.Contains(capabilities, deviceauthv2.VersionCeilingsEnforcementCapabilityV1)) ||
		!supportsAssignment(p.VersionLockAssignment, capabilities, value.EffectiveRevision) {
		return nil, ErrInvalidProtocol
	}
	payload, err := CanonicalizeEffectivePolicyPayloadV8(p)
	if err != nil || bindReaderPolicyPayload(effectivePolicyReaderBundle[EffectivePolicyPayloadV8](value), EffectivePolicyV8SchemaID, EffectivePolicyV8ProtocolVersion, payload) != nil {
		return nil, ErrInvalidProtocol
	}
	return payload, nil
}

// AuthenticatedTapTrustPolicyV8 carries immutable report matching data derived
// after signature verification. A zero value cannot bind evidence.
type AuthenticatedTapTrustPolicyV8 struct {
	identity   PolicyIdentityV1
	instanceID string
	deviceID   string
	issuedAt   uint64
	repairRows []TapTrustRepairRowV2
}

// Identity returns the verified operation identity (zero if not authenticated).
func (policy AuthenticatedTapTrustPolicyV8) Identity() PolicyIdentityV1 { return policy.identity }

// RepairRows returns a copy of the private rows in signed order, with a non-nil
// empty list for authenticated empty trust. It does not describe applied trust.
func (policy AuthenticatedTapTrustPolicyV8) RepairRows() []TapTrustRepairRowV2 {
	return slices.Clone(policy.repairRows)
}

// AuthenticatePrivateTapPolicyV8 verifies original transport with the trusted
// active key and the winning session's ordered v7 set. It yields no identity or
// report rows unless the entire snapshot verifies and its keys are collision-free.
// The caller owns lifecycle, origin, delivery, selection and revision-floor checks.
func AuthenticatePrivateTapPolicyV8(raw []byte, capabilities []string, trust ActiveEffectivePolicyTrust) (EffectivePolicyBundleV8, AuthenticatedTapTrustPolicyV8, error) {
	return authenticatePrivateTapPolicyV8(raw, capabilities, trust, sha256.Sum256)
}

func authenticatePrivateTapPolicyV8(raw []byte, capabilities []string, trust ActiveEffectivePolicyTrust, repairDigest func([]byte) [sha256.Size]byte) (EffectivePolicyBundleV8, AuthenticatedTapTrustPolicyV8, error) {
	value, err := DecodePrivateTapPolicyTransportV8(raw, capabilities)
	if err != nil {
		return EffectivePolicyBundleV8{}, AuthenticatedTapTrustPolicyV8{}, err
	}
	identity, err := authenticateReaderPolicy(effectivePolicyReaderBundle[EffectivePolicyPayloadV8](value), trust)
	if err != nil {
		return EffectivePolicyBundleV8{}, AuthenticatedTapTrustPolicyV8{}, err
	}
	rows, err := deriveTapTrustRepairRowsV2(identity, value.Payload.TapTrust, repairDigest)
	if err != nil {
		return EffectivePolicyBundleV8{}, AuthenticatedTapTrustPolicyV8{}, err
	}
	return value, AuthenticatedTapTrustPolicyV8{
		identity: identity, instanceID: value.InstanceID, deviceID: value.DeviceID,
		issuedAt: value.IssuedAt, repairRows: rows,
	}, nil
}
