package protocol

import (
	"bytes"
	"crypto/sha256"
	"reflect"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// CanonicalizeEffectivePolicyPayloadV12 renders the full payload. An explicit empty
// TapTrust withdraws trust. Only the none projection records group lock withdrawal.
func CanonicalizeEffectivePolicyPayloadV12(p EffectivePolicyPayloadV12) ([]byte, error) {
	switch p.VersionLockProjection {
	case VersionLockProjectionAssignedV10:
		if p.VersionLockAssignment == nil || !projectionIssuedAtUTC.MatchString(p.VersionLockAssignment.IssuedAt) {
			return nil, ErrInvalidProtocol
		}
	case VersionLockProjectionNoneV10, VersionLockProjectionConflictV10:
		if p.VersionLockAssignment != nil {
			return nil, ErrInvalidProtocol
		}
	default:
		return nil, ErrInvalidProtocol
	}
	inherited := EffectivePolicyPayloadV6{
		SchemaRevision: EffectivePolicyV6PayloadSchemaRevision, Formulae: p.Formulae, Casks: p.Casks,
		ForbiddenLicences: p.ForbiddenLicences, ForbiddenPackages: p.ForbiddenPackages,
		AllowedTaps: p.AllowedTaps, AdministratorContact: p.AdministratorContact, UpgradeSafety: p.UpgradeSafety,
		VersionLockAssignment: p.VersionLockAssignment, VersionCeilings: p.VersionCeilings,
	}
	if p.SchemaRevision != EffectivePolicyPayloadSchemaRevisionV12 || !validPayloadV6(inherited) ||
		(p.LocalHomebrewWrites != nil && *p.LocalHomebrewWrites != LocalHomebrewWritesDenyV1) ||
		(p.ManagedScripts != nil && ValidateManagedScriptsV3(p.ManagedScripts) != nil) ||
		p.TapTrust == nil || ValidateTapTrustV1(p.TapTrust) != nil {
		return nil, ErrInvalidProtocol
	}
	return canonicalReaderPolicyPayload(p)
}

// DecodeCanonicalEffectivePolicyPayloadV12 refuses any alternate representation. It does not authenticate.
func DecodeCanonicalEffectivePolicyPayloadV12(raw []byte) (EffectivePolicyPayloadV12, error) {
	var p EffectivePolicyPayloadV12
	if uint64(len(raw)) > effectivePolicyCanonicalPayloadBytes || decodeStrictJSON(raw, &p) != nil || !validPolicyShapeV4(raw, reflect.TypeOf(p), false) {
		return EffectivePolicyPayloadV12{}, ErrInvalidProtocol
	}
	canonical, err := CanonicalizeEffectivePolicyPayloadV12(p)
	if err != nil || !bytes.Equal(canonical, raw) {
		return EffectivePolicyPayloadV12{}, ErrInvalidProtocol
	}
	return p, nil
}

func boundCombinedPolicyV12(value EffectivePolicyBundleV12, caps []string) ([]byte, error) {
	assignment := value.Payload.VersionLockAssignment
	if !deviceauthv2.ValidCombinedReaderSetV10(caps) || value.InstanceID == zeroScriptUUID || value.DeviceID == zeroScriptUUID ||
		!supportsAssignment(assignment, caps, value.EffectiveRevision) {
		return nil, ErrInvalidProtocol
	}
	if assignment != nil {
		issuedAt, ok := timestamp(assignment.IssuedAt)
		if !ok || issuedAt.Unix() < 0 || uint64(issuedAt.Unix()) != value.IssuedAt {
			return nil, ErrInvalidProtocol
		}
	}
	for _, entry := range value.Payload.ManagedScripts {
		if entry.ExpiresAt <= value.IssuedAt || entry.ExpiresAt-value.IssuedAt > ManagedScriptMaximumLifetimeSecondsV3 {
			return nil, ErrInvalidProtocol
		}
	}
	payload, err := CanonicalizeEffectivePolicyPayloadV12(value.Payload)
	if err != nil || bindReaderPolicyPayload(effectivePolicyReaderBundle[EffectivePolicyPayloadV12](value), EffectivePolicySchemaIDV12, EffectivePolicyProtocolVersionV12, payload) != nil {
		return nil, ErrInvalidProtocol
	}
	return payload, nil
}

// BuildEffectivePolicySignedBytesV12 budgets the final single signature before framing the complete commitment.
func BuildEffectivePolicySignedBytesV12(value EffectivePolicyBundleV12, caps []string) ([]byte, error) {
	payload, err := boundCombinedPolicyV12(value, caps)
	bundle := effectivePolicyReaderBundle[EffectivePolicyPayloadV12](value)
	if err != nil || budgetReaderPolicyForSigning(bundle, payload) != nil {
		return nil, ErrInvalidProtocol
	}
	return readerPolicySignedBytes(bundle)
}

// EncodeEffectivePolicyTransportV12 emits only a complete envelope, not a verified policy.
func EncodeEffectivePolicyTransportV12(value EffectivePolicyBundleV12, caps []string) ([]byte, error) {
	payload, err := boundCombinedPolicyV12(value, caps)
	if err != nil {
		return nil, err
	}
	return encodeReaderPolicyTransport(effectivePolicyReaderBundle[EffectivePolicyPayloadV12](value), payload)
}

// DecodeEffectivePolicyTransportV12 validates original bytes and commitment, not trust or current time.
func DecodeEffectivePolicyTransportV12(raw []byte, caps []string) (EffectivePolicyBundleV12, error) {
	var value EffectivePolicyBundleV12
	if decodeStrictJSON(raw, &value) != nil || !validPolicyShapeV4(raw, reflect.TypeOf(value), false) {
		return EffectivePolicyBundleV12{}, ErrInvalidProtocol
	}
	if _, err := EncodeEffectivePolicyTransportV12(value, caps); err != nil {
		return EffectivePolicyBundleV12{}, err
	}
	return value, nil
}

// AuthenticatedStandingPolicyV12 carries the verified terms that outlast script expiry:
// the identity, the tap trust rows and the group lock projection. It never holds a
// script. A zero value cannot bind evidence.
type AuthenticatedStandingPolicyV12 struct {
	taps AuthenticatedTapTrustPolicyV8
	lock AuthenticatedVersionLockProjectionV10
}

// Identity returns the verified operation identity (zero if not authenticated).
func (policy AuthenticatedStandingPolicyV12) Identity() PolicyIdentityV1 {
	return policy.taps.Identity()
}

// RepairRows returns a copy of the private rows in signed order, with a non-nil
// empty list for authenticated empty trust. It does not describe applied trust.
func (policy AuthenticatedStandingPolicyV12) RepairRows() []TapTrustRepairRowV2 {
	return policy.taps.RepairRows()
}

// AuthenticateStandingPolicyV12 verifies original bytes without a clock, for evidence about a
// policy that was already issued or accepted. It returns no script, so expired work cannot
// run from it. Use AuthenticateEffectivePolicyV12 to accept a policy or admit a script.
// Lifecycle, origin, delivery, selection and revision floors remain caller duties.
func AuthenticateStandingPolicyV12(raw []byte, caps []string, trust ActiveEffectivePolicyTrust) (AuthenticatedStandingPolicyV12, error) {
	_, standing, err := authenticateCombinedPolicyV12(raw, caps, trust)
	return standing, err
}

// AuthenticateEffectivePolicyV12 verifies the active pin, subject and time window from original bytes.
// Supply the authenticated v10 set and current Unix second. Current-head selection, revision floors
// and replay protection remain caller duties. Recheck at script admission, not just at download.
func AuthenticateEffectivePolicyV12(raw []byte, caps []string, trust ActiveEffectivePolicyTrust, now uint64) (EffectivePolicyBundleV12, AuthenticatedStandingPolicyV12, error) {
	value, standing, err := authenticateCombinedPolicyV12(raw, caps, trust)
	if err != nil || !safe(now) || now < value.IssuedAt {
		return EffectivePolicyBundleV12{}, AuthenticatedStandingPolicyV12{}, ErrInvalidProtocol
	}
	for _, entry := range value.Payload.ManagedScripts {
		if now >= entry.ExpiresAt {
			return EffectivePolicyBundleV12{}, AuthenticatedStandingPolicyV12{}, ErrInvalidProtocol
		}
	}
	return value, standing, nil
}

func authenticateCombinedPolicyV12(raw []byte, caps []string, trust ActiveEffectivePolicyTrust) (EffectivePolicyBundleV12, AuthenticatedStandingPolicyV12, error) {
	value, err := DecodeEffectivePolicyTransportV12(raw, caps)
	if err != nil {
		return EffectivePolicyBundleV12{}, AuthenticatedStandingPolicyV12{}, err
	}
	identity, err := authenticateReaderPolicy(effectivePolicyReaderBundle[EffectivePolicyPayloadV12](value), trust)
	if err != nil {
		return EffectivePolicyBundleV12{}, AuthenticatedStandingPolicyV12{}, err
	}
	rows, err := deriveTapTrustRepairRowsV2(identity, value.Payload.TapTrust, sha256.Sum256)
	if err != nil {
		return EffectivePolicyBundleV12{}, AuthenticatedStandingPolicyV12{}, err
	}
	standing := AuthenticatedStandingPolicyV12{
		taps: AuthenticatedTapTrustPolicyV8{
			identity: identity, instanceID: value.InstanceID, deviceID: value.DeviceID,
			issuedAt: value.IssuedAt, repairRows: rows,
		},
		lock: AuthenticatedVersionLockProjectionV10{
			identity: identity, instanceID: value.InstanceID, deviceID: value.DeviceID,
			projection: value.Payload.VersionLockProjection,
		},
	}
	if value.Payload.VersionLockAssignment != nil {
		standing.lock.assignment = *value.Payload.VersionLockAssignment
	}
	return value, standing, nil
}

// VerifyTapTrustApplicationReportBindingV12 applies the v8 report rules to a verified v12 policy:
// the same subject and identity, an observation between issue and the server's receipt instant
// (Unix seconds), and rows that are a signed-order subset with the signed remote. Call only with
// independently matched live session, enrolment, selection and delivery.
func VerifyTapTrustApplicationReportBindingV12(raw []byte, issued AuthenticatedStandingPolicyV12, receivedAt uint64) (TapTrustApplicationReportV2, error) {
	return VerifyTapTrustApplicationReportBindingV2(raw, issued.taps, receivedAt)
}

// VerifyVersionLockAssignmentReceiptBindingV12 applies the v10 receipt rules to a verified v12
// policy. Neither none nor conflict can bind a receipt. The caller must check the current
// matched enrolment and delivery.
func VerifyVersionLockAssignmentReceiptBindingV12(issued AuthenticatedStandingPolicyV12, instanceID, deviceID string, revision uint64, manifestDigest, snapshotID string) error {
	return VerifyVersionLockAssignmentReceiptBindingV10(issued.lock, instanceID, deviceID, revision, manifestDigest, snapshotID)
}
