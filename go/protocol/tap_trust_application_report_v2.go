package protocol

import (
	"crypto/sha256"
	"reflect"
)

const tapTrustRepairDomainV2 = "brewmdm.tap-trust-repair.v2\x00"

// DecodeTapTrustApplicationReportV2 validates private evidence's original bytes.
// It does not match the observation to a signed policy.
func DecodeTapTrustApplicationReportV2(raw []byte) (TapTrustApplicationReportV2, error) {
	var value TapTrustApplicationReportV2
	if err := decodeStrictJSON(raw, &value); err != nil || !validPolicyShapeV4(raw, reflect.TypeOf(value), false) || !validTapTrustApplicationReportV2(value) {
		return TapTrustApplicationReportV2{}, ErrInvalidProtocol
	}
	return value, nil
}

// EncodeTapTrustApplicationReportV2 validates and encodes private evidence,
// preserving the distinction between unavailable and verified empty.
func EncodeTapTrustApplicationReportV2(value TapTrustApplicationReportV2) ([]byte, error) {
	if !validTapTrustApplicationReportV2(value) {
		return nil, ErrInvalidProtocol
	}
	if value.AppliedTaps == nil {
		return encodeReaderEvidenceJSON(value)
	}
	wire := struct {
		TapTrustApplicationReportV2
		AppliedTaps []TapTrustRepairRowV2 `json:"appliedTaps"`
	}{value, value.AppliedTaps}
	return encodeReaderEvidenceJSON(wire)
}

func validTapTrustApplicationReportV2(value TapTrustApplicationReportV2) bool {
	if value.SchemaID != TapTrustApplicationReportV2SchemaID || value.ProtocolVersion != TapTrustApplicationReportV2ProtocolVersion ||
		!allSafe(value.ObservedAt, value.PolicyIdentity.EffectiveRevision) {
		return false
	}
	_, instanceErr := decodeUUID(value.InstanceID)
	_, deviceErr := decodeUUID(value.DeviceID)
	_, digestErr := decodeBase64URL32(value.PolicyIdentity.AuthenticatedEnvelopeDigest)
	if instanceErr != nil || deviceErr != nil || digestErr != nil {
		return false
	}
	switch value.State {
	case TapTrustApplicationReportV2StateUnavailable:
		return value.AppliedTaps == nil
	case TapTrustApplicationReportV2StateVerified:
		if value.AppliedTaps == nil || uint64(len(value.AppliedTaps)) > TapTrustV1MaximumTaps {
			return false
		}
	default:
		return false
	}
	seen := make(map[string]struct{}, len(value.AppliedTaps))
	for _, row := range value.AppliedTaps {
		if _, err := decodeBase64URL32(row.RepairKey); err != nil ||
			uint64(len(row.Remote)) > TapOperationV1GitRemoteURLUTF8Bytes || !canonicalPublicGitRemoteURLV1(row.Remote) {
			return false
		}
		if _, duplicate := seen[row.RepairKey]; duplicate {
			return false
		}
		seen[row.RepairKey] = struct{}{}
	}
	return true
}

// VerifyTapTrustApplicationReportBindingV2 validates original report bytes
// against a verified tier T policy and the server's receipt instant (Unix seconds).
// Call only with independently matched live session, enrolment, selection and
// delivery. The caller owns transactional ordering and retry deduplication.
func VerifyTapTrustApplicationReportBindingV2(raw []byte, issued AuthenticatedTapTrustPolicyV8, receivedAt uint64) (TapTrustApplicationReportV2, error) {
	report, err := DecodeTapTrustApplicationReportV2(raw)
	if err != nil || issued.repairRows == nil || report.InstanceID != issued.instanceID || report.DeviceID != issued.deviceID ||
		report.PolicyIdentity != issued.identity || !safe(receivedAt) || report.ObservedAt < issued.issuedAt || report.ObservedAt > receivedAt {
		return TapTrustApplicationReportV2{}, ErrInvalidProtocol
	}
	// Advance only in signed order. A wrong remote is not a match, even if
	// the repair key exists. The full issued list was checked for collisions.
	next := 0
	for _, row := range report.AppliedTaps {
		for next < len(issued.repairRows) && issued.repairRows[next].RepairKey != row.RepairKey {
			next++
		}
		if next == len(issued.repairRows) || issued.repairRows[next].Remote != row.Remote {
			return TapTrustApplicationReportV2{}, ErrInvalidProtocol
		}
		next++
	}
	return report, nil
}

// Called only for a validated intent and authenticated envelope identity. The
// digest seam is private, so callers cannot choose a repair key algorithm.
func deriveTapTrustRepairRowsV2(identity PolicyIdentityV1, entries []TapTrustEntryV1, sum func([]byte) [sha256.Size]byte) ([]TapTrustRepairRowV2, error) {
	digest, err := decodeBase64URL32(identity.AuthenticatedEnvelopeDigest)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	prefix := append([]byte(tapTrustRepairDomainV2), digest...)
	rows := make([]TapTrustRepairRowV2, 0, len(entries))
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		repair := sum(append(prefix, entry.Identity...))
		key := encodeBase64URL(repair[:])
		if _, collision := seen[key]; collision {
			return nil, ErrInvalidProtocol
		}
		seen[key] = struct{}{}
		rows = append(rows, TapTrustRepairRowV2{RepairKey: key, Remote: entry.Remote})
	}
	return rows, nil
}
