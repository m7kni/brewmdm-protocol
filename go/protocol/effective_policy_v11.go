package protocol

import (
	"bytes"
	"reflect"
	"regexp"
	"slices"
	"strings"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/versionlock"
)

var assignmentTimestampV11 = regexp.MustCompile(versionlock.TimestampPatternV1)
var assignmentZoneV11 = regexp.MustCompile(`(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

const zeroScriptUUID = "00000000-0000-0000-0000-000000000000"

// ValidateManagedScriptsV3 checks delivery order and immutable content within this head.
// The issuer and reader must separately match revisions against their durable source state.
func ValidateManagedScriptsV3(entries []ManagedScriptV3) error {
	if len(entries) == 0 || uint64(len(entries)) > ManagedScriptV1AdminScriptsPerPolicy+ManagedScriptV1AttributeScriptsPerPolicy {
		return ErrInvalidProtocol
	}
	sources := make(map[string]ManagedScriptV2)
	var admin, attribute uint64
	for index, e := range entries {
		if _, err := decodeUUID(e.SourceID); err != nil || e.SourceID == zeroScriptUUID || e.ScriptID == zeroScriptUUID ||
			(index > 0 && entries[index-1].ScriptID >= e.ScriptID) || !slices.Contains(managedScriptTriggersV3[:], e.Trigger) ||
			(e.Trigger == "assignment") != (e.SourceID == e.ScriptID) || e.ExpiresAt == 0 || !safe(e.ExpiresAt) ||
			strings.HasPrefix(e.Body, "\ufeff") {
			return ErrInvalidProtocol
		}
		switch e.Purpose {
		case ManagedScriptV1PurposeAdmin:
			admin++
			if e.Trigger != "assignment" && e.Schedule.Kind != ManagedScriptV1ScheduleOnce {
				return ErrInvalidProtocol
			}
		case ManagedScriptV1PurposeAttribute:
			attribute++
			if e.Trigger != "assignment" || e.Schedule.Kind != ManagedScriptV1ScheduleRecurring || e.Attribute == nil || e.Attribute.DefinitionID == zeroScriptUUID {
				return ErrInvalidProtocol
			}
		default:
			return ErrInvalidProtocol
		}
		fields := ManagedScriptV2{
			ScriptID: e.ScriptID, ScriptRevision: e.ScriptRevision, Purpose: e.Purpose,
			Interpreter: e.Interpreter, ExecutionContext: e.ExecutionContext, Body: e.Body,
			Schedule: e.Schedule, RunLimits: e.RunLimits, Attribute: e.Attribute,
		}
		if !validScriptFields(fields, managedScriptV1ExecutionContextValues) {
			return ErrInvalidProtocol
		}
		// Delivery and schedule may differ between an assignment and its explicit request.
		fields.ScriptID = e.SourceID
		fields.Schedule = ManagedScriptScheduleV1{}
		if prior, ok := sources[e.SourceID]; ok && !reflect.DeepEqual(prior, fields) {
			return ErrInvalidProtocol
		}
		sources[e.SourceID] = fields
	}
	if admin > ManagedScriptV1AdminScriptsPerPolicy || attribute > ManagedScriptV1AttributeScriptsPerPolicy {
		return ErrInvalidProtocol
	}
	return nil
}

// CanonicalizeEffectivePolicyPayloadV11 renders every term without normalising body bytes.
func CanonicalizeEffectivePolicyPayloadV11(p EffectivePolicyPayloadV11) ([]byte, error) {
	// The inherited time.Parse also permits a comma fraction, offset hour 24
	// and offset minute 60. Check the wire grammar and zone before parsing.
	if lock := p.VersionLockAssignment; lock != nil &&
		(!assignmentTimestampV11.MatchString(lock.IssuedAt) || !assignmentZoneV11.MatchString(lock.IssuedAt)) {
		return nil, ErrInvalidProtocol
	}
	inherited := EffectivePolicyPayloadV6{
		SchemaRevision: EffectivePolicyV6PayloadSchemaRevision, Formulae: p.Formulae, Casks: p.Casks,
		ForbiddenLicences: p.ForbiddenLicences, ForbiddenPackages: p.ForbiddenPackages,
		AllowedTaps: p.AllowedTaps, AdministratorContact: p.AdministratorContact, UpgradeSafety: p.UpgradeSafety,
		VersionLockAssignment: p.VersionLockAssignment, VersionCeilings: p.VersionCeilings,
	}
	if p.SchemaRevision != EffectivePolicyPayloadSchemaRevisionV11 || !validPayloadV6(inherited) ||
		(p.LocalHomebrewWrites != nil && *p.LocalHomebrewWrites != LocalHomebrewWritesDenyV1) ||
		(p.ManagedScripts != nil && ValidateManagedScriptsV3(p.ManagedScripts) != nil) {
		return nil, ErrInvalidProtocol
	}
	return canonicalReaderPolicyPayload(p)
}

// DecodeCanonicalEffectivePolicyPayloadV11 refuses any alternate representation. It does not authenticate.
func DecodeCanonicalEffectivePolicyPayloadV11(raw []byte) (EffectivePolicyPayloadV11, error) {
	var p EffectivePolicyPayloadV11
	if uint64(len(raw)) > effectivePolicyCanonicalPayloadBytes || decodeStrictJSON(raw, &p) != nil || !validPolicyShapeV4(raw, reflect.TypeOf(p), false) {
		return EffectivePolicyPayloadV11{}, ErrInvalidProtocol
	}
	canonical, err := CanonicalizeEffectivePolicyPayloadV11(p)
	if err != nil || !bytes.Equal(canonical, raw) {
		return EffectivePolicyPayloadV11{}, ErrInvalidProtocol
	}
	return p, nil
}

func boundScriptPolicy(value EffectivePolicyBundleV11, caps []string) ([]byte, error) {
	if !deviceauthv2.ValidScriptReaderSetV9(caps) || value.InstanceID == zeroScriptUUID || value.DeviceID == zeroScriptUUID || !supportsAssignment(value.Payload.VersionLockAssignment, caps, value.EffectiveRevision) {
		return nil, ErrInvalidProtocol
	}
	for _, entry := range value.Payload.ManagedScripts {
		if entry.ExpiresAt <= value.IssuedAt || entry.ExpiresAt-value.IssuedAt > ManagedScriptMaximumLifetimeSecondsV3 {
			return nil, ErrInvalidProtocol
		}
	}
	payload, err := CanonicalizeEffectivePolicyPayloadV11(value.Payload)
	if err != nil || bindReaderPolicyPayload(effectivePolicyReaderBundle[EffectivePolicyPayloadV11](value), EffectivePolicySchemaIDV11, EffectivePolicyProtocolVersionV11, payload) != nil {
		return nil, ErrInvalidProtocol
	}
	return payload, nil
}

// BuildEffectivePolicySignedBytesV11 budgets the final single signature before framing the complete commitment.
func BuildEffectivePolicySignedBytesV11(value EffectivePolicyBundleV11, caps []string) ([]byte, error) {
	payload, err := boundScriptPolicy(value, caps)
	bundle := effectivePolicyReaderBundle[EffectivePolicyPayloadV11](value)
	if err != nil || budgetReaderPolicyForSigning(bundle, payload) != nil {
		return nil, ErrInvalidProtocol
	}
	return readerPolicySignedBytes(bundle)
}

// EncodeEffectivePolicyTransportV11 emits only a complete envelope, not a verified policy.
func EncodeEffectivePolicyTransportV11(value EffectivePolicyBundleV11, caps []string) ([]byte, error) {
	payload, err := boundScriptPolicy(value, caps)
	if err != nil {
		return nil, err
	}
	return encodeReaderPolicyTransport(effectivePolicyReaderBundle[EffectivePolicyPayloadV11](value), payload)
}

// DecodeEffectivePolicyTransportV11 validates original bytes and commitment, not trust or current time.
func DecodeEffectivePolicyTransportV11(raw []byte, caps []string) (EffectivePolicyBundleV11, error) {
	var value EffectivePolicyBundleV11
	if decodeStrictJSON(raw, &value) != nil || !validPolicyShapeV4(raw, reflect.TypeOf(value), false) {
		return EffectivePolicyBundleV11{}, ErrInvalidProtocol
	}
	if _, err := EncodeEffectivePolicyTransportV11(value, caps); err != nil {
		return EffectivePolicyBundleV11{}, err
	}
	return value, nil
}

// AuthenticateEffectivePolicyV11 verifies the active pin, subject and time window from original bytes.
// Supply the authenticated v9 set and current Unix second. Current-head selection, revision floors
// and replay protection remain caller duties. Recheck at admission, not just at download.
func AuthenticateEffectivePolicyV11(raw []byte, caps []string, trust ActiveEffectivePolicyTrust, now uint64) (EffectivePolicyBundleV11, PolicyIdentityV1, error) {
	value, err := DecodeEffectivePolicyTransportV11(raw, caps)
	if err != nil || !safe(now) || now < value.IssuedAt {
		return EffectivePolicyBundleV11{}, PolicyIdentityV1{}, ErrInvalidProtocol
	}
	for _, entry := range value.Payload.ManagedScripts {
		if now >= entry.ExpiresAt {
			return EffectivePolicyBundleV11{}, PolicyIdentityV1{}, ErrInvalidProtocol
		}
	}
	identity, err := authenticateReaderPolicy(effectivePolicyReaderBundle[EffectivePolicyPayloadV11](value), trust)
	if err != nil {
		return EffectivePolicyBundleV11{}, PolicyIdentityV1{}, err
	}
	return value, identity, nil
}
