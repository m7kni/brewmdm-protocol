package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// ManagedScriptScheduleV1 is a run schedule: once per device and script
// revision, or recurring with a minimum interval between starts.
// IntervalSeconds is present exactly when Kind is recurring.
type ManagedScriptScheduleV1 struct {
	Kind            string  `json:"kind"`
	IntervalSeconds *uint64 `json:"intervalSeconds,omitempty"`
}

// ManagedScriptRunLimitsV1 holds the signed per-run limits.
type ManagedScriptRunLimitsV1 struct {
	TimeoutMilliseconds  uint64 `json:"timeoutMilliseconds"`
	OutputBytesPerStream uint64 `json:"outputBytesPerStream"`
}

// ManagedScriptAttributeV1 names the custom attribute an attribute script feeds.
type ManagedScriptAttributeV1 struct {
	DefinitionID string `json:"definitionId"`
	ValueType    string `json:"valueType"`
}

// ManagedScriptV2 is one effective-policy v6 managedScripts entry. An
// administrator entry carries an explicit coordinator-root or signed-in-user
// context and no attribute; an attribute entry keeps the v1 daemon-non-root
// context and names its attribute. A reader never fills in or changes either.
type ManagedScriptV2 struct {
	ScriptID         string                    `json:"scriptId"`
	ScriptRevision   uint64                    `json:"scriptRevision"`
	Purpose          string                    `json:"purpose"`
	Interpreter      string                    `json:"interpreter"`
	ExecutionContext string                    `json:"executionContext"`
	Body             string                    `json:"body"`
	Schedule         ManagedScriptScheduleV1   `json:"schedule"`
	RunLimits        ManagedScriptRunLimitsV1  `json:"runLimits"`
	Attribute        *ManagedScriptAttributeV1 `json:"attribute,omitempty"`
}

// EffectivePolicyPayloadV6 is the v4 payload with a v6 schema revision and the
// optional managed script list. A nil list is omitted; an empty one is invalid.
type EffectivePolicyPayloadV6 struct {
	SchemaRevision        string                                       `json:"schemaRevision"`
	Formulae              EffectivePolicySectionV2                     `json:"formulae"`
	Casks                 EffectivePolicySectionV2                     `json:"casks"`
	ForbiddenLicences     []string                                     `json:"forbiddenLicences,omitempty"`
	ForbiddenPackages     []EffectivePolicyBundleV2PackageReference    `json:"forbiddenPackages,omitempty"`
	AllowedTaps           []string                                     `json:"allowedTaps,omitempty"`
	AdministratorContact  *EffectivePolicyBundleV2AdministratorContact `json:"administratorContact,omitempty"`
	UpgradeSafety         *EffectivePolicyBundleV2UpgradeSafety        `json:"upgradeSafety,omitempty"`
	VersionLockAssignment *VersionLockAssignmentV1                     `json:"versionLockAssignment,omitempty"`
	VersionCeilings       []VersionCeilingV1                           `json:"versionCeilings,omitempty"`
	ManagedScripts        []ManagedScriptV2                            `json:"managedScripts,omitempty"`
}

// EffectivePolicyBundleV6 is the signed effective-policy v6 transport.
type EffectivePolicyBundleV6 struct {
	SchemaID               string                       `json:"schemaId"`
	ProtocolVersion        uint64                       `json:"protocolVersion"`
	InstanceID             string                       `json:"instanceId"`
	DeviceID               string                       `json:"deviceId"`
	BaselineRevision       uint64                       `json:"baselineRevision"`
	EffectiveRevision      uint64                       `json:"effectiveRevision"`
	SigningKeyEpoch        uint64                       `json:"signingKeyEpoch"`
	IssuedAt               uint64                       `json:"issuedAt"`
	Payload                EffectivePolicyPayloadV6     `json:"payload"`
	CanonicalPayloadSHA256 string                       `json:"canonicalPayloadSha256"`
	CanonicalPayloadLength uint64                       `json:"canonicalPayloadLength"`
	Signatures             []EffectivePolicySignatureV2 `json:"signatures"`
}

var managedScriptV1BodyPattern = regexp.MustCompile(managedScriptV1BodyPatternSource)

type managedScriptBoundsV1 struct {
	bodyMinimum, bodyMaximum, timeoutMinimum, timeoutMaximum, outputMinimum, outputMaximum, intervalMinimum, intervalMaximum, outputText, resultIngress uint64
}

var managedScriptBoundsByPurposeV1 = map[string]managedScriptBoundsV1{
	ManagedScriptV1PurposeAdmin: {
		ManagedScriptV1AdminBodyMinimumBytes, ManagedScriptV1AdminBodyUTF8Bytes,
		ManagedScriptV1AdminTimeoutMillisecondsMinimum, ManagedScriptV1AdminTimeoutMillisecondsMaximum,
		ManagedScriptV1AdminOutputBytesPerStreamMinimum, ManagedScriptV1AdminOutputBytesPerStreamMaximum,
		ManagedScriptV1AdminIntervalSecondsMinimum, ManagedScriptV1AdminIntervalSecondsMaximum,
		ManagedScriptV1AdminOutputTextUTF8Bytes, ManagedScriptV1AdminResultIngressBytes,
	},
	ManagedScriptV1PurposeAttribute: {
		ManagedScriptV1AttributeBodyMinimumBytes, ManagedScriptV1AttributeBodyUTF8Bytes,
		ManagedScriptV1AttributeTimeoutMillisecondsMinimum, ManagedScriptV1AttributeTimeoutMillisecondsMaximum,
		ManagedScriptV1AttributeOutputBytesPerStreamMinimum, ManagedScriptV1AttributeOutputBytesPerStreamMaximum,
		ManagedScriptV1AttributeIntervalSecondsMinimum, ManagedScriptV1AttributeIntervalSecondsMaximum,
		ManagedScriptV1AttributeOutputTextUTF8Bytes, ManagedScriptV1AttributeResultIngressBytes,
	},
}

func withinV1(value, minimum, maximum uint64) bool { return value >= minimum && value <= maximum }

// ValidateManagedScriptsV2 checks a managedScripts list as a v6 reader must:
// non-empty, ascending bytewise script ID with no repeat, within the
// per-purpose counts, and every entry valid for its purpose. It never reorders
// or repairs the list, and a valid list grants nothing outside a verified policy.
func ValidateManagedScriptsV2(entries []ManagedScriptV2) error {
	if len(entries) == 0 {
		return ErrInvalidProtocol
	}
	counts := map[string]uint64{}
	for index, entry := range entries {
		if (index > 0 && entries[index-1].ScriptID >= entry.ScriptID) || !validManagedScriptV2(entry) {
			return ErrInvalidProtocol
		}
		counts[entry.Purpose]++
	}
	if counts[ManagedScriptV1PurposeAdmin] > ManagedScriptV1AdminScriptsPerPolicy || counts[ManagedScriptV1PurposeAttribute] > ManagedScriptV1AttributeScriptsPerPolicy {
		return ErrInvalidProtocol
	}
	return nil
}

func validManagedScriptV2(entry ManagedScriptV2) bool {
	return validScriptFields(entry, managedScriptV2ExecutionContextValues)
}

func validScriptFields(entry ManagedScriptV2, adminContexts []string) bool {
	bounds, known := managedScriptBoundsByPurposeV1[entry.Purpose]
	if _, err := decodeUUID(entry.ScriptID); err != nil || !known || entry.ScriptRevision == 0 || !safe(entry.ScriptRevision) || !slices.Contains(managedScriptV1InterpreterValues, entry.Interpreter) {
		return false
	}
	switch entry.Purpose {
	case ManagedScriptV1PurposeAdmin:
		if entry.Attribute != nil || !slices.Contains(adminContexts, entry.ExecutionContext) {
			return false
		}
	default:
		if entry.Attribute == nil || !slices.Contains(managedScriptV1ExecutionContextValues, entry.ExecutionContext) || !slices.Contains(managedScriptV1AttributeValueTypeValues, entry.Attribute.ValueType) {
			return false
		}
		if _, err := decodeUUID(entry.Attribute.DefinitionID); err != nil {
			return false
		}
	}
	body := uint64(len(entry.Body))
	if !utf8.ValidString(entry.Body) || !withinV1(body, bounds.bodyMinimum, bounds.bodyMaximum) || !managedScriptV1BodyPattern.MatchString(entry.Body) ||
		!withinV1(entry.RunLimits.TimeoutMilliseconds, bounds.timeoutMinimum, bounds.timeoutMaximum) ||
		!withinV1(entry.RunLimits.OutputBytesPerStream, bounds.outputMinimum, bounds.outputMaximum) {
		return false
	}
	switch entry.Schedule.Kind {
	case ManagedScriptV1ScheduleOnce:
		return entry.Schedule.IntervalSeconds == nil
	case ManagedScriptV1ScheduleRecurring:
		return entry.Schedule.IntervalSeconds != nil && withinV1(*entry.Schedule.IntervalSeconds, bounds.intervalMinimum, bounds.intervalMaximum)
	}
	return false
}

// DecodeEffectivePolicyTransportV6 checks budgets on the complete original
// wire bytes before interpreting fields, and requires managed-scripts-reader/v2
// among the authenticated capabilities even when managedScripts is absent. It
// checks the payload binding and signature encoding; call
// VerifyEffectivePolicySignatureV6 with the pinned key for authority.
func DecodeEffectivePolicyTransportV6(raw []byte, capabilities []string) (EffectivePolicyBundleV6, error) {
	var value EffectivePolicyBundleV6
	if err := decodeStrictJSON(raw, &value); err != nil {
		return EffectivePolicyBundleV6{}, ErrInvalidProtocol
	}
	if !validPolicyShapeV4(raw, reflect.TypeOf(value), false) || !validBundleV6(value, capabilities) {
		return EffectivePolicyBundleV6{}, ErrInvalidProtocol
	}
	return value, nil
}

// EncodeEffectivePolicyTransportV6 renders a valid bundle with its exact
// canonical payload, so present empty inherited arrays survive.
func EncodeEffectivePolicyTransportV6(value EffectivePolicyBundleV6, capabilities []string) ([]byte, error) {
	if !validBundleV6(value, capabilities) {
		return nil, ErrInvalidProtocol
	}
	return effectivePolicyTransportV6(value)
}

// CanonicalizeEffectivePolicyPayloadV6 is a data transformation, not actor or
// reader authority. The script list keeps its validated order.
func CanonicalizeEffectivePolicyPayloadV6(payload EffectivePolicyPayloadV6) ([]byte, error) {
	if !validPayloadV6(payload) {
		return nil, ErrInvalidProtocol
	}
	var output strings.Builder
	if !appendCanonicalPolicyValueV4(&output, reflect.ValueOf(payload)) {
		return nil, ErrInvalidProtocol
	}
	encoded := []byte(output.String())
	if uint64(len(encoded)) > effectivePolicyCanonicalPayloadBytes {
		return nil, ErrInvalidProtocol
	}
	return encoded, nil
}

// BuildEffectivePolicySignedBytesV6 is the inherited signature preimage with
// the version 6 frame.
func BuildEffectivePolicySignedBytesV6(value EffectivePolicyBundleV6, capabilities []string) ([]byte, error) {
	if !validBundleV6(value, capabilities) {
		return nil, ErrInvalidProtocol
	}
	instance, _ := decodeUUID(value.InstanceID)
	device, _ := decodeUUID(value.DeviceID)
	digest, _ := decodeBase64URL32(value.CanonicalPayloadSHA256)
	return concatenateFrames([][]byte{[]byte(effectivePolicyDomainV2), {byte(EffectivePolicyV6ProtocolVersion)}, instance, device, unsigned64(value.BaselineRevision), unsigned64(value.EffectiveRevision), unsigned64(value.SigningKeyEpoch), unsigned64(value.IssuedAt), digest, unsigned64(value.CanonicalPayloadLength)})
}

// VerifyEffectivePolicySignatureV6 verifies one signature over the v6 preimage.
func VerifyEffectivePolicySignatureV6(publicKey, signature string, value EffectivePolicyBundleV6, capabilities []string) (bool, error) {
	signed, err := BuildEffectivePolicySignedBytesV6(value, capabilities)
	if err != nil {
		return false, ErrInvalidProtocol
	}
	return verifySignature(publicKey, signature, signed)
}

func validPayloadV6(value EffectivePolicyPayloadV6) bool {
	// The inherited terms are exactly the v4 payload terms.
	inherited := EffectivePolicyPayloadV4{SchemaRevision: "brewmdm.effective-policy/v4", Formulae: value.Formulae, Casks: value.Casks, ForbiddenLicences: value.ForbiddenLicences, ForbiddenPackages: value.ForbiddenPackages, AllowedTaps: value.AllowedTaps, AdministratorContact: value.AdministratorContact, UpgradeSafety: value.UpgradeSafety, VersionLockAssignment: value.VersionLockAssignment, VersionCeilings: value.VersionCeilings}
	return value.SchemaRevision == EffectivePolicyV6PayloadSchemaRevision && validPayloadV4(inherited) && (value.ManagedScripts == nil || ValidateManagedScriptsV2(value.ManagedScripts) == nil)
}

func validBundleV6(value EffectivePolicyBundleV6, capabilities []string) bool {
	envelope := EffectivePolicySignedEnvelopeV2{InstanceID: value.InstanceID, DeviceID: value.DeviceID, BaselineRevision: value.BaselineRevision, EffectiveRevision: value.EffectiveRevision, SigningKeyEpoch: value.SigningKeyEpoch, IssuedAt: value.IssuedAt, CanonicalPayloadSHA256: value.CanonicalPayloadSHA256, CanonicalPayloadLength: value.CanonicalPayloadLength}
	if !slices.Contains(capabilities, deviceauthv2.ManagedScriptsReaderCapabilityV2) || value.SchemaID != EffectivePolicyV6SchemaID || value.ProtocolVersion != EffectivePolicyV6ProtocolVersion ||
		!validSignedEnvelope(envelope) || !supportsAssignment(value.Payload.VersionLockAssignment, capabilities, value.EffectiveRevision) || !validSignatures(value.Signatures, value.SigningKeyEpoch) {
		return false
	}
	payload, err := CanonicalizeEffectivePolicyPayloadV6(value.Payload)
	if err != nil || uint64(len(payload)) != value.CanonicalPayloadLength {
		return false
	}
	digest := sha256.Sum256(payload)
	if value.CanonicalPayloadSHA256 != encodeBase64URL(digest[:]) {
		return false
	}
	// Budget the complete canonical transport; original ingress was already budgeted.
	_, err = effectivePolicyTransportV6(value)
	return err == nil
}

// effectivePolicyTransportV6 keeps the exact canonical payload, including
// present empty inherited optional arrays that marshaling the model would drop.
func effectivePolicyTransportV6(value EffectivePolicyBundleV6) ([]byte, error) {
	payload, err := CanonicalizeEffectivePolicyPayloadV6(value.Payload)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	type bundleWithoutMethods EffectivePolicyBundleV6
	wire := struct {
		Payload json.RawMessage `json:"payload"`
		*bundleWithoutMethods
	}{Payload: payload, bundleWithoutMethods: (*bundleWithoutMethods)(&value)}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(wire) != nil {
		return nil, ErrInvalidProtocol
	}
	raw := output.Bytes()
	raw = raw[:len(raw)-1] // Encoder's final newline is not part of the transport.
	if uint64(len(raw)) > effectivePolicyOuterIngressBytes || (&jsonPreflight{raw: raw}).run() != nil {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
