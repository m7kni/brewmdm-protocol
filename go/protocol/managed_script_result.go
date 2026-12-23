package protocol

import (
	"bytes"
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"
)

// ManagedScriptStreamV1 is one captured stream, already masked by sensitive
// key on the device. Schema and decoder checks cannot prove masking happened.
type ManagedScriptStreamV1 struct {
	MaskedText string `json:"maskedText"`
	Truncated  bool   `json:"truncated"`
}

// ManagedScriptOutcomeV1 is how a run ended. ExitCode is present only for
// exited, Signal only for signalled and Reason only for refused.
type ManagedScriptOutcomeV1 struct {
	Kind     string  `json:"kind"`
	ExitCode *uint64 `json:"exitCode,omitempty"`
	Signal   *uint64 `json:"signal,omitempty"`
	Reason   string  `json:"reason,omitempty"`
}

// ManagedScriptResultAttributeV1 is either a typed value (DefinitionID,
// ValueType and Value) or an UnavailableReason. Value holds the original JSON
// scalar: a boolean, an integer or a string, as ValueType requires.
type ManagedScriptResultAttributeV1 struct {
	DefinitionID      string          `json:"definitionId,omitempty"`
	ValueType         string          `json:"valueType,omitempty"`
	Value             json.RawMessage `json:"value,omitempty"`
	UnavailableReason string          `json:"unavailableReason,omitempty"`
}

// ManagedScriptResultV1 is evidence of one run from an authenticated device. It
// grants no authority and is usable only after VerifyManagedScriptResultBindingV1.
type ManagedScriptResultV1 struct {
	SchemaID             string                          `json:"schemaId"`
	InstanceID           string                          `json:"instanceId"`
	DeviceID             string                          `json:"deviceId"`
	EffectiveRevision    uint64                          `json:"effectiveRevision"`
	ScriptID             string                          `json:"scriptId"`
	ScriptRevision       uint64                          `json:"scriptRevision"`
	RunID                string                          `json:"runId"`
	Purpose              string                          `json:"purpose"`
	StartedAt            uint64                          `json:"startedAt"`
	DurationMilliseconds uint64                          `json:"durationMilliseconds"`
	Outcome              ManagedScriptOutcomeV1          `json:"outcome"`
	Stdout               *ManagedScriptStreamV1          `json:"stdout"`
	Stderr               *ManagedScriptStreamV1          `json:"stderr"`
	Attribute            *ManagedScriptResultAttributeV1 `json:"attribute,omitempty"`
}

// managedScriptResultShapeV1 mirrors ManagedScriptResultV1 for the closed-member
// check, with the attribute value as any non-null JSON value.
type managedScriptResultShapeV1 struct {
	SchemaID             string                 `json:"schemaId"`
	InstanceID           string                 `json:"instanceId"`
	DeviceID             string                 `json:"deviceId"`
	EffectiveRevision    uint64                 `json:"effectiveRevision"`
	ScriptID             string                 `json:"scriptId"`
	ScriptRevision       uint64                 `json:"scriptRevision"`
	RunID                string                 `json:"runId"`
	Purpose              string                 `json:"purpose"`
	StartedAt            uint64                 `json:"startedAt"`
	DurationMilliseconds uint64                 `json:"durationMilliseconds"`
	Outcome              ManagedScriptOutcomeV1 `json:"outcome"`
	Stdout               *ManagedScriptStreamV1 `json:"stdout"`
	Stderr               *ManagedScriptStreamV1 `json:"stderr"`
	Attribute            *struct {
		DefinitionID      string `json:"definitionId,omitempty"`
		ValueType         string `json:"valueType,omitempty"`
		Value             *any   `json:"value,omitempty"`
		UnavailableReason string `json:"unavailableReason,omitempty"`
	} `json:"attribute,omitempty"`
}

var (
	managedScriptResultV1StringValuePattern   = regexp.MustCompile(managedScriptResultV1StringValuePatternSource)
	managedScriptResultV1DateTimeValuePattern = regexp.MustCompile(managedScriptResultV1DateTimeValuePatternSource)
)

// DecodeManagedScriptResultV1 strictly decodes a result from its original
// bytes. It applies the larger purpose ingress budget before parsing and the
// reported purpose's budget after, refuses unknown, differently cased or
// duplicate members and members that do not belong to the outcome kind or
// attribute form, and applies every rule of ValidateManagedScriptResultV1. It
// does not bind the result to an issued policy.
func DecodeManagedScriptResultV1(raw []byte) (ManagedScriptResultV1, error) {
	var value ManagedScriptResultV1
	if uint64(len(raw)) > max(ManagedScriptV1AdminResultIngressBytes, ManagedScriptV1AttributeResultIngressBytes) || bytes.HasPrefix(raw, []byte{0xef, 0xbb, 0xbf}) || !utf8.Valid(raw) || (&jsonPreflight{raw: raw, plainMemberNames: true}).run() != nil {
		return ManagedScriptResultV1{}, ErrInvalidProtocol
	}
	if !validPolicyShapeV4(raw, reflect.TypeOf(managedScriptResultShapeV1{}), false) || !managedScriptResultMembersV1(raw) || json.Unmarshal(raw, &value) != nil || ValidateManagedScriptResultV1(value) != nil {
		return ManagedScriptResultV1{}, ErrInvalidProtocol
	}
	if uint64(len(raw)) > managedScriptBoundsByPurposeV1[value.Purpose].resultIngress {
		return ManagedScriptResultV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// EncodeManagedScriptResultV1 validates and encodes a result, and refuses one
// whose encoding exceeds its purpose's ingress budget.
func EncodeManagedScriptResultV1(value ManagedScriptResultV1) ([]byte, error) {
	if ValidateManagedScriptResultV1(value) != nil {
		return nil, ErrInvalidProtocol
	}
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return nil, ErrInvalidProtocol
	}
	raw := output.Bytes()
	raw = raw[:len(raw)-1] // Encoder's final newline is not part of the record.
	if _, err := DecodeManagedScriptResultV1(raw); err != nil {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// ValidateManagedScriptResultV1 checks a result on its own terms: identifiers,
// safe integers, the duration bound, one outcome form, streams absent exactly
// for a refusal or unavailable output and within the purpose's UTF-8 byte cap,
// and an attribute only after a complete zero-exit attribute run.
func ValidateManagedScriptResultV1(value ManagedScriptResultV1) error {
	bounds, known := managedScriptBoundsByPurposeV1[value.Purpose]
	if !known || value.SchemaID != ManagedScriptResultV1SchemaID || value.ScriptRevision == 0 || !allSafe(value.EffectiveRevision, value.ScriptRevision, value.StartedAt) ||
		!withinV1(value.DurationMilliseconds, ManagedScriptV1DurationMillisecondsMinimum, ManagedScriptV1DurationMillisecondsMaximum) || !validManagedScriptOutcomeV1(value.Outcome) {
		return ErrInvalidProtocol
	}
	for _, id := range []string{value.InstanceID, value.DeviceID, value.ScriptID, value.RunID} {
		if _, err := decodeUUID(id); err != nil {
			return ErrInvalidProtocol
		}
	}
	captured := value.Outcome.Kind != ManagedScriptResultV1OutcomeRefused && value.Outcome.Kind != ManagedScriptResultV1OutcomeOutputUnavailable
	for _, stream := range []*ManagedScriptStreamV1{value.Stdout, value.Stderr} {
		if (stream != nil) != captured || (stream != nil && (!utf8.ValidString(stream.MaskedText) || uint64(len(stream.MaskedText)) > bounds.outputText)) {
			return ErrInvalidProtocol
		}
	}
	if value.Attribute == nil {
		return nil
	}
	complete := value.Purpose == ManagedScriptV1PurposeAttribute && value.Outcome.Kind == ManagedScriptResultV1OutcomeExited && *value.Outcome.ExitCode == 0 && !value.Stdout.Truncated && !value.Stderr.Truncated
	if !complete || !validManagedScriptResultAttributeV1(*value.Attribute, managedScriptResultAttributeBoundsV1) {
		return ErrInvalidProtocol
	}
	return nil
}

// VerifyManagedScriptResultBindingV1 accepts a result only as evidence for the
// issued policy: the same instance and device as both the authenticated
// request and the issued policy, the issued effective revision, an issued
// entry with the same script ID, script revision and purpose, streams within
// that entry's signed output cap and an attribute value naming that entry's
// definition and value type. A late result never binds to a newer revision.
func VerifyManagedScriptResultBindingV1(result ManagedScriptResultV1, authenticatedInstanceID, authenticatedDeviceID string, issued EffectivePolicyBundleV6) error {
	_, err := boundManagedScriptEntryV1(result, authenticatedInstanceID, authenticatedDeviceID, issued)
	return err
}

func boundManagedScriptEntryV1(result ManagedScriptResultV1, authenticatedInstanceID, authenticatedDeviceID string, issued EffectivePolicyBundleV6) (ManagedScriptV2, error) {
	scripts := issued.Payload.ManagedScripts
	if ValidateManagedScriptResultV1(result) != nil || ValidateManagedScriptsV2(scripts) != nil ||
		result.InstanceID != authenticatedInstanceID || result.DeviceID != authenticatedDeviceID ||
		result.InstanceID != issued.InstanceID || result.DeviceID != issued.DeviceID || result.EffectiveRevision != issued.EffectiveRevision {
		return ManagedScriptV2{}, ErrInvalidProtocol
	}
	index, found := slices.BinarySearchFunc(scripts, result.ScriptID, func(entry ManagedScriptV2, id string) int { return strings.Compare(entry.ScriptID, id) })
	if !found || scripts[index].ScriptRevision != result.ScriptRevision || scripts[index].Purpose != result.Purpose {
		return ManagedScriptV2{}, ErrInvalidProtocol
	}
	entry := scripts[index]
	for _, stream := range []*ManagedScriptStreamV1{result.Stdout, result.Stderr} {
		if stream != nil && uint64(len(stream.MaskedText)) > entry.RunLimits.OutputBytesPerStream {
			return ManagedScriptV2{}, ErrInvalidProtocol
		}
	}
	if attribute := result.Attribute; attribute != nil && attribute.UnavailableReason == "" &&
		(entry.Attribute == nil || attribute.DefinitionID != entry.Attribute.DefinitionID || attribute.ValueType != entry.Attribute.ValueType) {
		return ManagedScriptV2{}, ErrInvalidProtocol
	}
	return entry, nil
}

// ManagedScriptAttributeObservationV1 is the server-side inventory attempt, not
// a wire record. Value is a non-null JSON scalar on success and nil on failure.
// Failure holds a closed code, never captured output or error text.
type ManagedScriptAttributeObservationV1 struct {
	DefinitionID   string
	ScriptRevision uint64
	ValueType      string
	StartedAt      uint64 // Observation time in Unix seconds.
	Value          json.RawMessage
	Failure        string
}

// ProjectManagedScriptAttributeObservationV1 derives a value or failure from a
// strictly decoded result bound to current issued authority and the current
// attribute definition. Supply the authenticated identity and current policy
// and definition from trusted server state, not from the result. The caller
// still owns freshness, deduplication and the atomic last-good/stale update.
func ProjectManagedScriptAttributeObservationV1(result ManagedScriptResultV1, authenticatedInstanceID, authenticatedDeviceID string, currentIssued EffectivePolicyBundleV6, currentDefinition CustomAttributeDefinitionV1) (ManagedScriptAttributeObservationV1, error) {
	entry, err := boundManagedScriptEntryV1(result, authenticatedInstanceID, authenticatedDeviceID, currentIssued)
	if err != nil || entry.Purpose != ManagedScriptV1PurposeAttribute || entry.Attribute == nil ||
		entry.Attribute.DefinitionID != currentDefinition.DefinitionID || entry.Attribute.ValueType != currentDefinition.ValueType {
		return ManagedScriptAttributeObservationV1{}, ErrInvalidProtocol
	}
	observation := ManagedScriptAttributeObservationV1{
		DefinitionID: entry.Attribute.DefinitionID, ScriptRevision: entry.ScriptRevision,
		ValueType: entry.Attribute.ValueType, StartedAt: result.StartedAt,
	}
	switch kind := result.Outcome.Kind; kind {
	case ManagedScriptResultV1OutcomeRefused:
		observation.Failure = "refused-" + result.Outcome.Reason
	case ManagedScriptResultV1OutcomeExited:
		switch {
		case *result.Outcome.ExitCode != 0:
			observation.Failure = "exited-nonzero"
		case result.Stdout.Truncated || result.Stderr.Truncated:
			observation.Failure = "truncated"
		case result.Attribute == nil:
			observation.Failure = ManagedScriptResultV1OutcomeOutputUnavailable
		case result.Attribute.UnavailableReason != "":
			observation.Failure = result.Attribute.UnavailableReason
		default:
			observation.Value = bytes.Clone(result.Attribute.Value)
		}
	default:
		// Binding already checked the closed outcome vocabulary.
		observation.Failure = kind
	}
	return observation, nil
}

func validManagedScriptOutcomeV1(outcome ManagedScriptOutcomeV1) bool {
	switch outcome.Kind {
	case ManagedScriptResultV1OutcomeExited:
		return outcome.ExitCode != nil && withinV1(*outcome.ExitCode, ManagedScriptV1ExitCodeMinimum, ManagedScriptV1ExitCodeMaximum) && outcome.Signal == nil && outcome.Reason == ""
	case ManagedScriptResultV1OutcomeSignalled:
		return outcome.Signal != nil && withinV1(*outcome.Signal, ManagedScriptV1SignalMinimum, ManagedScriptV1SignalMaximum) && outcome.ExitCode == nil && outcome.Reason == ""
	case ManagedScriptResultV1OutcomeRefused:
		return outcome.ExitCode == nil && outcome.Signal == nil && slices.Contains(managedScriptResultV1RefusalValues, outcome.Reason)
	}
	return slices.Contains(managedScriptResultV1OutcomeValues, outcome.Kind) && outcome.ExitCode == nil && outcome.Signal == nil && outcome.Reason == ""
}

// managedScriptAttributeBounds are the limits of the contract that carries the
// value. Script work has its own limits file, so its caller passes its own.
type managedScriptAttributeBounds struct {
	stringBytes                    uint64
	integerMinimum, integerMaximum int64
}

var managedScriptResultAttributeBoundsV1 = managedScriptAttributeBounds{
	stringBytes:    ManagedScriptV1AttributeStringUTF8Bytes,
	integerMinimum: ManagedScriptV1AttributeIntegerMinimum,
	integerMaximum: ManagedScriptV1AttributeIntegerMaximum,
}

func validManagedScriptResultAttributeV1(attribute ManagedScriptResultAttributeV1, bounds managedScriptAttributeBounds) bool {
	if attribute.UnavailableReason != "" {
		return attribute.DefinitionID == "" && attribute.ValueType == "" && attribute.Value == nil && slices.Contains(managedScriptResultV1AttributeUnavailableValues, attribute.UnavailableReason)
	}
	if _, err := decodeUUID(attribute.DefinitionID); err != nil {
		return false
	}
	raw := string(attribute.Value)
	switch attribute.ValueType {
	case ManagedScriptV1AttributeValueTypeBoolean:
		return raw == "true" || raw == "false"
	case ManagedScriptV1AttributeValueTypeInteger:
		// Plain decimal only: no fraction, exponent, leading zero or negative zero.
		digits := strings.TrimPrefix(raw, "-")
		if digits == "" || (len(digits) > 1 && digits[0] == '0') || raw == "-0" || strings.Trim(digits, "0123456789") != "" {
			return false
		}
		number, err := strconv.ParseInt(raw, 10, 64)
		return err == nil && number >= bounds.integerMinimum && number <= bounds.integerMaximum
	case ManagedScriptV1AttributeValueTypeString, ManagedScriptV1AttributeValueTypeDateTime:
		var text string
		if !strings.HasPrefix(raw, "\"") || (&jsonPreflight{raw: attribute.Value}).run() != nil || json.Unmarshal(attribute.Value, &text) != nil {
			return false
		}
		if attribute.ValueType == ManagedScriptV1AttributeValueTypeDateTime {
			// The UTC spelling check, then a real calendar time, as the custom-attribute decoder requires.
			_, valid := timestamp(text)
			return managedScriptResultV1DateTimeValuePattern.MatchString(text) && valid
		}
		return uint64(len(text)) <= bounds.stringBytes && managedScriptResultV1StringValuePattern.MatchString(text)
	}
	return false
}

// managedScriptResultMembersV1 refuses a present member that the outcome kind
// or attribute form does not carry, which the typed model would read as absent.
func managedScriptResultMembersV1(raw []byte) bool {
	var object, outcome map[string]json.RawMessage
	var kind string
	if json.Unmarshal(raw, &object) != nil || json.Unmarshal(object["outcome"], &outcome) != nil || json.Unmarshal(outcome["kind"], &kind) != nil {
		return false
	}
	switch kind {
	case ManagedScriptResultV1OutcomeExited:
		if !exactRawKeys(outcome, "kind", "exitCode") {
			return false
		}
	case ManagedScriptResultV1OutcomeSignalled:
		if !exactRawKeys(outcome, "kind", "signal") {
			return false
		}
	case ManagedScriptResultV1OutcomeRefused:
		if !exactRawKeys(outcome, "kind", "reason") {
			return false
		}
	default:
		if !exactRawKeys(outcome, "kind") {
			return false
		}
	}
	rawAttribute, present := object["attribute"]
	if !present {
		return true
	}
	var attribute map[string]json.RawMessage
	return json.Unmarshal(rawAttribute, &attribute) == nil && (exactRawKeys(attribute, "definitionId", "valueType", "value") || exactRawKeys(attribute, "unavailableReason"))
}
