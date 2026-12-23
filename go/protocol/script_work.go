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
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
)

// ScriptWorkRefusalV1 is why a signed script document was refused. Code is one
// of the closed refusal values. It unwraps to ErrInvalidProtocol.
type ScriptWorkRefusalV1 struct{ Code string }

func (refusal *ScriptWorkRefusalV1) Error() string { return "script work refused: " + refusal.Code }
func (refusal *ScriptWorkRefusalV1) Unwrap() error { return ErrInvalidProtocol }

func refuseScriptWork(code string) error { return &ScriptWorkRefusalV1{Code: code} }

// ScriptWorkEnvelopeV1 is the signed transport. Payload and Signature are
// unpadded base64url.
type ScriptWorkEnvelopeV1 struct {
	SchemaVersion uint64 `json:"schemaVersion"`
	Payload       string `json:"payload"`
	Signature     string `json:"signature"`
}

// ScriptWorkPayloadV1 is everything one Mac may run now. An entry that is not
// in the newest document may not start.
type ScriptWorkPayloadV1 struct {
	InstanceID      string              `json:"instanceId"`
	SigningKeyEpoch uint64              `json:"signingKeyEpoch"`
	DeviceKeySHA256 string              `json:"deviceKeySha256"`
	IssuedAt        uint64              `json:"issuedAt"`
	ExpiresAt       uint64              `json:"expiresAt"`
	Entries         []ScriptWorkEntryV1 `json:"entries"`
}

// ScriptWorkEntryV1 is one approved script. EntryID is the script ID for an
// assignment and the request ID otherwise. Attribute is present exactly for an
// attribute entry and Package exactly for a package entry.
type ScriptWorkEntryV1 struct {
	EntryID              string                  `json:"entryId"`
	ScriptID             string                  `json:"scriptId"`
	Revision             uint64                  `json:"revision"`
	Purpose              string                  `json:"purpose"`
	Trigger              string                  `json:"trigger"`
	RunAs                string                  `json:"runAs"`
	Interpreter          string                  `json:"interpreter"`
	Body                 string                  `json:"body"`
	Parameters           []ScriptWorkParameterV1 `json:"parameters"`
	Schedule             ScriptWorkScheduleV1    `json:"schedule"`
	NotAfter             uint64                  `json:"notAfter"`
	TimeoutMilliseconds  uint64                  `json:"timeoutMilliseconds"`
	OutputBytesPerStream uint64                  `json:"outputBytesPerStream"`
	Attribute            *ScriptWorkAttributeV1  `json:"attribute,omitempty"`
	Package              *ScriptWorkPackageV1    `json:"package,omitempty"`
}

// ScriptWorkParameterV1 reaches the script as an environment variable only.
type ScriptWorkParameterV1 struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// ScriptWorkScheduleV1 has IntervalSeconds exactly when Kind is recurring.
type ScriptWorkScheduleV1 struct {
	Kind            string  `json:"kind"`
	IntervalSeconds *uint64 `json:"intervalSeconds,omitempty"`
}

// ScriptWorkAttributeV1 is the definition an attribute entry reports to.
type ScriptWorkAttributeV1 struct {
	DefinitionID string `json:"definitionId"`
	ValueType    string `json:"valueType"`
}

// ScriptWorkPackageV1 is the point in a package's life that an entry serves.
type ScriptWorkPackageV1 struct {
	Stage string `json:"stage"`
}

// ScriptWorkRunV1 is unsigned evidence of one run, or of one that never
// started. Match it to a document signed for the authenticated Mac before use.
type ScriptWorkRunV1 struct {
	SchemaVersion     uint64                    `json:"schemaVersion"`
	RunID             string                    `json:"runId"`
	InstanceID        string                    `json:"instanceId"`
	DeviceKeySHA256   string                    `json:"deviceKeySha256"`
	IssuedAt          uint64                    `json:"issuedAt"`
	EntryID           string                    `json:"entryId"`
	ScriptID          string                    `json:"scriptId"`
	Revision          uint64                    `json:"revision"`
	Purpose           string                    `json:"purpose"`
	Trigger           string                    `json:"trigger"`
	RunAs             string                    `json:"runAs"`
	StartedAt         *uint64                   `json:"startedAt,omitempty"`
	FinishedAt        *uint64                   `json:"finishedAt,omitempty"`
	Outcome           string                    `json:"outcome"`
	ExitCode          *uint64                   `json:"exitCode,omitempty"`
	Signal            *uint64                   `json:"signal,omitempty"`
	MayStillBeRunning bool                      `json:"mayStillBeRunning"`
	Stdout            string                    `json:"stdout"`
	Stderr            string                    `json:"stderr"`
	StdoutTruncated   bool                      `json:"stdoutTruncated"`
	StderrTruncated   bool                      `json:"stderrTruncated"`
	Attribute         *ScriptWorkRunAttributeV1 `json:"attribute,omitempty"`
}

// ScriptWorkRunAttributeV1 names its definition with either a typed value, as
// the original JSON scalar, or the reason there is none.
type ScriptWorkRunAttributeV1 struct {
	DefinitionID      string           `json:"definitionId"`
	ValueType         *string          `json:"valueType,omitempty"`
	Value             *json.RawMessage `json:"value,omitempty"`
	UnavailableReason *string          `json:"unavailableReason,omitempty"`
}

// ScriptWorkStatusV1 is what the runner last recorded about itself. KeyEpoch,
// KeyFingerprint and Pinned name the policy key it trusts and whether a pin set
// it. They are present together, or all absent when it trusts none. A ready
// runner always names its key.
type ScriptWorkStatusV1 struct {
	SchemaVersion  uint64                `json:"schemaVersion"`
	RunnerVersion  string                `json:"runnerVersion"`
	TrustState     string                `json:"trustState"`
	KeyEpoch       *uint64               `json:"keyEpoch,omitempty"`
	KeyFingerprint *string               `json:"keyFingerprint,omitempty"`
	Pinned         *bool                 `json:"pinned,omitempty"`
	IssuedAtFloor  uint64                `json:"issuedAtFloor"`
	Waiting        []ScriptWorkWaitingV1 `json:"waiting"`
	DroppedResults uint64                `json:"droppedResults"`
	LastRefusal    *string               `json:"lastRefusal,omitempty"`
}

// ScriptWorkWaitingV1 is one entry that is due but cannot start yet.
type ScriptWorkWaitingV1 struct {
	EntryID string `json:"entryId"`
	Reason  string `json:"reason"`
}

// PolicyRootV1 is the public answer to "what is your policy key?". It is
// unsigned: its only authority is the TLS connection it arrived on. It cannot
// carry a signed key change: those will use a separate record.
type PolicyRootV1 struct {
	SchemaVersion   uint64 `json:"schemaVersion"`
	InstanceID      string `json:"instanceId"`
	Origin          string `json:"origin"`
	SigningKeyEpoch uint64 `json:"signingKeyEpoch"`
	PublicKey       string `json:"publicKey"`
}

// ScriptWorkTrustV1 is what a reader already holds and never takes from the
// document: the pinned server key and this Mac's own key digest.
type ScriptWorkTrustV1 struct {
	InstanceID      string
	SigningKeyEpoch uint64
	PublicKey       string
	DeviceKeySHA256 string
}

// AuthenticatedScriptWorkV1 is a document that passed every check. PayloadSHA256
// is the unpadded base64url SHA-256 of the payload bytes that were signed, so a
// runner can tell a repeated document from a different one issued at the same time.
type AuthenticatedScriptWorkV1 struct {
	Payload       ScriptWorkPayloadV1
	PayloadSHA256 string
}

var (
	scriptWorkParameterName = regexp.MustCompile(`^PARAM_[A-Za-z0-9_]+$`)
	scriptWorkRunnerVersion = regexp.MustCompile(`^[0-9A-Za-z][0-9A-Za-z.+-]*$`)
)

// ScriptWorkDeviceKeySHA256V1 returns the digest that names a Mac in signed
// work: SHA-256 over the 65-byte X9.63 public key.
func ScriptWorkDeviceKeySHA256V1(publicKey string) (string, error) {
	return ComputePolicyKeyFingerprintV2(publicKey)
}

// BuildScriptWorkSignedBytesV1 frames the domain and the exact payload bytes,
// each after its four-byte big-endian length.
func BuildScriptWorkSignedBytesV1(payload []byte) ([]byte, error) {
	if len(payload) == 0 || uint64(len(payload)) > ScriptWorkV1PayloadBytes {
		return nil, ErrInvalidProtocol
	}
	var out []byte
	for _, field := range [][]byte{[]byte(ScriptWorkV1SignatureDomain), payload} {
		out = binary.BigEndian.AppendUint32(out, uint32(len(field))) // #nosec G115 -- bounded by payloadBytes above.
		out = append(out, field...)
	}
	return out, nil
}

// EncodeScriptWorkPayloadV1 validates a payload and returns the bytes to sign.
// They must read back as the same payload: encoding/json replaces invalid UTF-8,
// which would sign a script that nobody approved.
func EncodeScriptWorkPayloadV1(value ScriptWorkPayloadV1) ([]byte, error) {
	raw, err := encodeScriptWork(value)
	if err != nil {
		return nil, err
	}
	written, err := DecodeScriptWorkPayloadV1(raw)
	if err != nil {
		return nil, err
	}
	if !reflect.DeepEqual(written, value) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// EncodeScriptWorkEnvelopeV1 wraps signed payload bytes for the wire.
func EncodeScriptWorkEnvelopeV1(payload []byte, signature string) ([]byte, error) {
	if len(payload) == 0 || uint64(len(payload)) > ScriptWorkV1PayloadBytes {
		return nil, ErrInvalidProtocol
	}
	if _, err := decodeP1363Signature(signature); err != nil {
		return nil, err
	}
	raw, err := encodeScriptWork(ScriptWorkEnvelopeV1{SchemaVersion: ScriptWorkV1FormatVersion, Payload: encodeBase64URL(payload), Signature: signature})
	if err != nil || uint64(len(raw)) > ScriptWorkV1EnvelopeBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

// AuthenticateScriptWorkV1 checks the signature over the received payload bytes
// before it parses them, then the server, this Mac's key and the document's
// time. A refusal is a *ScriptWorkRefusalV1. The caller still owns replay: it
// must refuse a document older than the newest it has accepted.
func AuthenticateScriptWorkV1(raw []byte, trust ScriptWorkTrustV1, nowMilliseconds uint64) (AuthenticatedScriptWorkV1, error) {
	var envelope ScriptWorkEnvelopeV1
	malformed := refuseScriptWork(ScriptWorkV1RefusalMalformed)
	if decodeScriptWork(raw, ScriptWorkV1EnvelopeBytes, true, &envelope) != nil || envelope.SchemaVersion != ScriptWorkV1FormatVersion {
		return AuthenticatedScriptWorkV1{}, malformed
	}
	payload, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Payload)
	if err != nil || encodeBase64URL(payload) != envelope.Payload {
		return AuthenticatedScriptWorkV1{}, malformed
	}
	signature, err := base64.RawURLEncoding.Strict().DecodeString(envelope.Signature)
	if err != nil || len(signature) != int(effectivePolicySignatureBytes) || encodeBase64URL(signature) != envelope.Signature {
		return AuthenticatedScriptWorkV1{}, malformed
	}
	signed, err := BuildScriptWorkSignedBytesV1(payload)
	if err != nil {
		return AuthenticatedScriptWorkV1{}, malformed
	}
	if verified, err := verifySignature(trust.PublicKey, envelope.Signature, signed); err != nil || !verified {
		return AuthenticatedScriptWorkV1{}, refuseScriptWork(ScriptWorkV1RefusalSignatureInvalid)
	}
	value, err := DecodeScriptWorkPayloadV1(payload)
	switch {
	case err != nil:
		return AuthenticatedScriptWorkV1{}, malformed
	case value.InstanceID != trust.InstanceID || value.SigningKeyEpoch != trust.SigningKeyEpoch:
		return AuthenticatedScriptWorkV1{}, refuseScriptWork(ScriptWorkV1RefusalWrongServer)
	case value.DeviceKeySHA256 != trust.DeviceKeySHA256:
		return AuthenticatedScriptWorkV1{}, refuseScriptWork(ScriptWorkV1RefusalWrongDevice)
	case value.IssuedAt > nowMilliseconds && value.IssuedAt-nowMilliseconds > ScriptWorkV1FutureSkewMilliseconds:
		return AuthenticatedScriptWorkV1{}, refuseScriptWork(ScriptWorkV1RefusalIssuedInFuture)
	case nowMilliseconds >= value.ExpiresAt:
		return AuthenticatedScriptWorkV1{}, refuseScriptWork(ScriptWorkV1RefusalExpired)
	}
	digest := sha256.Sum256(payload)
	return AuthenticatedScriptWorkV1{Payload: value, PayloadSHA256: encodeBase64URL(digest[:])}, nil
}

// DecodeScriptWorkPayloadV1 checks one payload on its own terms. It is not
// authority: use AuthenticateScriptWorkV1 before running anything.
func DecodeScriptWorkPayloadV1(raw []byte) (ScriptWorkPayloadV1, error) {
	var value ScriptWorkPayloadV1
	if decodeScriptWork(raw, ScriptWorkV1PayloadBytes, true, &value) != nil || !validScriptWorkPayload(value) {
		return ScriptWorkPayloadV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// DecodeScriptWorkRunV1 checks one run record on its own terms.
func DecodeScriptWorkRunV1(raw []byte) (ScriptWorkRunV1, error) {
	var value ScriptWorkRunV1
	// An attribute's own value may be negative, so its spelling is checked with its type.
	// Every other number decodes into an unsigned integer, which refuses any other spelling.
	if decodeScriptWork(raw, ScriptWorkV1RunBytes, false, &value) != nil || !validScriptWorkRun(value) {
		return ScriptWorkRunV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// DecodeScriptWorkStatusV1 checks one runner status.
func DecodeScriptWorkStatusV1(raw []byte) (ScriptWorkStatusV1, error) {
	var value ScriptWorkStatusV1
	if decodeScriptWork(raw, ScriptWorkV1StatusBytes, true, &value) != nil || !validScriptWorkStatus(value) {
		return ScriptWorkStatusV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// DecodePolicyRootV1 checks one policy root answer. The caller must compare
// Origin with the address it asked.
func DecodePolicyRootV1(raw []byte) (PolicyRootV1, error) {
	var value PolicyRootV1
	if decodeScriptWork(raw, ScriptWorkV1PolicyRootBytes, true, &value) != nil || !validPolicyRoot(value) {
		return PolicyRootV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// EncodePolicyRootV1 validates and encodes one policy root answer.
func EncodePolicyRootV1(value PolicyRootV1) ([]byte, error) {
	if !validPolicyRoot(value) {
		return nil, ErrInvalidProtocol
	}
	return encodeScriptWork(value)
}

func encodeScriptWork(value any) ([]byte, error) {
	var output bytes.Buffer
	encoder := json.NewEncoder(&output)
	encoder.SetEscapeHTML(false)
	if encoder.Encode(value) != nil {
		return nil, ErrInvalidProtocol
	}
	return bytes.TrimSuffix(output.Bytes(), []byte("\n")), nil
}

func decodeScriptWork(raw []byte, maximumBytes uint64, unsignedOnly bool, value any) error {
	rules := strictjson.Preflight{MaximumDepth: ScriptWorkV1NestingDepth, MaximumNodes: ScriptWorkV1AggregateJsonNodes, PlainMemberNames: true, CanonicalUnsignedNumbers: unsignedOnly}
	if uint64(len(raw)) > maximumBytes || !utf8.Valid(raw) || !rules.Valid(raw) ||
		!validPolicyShapeV4(raw, reflect.TypeOf(value).Elem(), false) || json.Unmarshal(raw, value) != nil {
		return ErrInvalidProtocol
	}
	return nil
}

func validScriptWorkIDs(ids ...string) bool {
	return !slices.ContainsFunc(ids, func(id string) bool {
		_, err := decodeUUID(id)
		return err != nil || id == zeroScriptUUID
	})
}

func validScriptWorkDigest(value string) bool {
	_, err := decodeBase64URL32(value)
	return err == nil
}

func validScriptWorkText(value string, maximum uint64) bool {
	return uint64(len(value)) <= maximum && !strings.ContainsRune(value, 0)
}

// scriptWorkBounds are the limits that depend on what an entry is for.
type scriptWorkBounds struct{ body, timeout, output, interval uint64 }

func scriptWorkBoundsFor(purpose string) scriptWorkBounds {
	if purpose == ScriptWorkV1PurposeAttribute {
		return scriptWorkBounds{ScriptWorkV1AttributeBodyBytes, ScriptWorkV1AttributeTimeoutMilliseconds, ScriptWorkV1AttributeOutputBytesPerStream, ScriptWorkV1AttributeMinimumIntervalSeconds}
	}
	return scriptWorkBounds{ScriptWorkV1LibraryBodyBytes, ScriptWorkV1LibraryTimeoutMilliseconds, ScriptWorkV1LibraryOutputBytesPerStream, ScriptWorkV1LibraryMinimumIntervalSeconds}
}

func validScriptWorkTrigger(purpose, trigger string) bool {
	switch purpose {
	case ScriptWorkV1PurposeLibrary:
		return trigger == ScriptWorkV1TriggerAssignment || trigger == ScriptWorkV1TriggerRunNow || trigger == ScriptWorkV1TriggerRetry
	case ScriptWorkV1PurposeAttribute:
		return trigger == ScriptWorkV1TriggerAssignment
	case ScriptWorkV1PurposePackage:
		return trigger == ScriptWorkV1TriggerPackage
	}
	return false
}

func validScriptWorkPayload(value ScriptWorkPayloadV1) bool {
	if !validScriptWorkIDs(value.InstanceID) || !validScriptWorkDigest(value.DeviceKeySHA256) || !scriptWorkIntegers(value.SigningKeyEpoch, value.IssuedAt, value.ExpiresAt) ||
		value.ExpiresAt < value.IssuedAt || value.ExpiresAt-value.IssuedAt != ScriptWorkV1LifetimeMilliseconds {
		return false
	}
	seen := make(map[string]bool, len(value.Entries))
	var library, attribute uint64
	for _, entry := range value.Entries {
		if seen[entry.EntryID] || !validScriptWorkEntry(entry) || entry.NotAfter <= value.IssuedAt || entry.NotAfter > value.ExpiresAt {
			return false
		}
		seen[entry.EntryID] = true
		if entry.Purpose == ScriptWorkV1PurposeAttribute {
			attribute++
		} else {
			library++
		}
	}
	return library <= ScriptWorkV1LibraryEntries && attribute <= ScriptWorkV1AttributeEntries
}

func validScriptWorkEntry(entry ScriptWorkEntryV1) bool {
	bounds := scriptWorkBoundsFor(entry.Purpose)
	if !validScriptWorkIDs(entry.EntryID, entry.ScriptID) || entry.Revision == 0 || !scriptWorkIntegers(entry.Revision) || !validScriptWorkTrigger(entry.Purpose, entry.Trigger) ||
		(entry.Trigger == ScriptWorkV1TriggerAssignment && entry.EntryID != entry.ScriptID) ||
		!slices.Contains(scriptWorkV1RunAsValues, entry.RunAs) || !slices.Contains(scriptWorkV1InterpreterValues, entry.Interpreter) ||
		entry.Body == "" || strings.HasPrefix(entry.Body, "\ufeff") || !validScriptWorkText(entry.Body, bounds.body) ||
		!withinV1(entry.TimeoutMilliseconds, 1, bounds.timeout) || !withinV1(entry.OutputBytesPerStream, 1, bounds.output) {
		return false
	}
	return validScriptWorkParameters(entry) && validScriptWorkSchedule(entry, bounds.interval) &&
		(entry.Attribute != nil) == (entry.Purpose == ScriptWorkV1PurposeAttribute) &&
		(entry.Package != nil) == (entry.Purpose == ScriptWorkV1PurposePackage) &&
		(entry.Attribute == nil || validScriptWorkIDs(entry.Attribute.DefinitionID) && slices.Contains(scriptWorkV1ValueTypeValues, entry.Attribute.ValueType)) &&
		(entry.Package == nil || slices.Contains(scriptWorkV1PackageStageValues, entry.Package.Stage))
}

func validScriptWorkParameters(entry ScriptWorkEntryV1) bool {
	if uint64(len(entry.Parameters)) > ScriptWorkV1ParametersPerEntry {
		return false
	}
	seen := make(map[string]bool, len(entry.Parameters))
	for _, parameter := range entry.Parameters {
		named := scriptWorkParameterName.MatchString(parameter.Name) && uint64(len(parameter.Name)) <= ScriptWorkV1ParameterNameBytes ||
			entry.Purpose == ScriptWorkV1PurposePackage && slices.Contains(scriptWorkV1PackageParameterValues, parameter.Name)
		if !named || seen[parameter.Name] || !validScriptWorkText(parameter.Value, ScriptWorkV1ParameterValueBytes) {
			return false
		}
		seen[parameter.Name] = true
	}
	return true
}

func validScriptWorkSchedule(entry ScriptWorkEntryV1, minimum uint64) bool {
	interval := entry.Schedule.IntervalSeconds
	switch entry.Schedule.Kind {
	case ManagedScriptV1ScheduleOnce:
		return interval == nil && entry.Purpose != ScriptWorkV1PurposeAttribute
	case ManagedScriptV1ScheduleRecurring:
		return entry.Trigger == ScriptWorkV1TriggerAssignment && interval != nil && withinV1(*interval, minimum, ScriptWorkV1MaximumIntervalSeconds)
	}
	return false
}

func validScriptWorkRun(value ScriptWorkRunV1) bool {
	bounds := scriptWorkBoundsFor(value.Purpose)
	if value.SchemaVersion != ScriptWorkV1FormatVersion || !validScriptWorkIDs(value.RunID, value.InstanceID, value.EntryID, value.ScriptID) ||
		!validScriptWorkDigest(value.DeviceKeySHA256) || value.Revision == 0 || !scriptWorkIntegers(value.IssuedAt, value.Revision) ||
		!validScriptWorkTrigger(value.Purpose, value.Trigger) || (value.Trigger == ScriptWorkV1TriggerAssignment && value.EntryID != value.ScriptID) ||
		!slices.Contains(scriptWorkV1RunAsValues, value.RunAs) || !slices.Contains(scriptWorkV1OutcomeValues, value.Outcome) ||
		uint64(len(value.Stdout)) > bounds.output || uint64(len(value.Stderr)) > bounds.output {
		return false
	}
	started := value.Outcome != ScriptWorkV1OutcomeNotStarted
	if (value.StartedAt != nil) != started || (value.FinishedAt != nil) != started ||
		started && (!scriptWorkIntegers(*value.StartedAt, *value.FinishedAt) || *value.FinishedAt < *value.StartedAt) {
		return false
	}
	if (value.ExitCode != nil) != (value.Outcome == ScriptWorkV1OutcomeExited) || value.ExitCode != nil && *value.ExitCode > ScriptWorkV1ExitCode ||
		(value.Signal != nil) != (value.Outcome == ScriptWorkV1OutcomeSignalled) || value.Signal != nil && !withinV1(*value.Signal, 1, ScriptWorkV1Signal) {
		return false
	}
	// No process existed, so there is nothing to capture and nothing left behind.
	if (!started || value.Outcome == ScriptWorkV1OutcomeInterpreterUnavailable || value.Outcome == ScriptWorkV1OutcomeStartFailed) &&
		(value.MayStillBeRunning || value.Stdout != "" || value.Stderr != "" || value.StdoutTruncated || value.StderrTruncated) {
		return false
	}
	return value.Attribute == nil || value.Purpose == ScriptWorkV1PurposeAttribute && value.ExitCode != nil && *value.ExitCode == 0 &&
		!value.StdoutTruncated && !value.StderrTruncated && validScriptWorkRunAttribute(*value.Attribute)
}

var scriptWorkAttributeBounds = managedScriptAttributeBounds{
	stringBytes:    ScriptWorkV1AttributeStringBytes,
	integerMinimum: -int64(ScriptWorkV1AttributeIntegerMagnitude),
	integerMaximum: int64(ScriptWorkV1AttributeIntegerMagnitude),
}

func validScriptWorkRunAttribute(attribute ScriptWorkRunAttributeV1) bool {
	if !validScriptWorkIDs(attribute.DefinitionID) {
		return false
	}
	if attribute.UnavailableReason != nil {
		return attribute.ValueType == nil && attribute.Value == nil && slices.Contains(scriptWorkV1UnavailableReasonValues, *attribute.UnavailableReason)
	}
	// The value rules are those of a managed script result, within this contract's limits.
	return attribute.ValueType != nil && attribute.Value != nil &&
		validManagedScriptResultAttributeV1(ManagedScriptResultAttributeV1{DefinitionID: attribute.DefinitionID, ValueType: *attribute.ValueType, Value: *attribute.Value}, scriptWorkAttributeBounds)
}

func validScriptWorkStatus(value ScriptWorkStatusV1) bool {
	if value.SchemaVersion != ScriptWorkV1FormatVersion || uint64(len(value.RunnerVersion)) > ScriptWorkV1RunnerVersionBytes || !scriptWorkRunnerVersion.MatchString(value.RunnerVersion) ||
		!slices.Contains(scriptWorkV1TrustStateValues, value.TrustState) || !scriptWorkIntegers(value.IssuedAtFloor, value.DroppedResults) ||
		uint64(len(value.Waiting)) > ScriptWorkV1WaitingEntries || value.LastRefusal != nil && !slices.Contains(scriptWorkV1RefusalValues, *value.LastRefusal) {
		return false
	}
	keyed := value.KeyEpoch != nil
	if value.TrustState == ScriptWorkV1TrustStateReady && !keyed ||
		(value.KeyFingerprint != nil) != keyed || (value.Pinned != nil) != keyed ||
		keyed && (!scriptWorkIntegers(*value.KeyEpoch) || !validScriptWorkDigest(*value.KeyFingerprint)) {
		return false
	}
	seen := make(map[string]bool, len(value.Waiting))
	for _, waiting := range value.Waiting {
		if seen[waiting.EntryID] || !validScriptWorkIDs(waiting.EntryID) || !slices.Contains(scriptWorkV1WaitingReasonValues, waiting.Reason) {
			return false
		}
		seen[waiting.EntryID] = true
	}
	return true
}

func validPolicyRoot(value PolicyRootV1) bool {
	_, err := decodeP256PublicKey(value.PublicKey)
	return err == nil && value.SchemaVersion == ScriptWorkV1FormatVersion && validScriptWorkIDs(value.InstanceID) && scriptWorkIntegers(value.SigningKeyEpoch) && IsCanonicalHTTPSOriginV2(value.Origin)
}

// scriptWorkIntegers applies this record's own bound, not the policy one that
// holds the same number today.
func scriptWorkIntegers(values ...uint64) bool {
	return !slices.ContainsFunc(values, func(value uint64) bool { return value > ScriptWorkV1MaximumInteger })
}
