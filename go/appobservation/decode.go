package appobservation

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
)

// ErrInvalidProtocol indicates that the bytes are not valid for the selected receipt family.
var ErrInvalidProtocol = errors.New("invalid app observation receipt")

// DecodePatcherProgressReceiptV1 validates an entire patcher progress receipt.
// It does not authorise its scope or establish an installed version.
func DecodePatcherProgressReceiptV1(raw []byte) (PatcherProgressReceiptV1, error) {
	return decodeReceipt[PatcherProgressReceiptV1](raw, func(fields object) bool {
		if !exactKeys(fields, "schemaId", "protocolVersion", "scopeId", "bundleIdentifier", "sampledAt", "expectedPatcherRelease", "evidence") ||
			!boundedText(fields["expectedPatcherRelease"], AppObservationReceiptsV1PatcherReleaseAsciiBytes, patcherReleasePattern) {
			return false
		}
		sampledAt, ok := receiptSampleTime(fields, PatcherProgressReceiptSchemaIDV1, AppObservationReceiptsV1FormatVersion)
		return ok && validEvidence(fields["evidence"], sampledAt, "stage", validStage, false)
	})
}

// DecodePatcherProgressReceiptV2 validates an entire patcher progress receipt that also carries the
// signing team of the installed app. The team is an observation, not proof that it is the right one.
func DecodePatcherProgressReceiptV2(raw []byte) (PatcherProgressReceiptV2, error) {
	return decodeReceipt[PatcherProgressReceiptV2](raw, func(fields object) bool {
		if !exactKeys(fields, "schemaId", "protocolVersion", "scopeId", "bundleIdentifier", "sampledAt", "expectedPatcherRelease", "evidence", "installedSignature") ||
			!boundedText(fields["expectedPatcherRelease"], AppObservationReceiptsV1PatcherReleaseAsciiBytes, patcherReleasePattern) ||
			!validInstalledSignature(fields["installedSignature"]) {
			return false
		}
		sampledAt, ok := receiptSampleTime(fields, PatcherProgressReceiptSchemaIDV2, PatcherProgressReceiptV2ProtocolVersion)
		return ok && validEvidence(fields["evidence"], sampledAt, "stage", validStage, false)
	})
}

// DecodePendingAppReceiptV1 validates an entire pending-app process receipt.
// It does not authorise its scope or establish that the app is still running or closed.
func DecodePendingAppReceiptV1(raw []byte) (PendingAppReceiptV1, error) {
	return decodeReceipt[PendingAppReceiptV1](raw, func(fields object) bool {
		if !exactKeys(fields, "schemaId", "protocolVersion", "scopeId", "bundleIdentifier", "sampledAt", "evidence") {
			return false
		}
		sampledAt, ok := receiptSampleTime(fields, PendingAppReceiptSchemaIDV1, AppObservationReceiptsV1FormatVersion)
		return ok && validEvidence(fields["evidence"], sampledAt, "runningState", validRunningState, true)
	})
}

type object = map[string]any

func decodeReceipt[T any](raw []byte, valid func(object) bool) (T, error) {
	var zero T
	value, err := preflightJSON(raw, deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes)
	fields, ok := value.(object)
	if err != nil || !ok || !valid(fields) {
		return zero, ErrInvalidProtocol
	}
	// Exact keys and wire values have already been checked. In particular,
	// absent optional members stay absent and present zero times stay present.
	var receipt T
	if err := json.Unmarshal(raw, &receipt); err != nil {
		return zero, ErrInvalidProtocol
	}
	return receipt, nil
}

func receiptSampleTime(fields object, schemaID string, protocolVersion uint64) (uint64, bool) {
	version, versionOK := unsignedInteger(fields["protocolVersion"])
	scopeID, scopeOK := fields["scopeId"].(string)
	if fields["schemaId"] != schemaID || !versionOK || version != protocolVersion ||
		!scopeOK || scopeID == "00000000-0000-0000-0000-000000000000" || !scopeIDPattern.MatchString(scopeID) ||
		!boundedText(fields["bundleIdentifier"], AppObservationReceiptsV1BundleIdentifierUtf8Bytes, bundleIdentifierPattern) {
		return 0, false
	}
	return unixSeconds(fields["sampledAt"])
}

func validEvidence(value any, sampledAt uint64, factKey string, validFact func(any) bool, sameSample bool) bool {
	fields, ok := value.(object)
	if !ok {
		return false
	}
	result, _ := fields["result"].(string)
	switch AppObservationResultV1(result) {
	case AppObservationResultV1Unknown:
		return exactKeys(fields, "result")
	case AppObservationResultV1Stale:
		observedAt, ok := unixSeconds(fields["observedAt"])
		return exactKeys(fields, "result", "observedAt") && ok && observedAt <= sampledAt
	case AppObservationResultV1Observed:
		observedAt, ok := unixSeconds(fields["observedAt"])
		return exactKeys(fields, "result", "observedAt", factKey) && ok && observedAt <= sampledAt &&
			(!sameSample || observedAt == sampledAt) && validFact(fields[factKey])
	default:
		return false
	}
}

func validInstalledSignature(value any) bool {
	fields, ok := value.(object)
	if !ok {
		return false
	}
	result, _ := fields["result"].(string)
	switch InstalledSignatureResultV2(result) {
	case InstalledSignatureResultV2Signed:
		team, _ := fields["teamIdentifier"].(string)
		return exactKeys(fields, "result", "teamIdentifier") &&
			len(team) == AppObservationReceiptsV1TeamIdentifierAsciiBytes && teamIdentifierPattern.MatchString(team)
	case InstalledSignatureResultV2Unsigned, InstalledSignatureResultV2Unreadable:
		return exactKeys(fields, "result")
	default:
		return false
	}
}

func validStage(value any) bool {
	stage, _ := value.(string)
	switch PatcherProgressStageV1(stage) {
	case PatcherProgressStageV1Detected, PatcherProgressStageV1Staged, PatcherProgressStageV1Deferred,
		PatcherProgressStageV1Attempted, PatcherProgressStageV1Failed:
		return true
	default:
		return false
	}
}

func validRunningState(value any) bool {
	state, _ := value.(string)
	return PendingAppRunningStateV1(state) == PendingAppRunningStateV1Running ||
		PendingAppRunningStateV1(state) == PendingAppRunningStateV1NotRunning
}

func exactKeys(fields object, keys ...string) bool {
	if len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := fields[key]; !ok {
			return false
		}
	}
	return true
}

var (
	scopeIDPattern          = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z`)
	bundleIdentifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.-]*\z`)
	teamIdentifierPattern   = regexp.MustCompile(`^[A-Z0-9]+\z`)
	patcherReleasePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]*\z`)
)

func boundedText(value any, maximum int, pattern *regexp.Regexp) bool {
	text, ok := value.(string)
	return ok && len(text) <= maximum && pattern.MatchString(text)
}

func unsignedInteger(value any) (uint64, bool) {
	number, ok := value.(json.Number) // Preflight has checked its spelling.
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseUint(number.String(), 10, 64)
	return parsed, err == nil
}

func unixSeconds(value any) (uint64, bool) {
	seconds, ok := unsignedInteger(value)
	return seconds, ok && seconds <= deviceauthv2.DeviceAuthenticationV2MaximumUnixSeconds
}

func preflightJSON(raw []byte, maximumBytes uint64) (any, error) {
	if uint64(len(raw)) > maximumBytes || !utf8.Valid(raw) || strictjson.HasUnpairedSurrogateEscape(raw) {
		return nil, ErrInvalidProtocol
	}
	rules := strictjson.Tokens{
		MaximumDepth: deviceauthv2.DeviceAuthenticationV2NestingDepth,
		MaximumNodes: deviceauthv2.DeviceAuthenticationV2AggregateJsonNodes,
		Number:       strictjson.CanonicalUnsigned,
	}
	value, ok := rules.Decode(raw)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	return value, nil
}
