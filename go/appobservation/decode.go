package appobservation

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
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
		sampledAt, ok := receiptSampleTime(fields, PatcherProgressReceiptSchemaIDV1)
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
		sampledAt, ok := receiptSampleTime(fields, PendingAppReceiptSchemaIDV1)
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

func receiptSampleTime(fields object, schemaID string) (uint64, bool) {
	version, versionOK := unsignedInteger(fields["protocolVersion"])
	scopeID, scopeOK := fields["scopeId"].(string)
	if fields["schemaId"] != schemaID || !versionOK || version != AppObservationReceiptsV1FormatVersion ||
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
	patcherReleasePattern   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9.+-]*\z`)
	unsignedIntegerPattern  = regexp.MustCompile(`^(0|[1-9][0-9]*)\z`)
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
	if uint64(len(raw)) > maximumBytes || !utf8.Valid(raw) {
		return nil, ErrInvalidProtocol
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var nodes uint64
	value, err := readJSONValue(decoder, 0, &nodes)
	if err != nil {
		return nil, ErrInvalidProtocol
	}
	if _, err := decoder.Token(); err != io.EOF || hasUnpairedSurrogateEscape(raw) {
		return nil, ErrInvalidProtocol
	}
	return value, nil
}

// Count the root and each JSON value once, excluding object member names.
// The root container is at depth one, matching the authentication transport.
func readJSONValue(decoder *json.Decoder, depth uint64, nodes *uint64) (any, error) {
	(*nodes)++
	if *nodes > deviceauthv2.DeviceAuthenticationV2AggregateJsonNodes {
		return nil, ErrInvalidProtocol
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	switch token {
	case json.Delim('{'):
		if depth >= deviceauthv2.DeviceAuthenticationV2NestingDepth {
			return nil, ErrInvalidProtocol
		}
		fields := object{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if _, duplicate := fields[key]; !ok || duplicate {
				return nil, ErrInvalidProtocol
			}
			value, err := readJSONValue(decoder, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			fields[key] = value
		}
		return fields, closeJSONContainer(decoder, '}')
	case json.Delim('['):
		if depth >= deviceauthv2.DeviceAuthenticationV2NestingDepth {
			return nil, ErrInvalidProtocol
		}
		var items []any
		for decoder.More() {
			value, err := readJSONValue(decoder, depth+1, nodes)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		return items, closeJSONContainer(decoder, ']')
	default:
		if number, ok := token.(json.Number); ok && !unsignedIntegerPattern.MatchString(number.String()) {
			return nil, ErrInvalidProtocol
		}
		return token, nil
	}
}

func closeJSONContainer(decoder *json.Decoder, want json.Delim) error {
	token, err := decoder.Token()
	if err != nil || token != want {
		return ErrInvalidProtocol
	}
	return nil
}

// On a complete JSON document the token reader has validated escape syntax,
// but encoding/json silently replaces unpaired UTF-16 surrogate escapes.
// Walk the original escapes, skipping escaped backslashes and paired units.
func hasUnpairedSurrogateEscape(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) {
			return true
		}
		if raw[i] != 'u' {
			continue
		}
		if i+4 >= len(raw) {
			return true
		}
		unit, _ := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		i += 4
		switch {
		case unit >= 0xd800 && unit <= 0xdbff:
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return true
			}
			low, _ := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 6
		case unit >= 0xdc00 && unit <= 0xdfff:
			return true
		}
	}
	return false
}
