package brewcommandtelemetry

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
	"unicode/utf8"
)

var ErrInvalidProtocol = errors.New("invalid brew command telemetry")

func validSubcommand(v BrewSubcommandV1) bool {
	switch v {
	case BrewSubcommandV1Analytics, BrewSubcommandV1Autoremove, BrewSubcommandV1Cleanup, BrewSubcommandV1Commands, BrewSubcommandV1Config, BrewSubcommandV1Deps, BrewSubcommandV1Desc, BrewSubcommandV1Doctor, BrewSubcommandV1Fetch, BrewSubcommandV1GistLogs, BrewSubcommandV1Home, BrewSubcommandV1Info, BrewSubcommandV1Install, BrewSubcommandV1Leaves, BrewSubcommandV1Link, BrewSubcommandV1List, BrewSubcommandV1Log, BrewSubcommandV1Migrate, BrewSubcommandV1Missing, BrewSubcommandV1Outdated, BrewSubcommandV1Pin, BrewSubcommandV1Postinstall, BrewSubcommandV1Reinstall, BrewSubcommandV1Search, BrewSubcommandV1Services, BrewSubcommandV1Tap, BrewSubcommandV1TapInfo, BrewSubcommandV1Uninstall, BrewSubcommandV1Unlink, BrewSubcommandV1Unpin, BrewSubcommandV1Untap, BrewSubcommandV1Update, BrewSubcommandV1Upgrade, BrewSubcommandV1Uses, BrewSubcommandV1Other:
		return true
	}
	return false
}
func validShape(v BrewArgumentShapeV1) bool {
	return v == "none" || v == "single-package" || v == "multiple-packages" || v == "flags-only" || v == "mixed"
}
func valid(v TelemetryV1) bool {
	if v.HashRevision != HashRevisionV1 || len(v.Counters) > int(BrewCommandTelemetryV1MaximumCounterRecords) {
		return false
	}
	start, e := time.Parse(time.RFC3339, v.WindowStartedAt)
	if e != nil {
		return false
	}
	end, e := time.Parse(time.RFC3339, v.WindowEndedAt)
	if e != nil {
		return false
	}
	seconds := end.Sub(start).Seconds()
	if seconds < float64(BrewCommandTelemetryV1MinimumWindowSeconds) || seconds > float64(BrewCommandTelemetryV1MaximumWindowSeconds) {
		return false
	}
	for _, c := range v.Counters {
		if !validSubcommand(c.Subcommand) || !validShape(c.ArgumentShape) || c.InvocationCount == 0 {
			return false
		}
		if _, e := time.Parse(time.RFC3339, c.LastRunAt); e != nil {
			return false
		}
	}
	return true
}
func DecodeV1(raw []byte) (TelemetryV1, error) {
	if len(raw) > int(BrewCommandTelemetryV1OuterIngressBytes) || !utf8.Valid(raw) || !validJSONStructure(raw) {
		return TelemetryV1{}, ErrInvalidProtocol
	}
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil || len(fields) != 5 {
		return TelemetryV1{}, ErrInvalidProtocol
	}
	for _, k := range []string{"hashRevision", "windowStartedAt", "windowEndedAt", "truncated", "counters"} {
		if _, ok := fields[k]; !ok {
			return TelemetryV1{}, ErrInvalidProtocol
		}
	}
	var counters []map[string]json.RawMessage
	if json.Unmarshal(fields["counters"], &counters) != nil {
		return TelemetryV1{}, ErrInvalidProtocol
	}
	for _, counter := range counters {
		if len(counter) != 4 {
			return TelemetryV1{}, ErrInvalidProtocol
		}
		for _, key := range []string{"subcommand", "argumentShape", "invocationCount", "lastRunAt"} {
			if _, ok := counter[key]; !ok {
				return TelemetryV1{}, ErrInvalidProtocol
			}
		}
	}
	var v TelemetryV1
	if json.Unmarshal(raw, &v) != nil || !valid(v) {
		return TelemetryV1{}, ErrInvalidProtocol
	}
	return v, nil
}

// validJSONStructure rejects duplicate object members and enforces the frozen
// depth and aggregate-node bounds before encoding/json can erase that evidence.
func validJSONStructure(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := uint64(0)
	if err := walkJSONValue(decoder, 0, &nodes); err != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func walkJSONValue(decoder *json.Decoder, parentDepth uint64, nodes *uint64) error {
	depth := parentDepth + 1
	if depth > BrewCommandTelemetryV1NestingDepth {
		return ErrInvalidProtocol
	}
	*nodes++
	if *nodes > BrewCommandTelemetryV1AggregateJsonNodes {
		return ErrInvalidProtocol
	}
	token, err := decoder.Token()
	if err != nil {
		return ErrInvalidProtocol
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delimiter {
	case '{':
		seen := map[string]struct{}{}
		for decoder.More() {
			keyToken, keyErr := decoder.Token()
			if keyErr != nil {
				return ErrInvalidProtocol
			}
			key, isString := keyToken.(string)
			if !isString {
				return ErrInvalidProtocol
			}
			if _, duplicate := seen[key]; duplicate {
				return ErrInvalidProtocol
			}
			seen[key] = struct{}{}
			if err := walkJSONValue(decoder, depth, nodes); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := walkJSONValue(decoder, depth, nodes); err != nil {
				return err
			}
		}
	default:
		return ErrInvalidProtocol
	}
	if _, err := decoder.Token(); err != nil {
		return ErrInvalidProtocol
	}
	return nil
}
func EncodeV1(v TelemetryV1) ([]byte, error) {
	if !valid(v) {
		return nil, ErrInvalidProtocol
	}
	return json.Marshal(v)
}
