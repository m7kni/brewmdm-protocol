package agentdiagnostics

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"slices"
	"unicode/utf8"
)

var ErrInvalidProtocol = errors.New("invalid agent diagnostics protocol")

// ValidLevelV1 reports whether the value is a member of the frozen vocabulary.
// There is no `warn`: BrewMDMEndpointLogLevel has debug, info and error, and a
// level no record can be emitted at would be a value that lies about the system.
func ValidLevelV1(value LevelV1) bool {
	return slices.Contains(levelsOrderedV1, value)
}

// EncodeConfigurationV1 renders a configuration the endpoint will accept. The
// control plane must not be able to emit a document it cannot read back, so
// this validates through exactly the rules DecodeConfigurationV1 applies.
func EncodeConfigurationV1(value ConfigurationV1) ([]byte, error) {
	if !validConfiguration(value) {
		return nil, ErrInvalidProtocol
	}
	raw, err := json.Marshal(value)
	if err != nil || !validTransport(raw) {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

func DecodeConfigurationV1(raw []byte) (ConfigurationV1, error) {
	if !validTransport(raw) {
		return ConfigurationV1{}, ErrInvalidProtocol
	}
	fields, ok := rawObject(raw, []string{
		"schemaId", "protocolVersion", "levels", "issuedAt", "expiresAt",
	})
	if !ok {
		return ConfigurationV1{}, ErrInvalidProtocol
	}
	if _, ok := rawObject(fields["levels"], []string{"daemon", "containment", "rootHelper"}); !ok {
		return ConfigurationV1{}, ErrInvalidProtocol
	}
	var value ConfigurationV1
	if err := json.Unmarshal(raw, &value); err != nil || !validConfiguration(value) {
		return ConfigurationV1{}, ErrInvalidProtocol
	}
	return value, nil
}

// validConfiguration carries the two rules JSON Schema cannot express, because
// they are arithmetic. Both matter: a document with no upper bound on its
// validity is how a Mac someone forgot about stays at debug forever, and the
// endpoint is the authority on expiry precisely so a control plane that goes
// away cannot leave one there.
func validConfiguration(value ConfigurationV1) bool {
	if value.SchemaID != ConfigurationSchemaIDV1 ||
		value.ProtocolVersion != ConfigurationProtocolVersionV1 {
		return false
	}
	if !ValidLevelV1(value.Levels.Daemon) ||
		!ValidLevelV1(value.Levels.Containment) ||
		!ValidLevelV1(value.Levels.RootHelper) {
		return false
	}
	if value.IssuedAt > AgentDiagnosticsV1MaximumSafeInteger ||
		value.ExpiresAt > AgentDiagnosticsV1MaximumSafeInteger {
		return false
	}
	if value.ExpiresAt <= value.IssuedAt {
		return false
	}
	return value.ExpiresAt-value.IssuedAt <= AgentDiagnosticsV1MaximumRaisedLevelSeconds
}

// ExpiredV1 reports whether the configuration has lapsed at the supplied epoch
// second. An expired configuration is not an error: the endpoint applies
// DefaultLevelV1, so the failure mode is always toward the quiet default.
func ExpiredV1(value ConfigurationV1, nowEpochSeconds uint64) bool {
	return nowEpochSeconds >= value.ExpiresAt
}

func rawObject(raw []byte, fields []string) (map[string]json.RawMessage, bool) {
	var value map[string]json.RawMessage
	if err := json.Unmarshal(raw, &value); err != nil || len(value) != len(fields) {
		return nil, false
	}
	for _, field := range fields {
		if _, ok := value[field]; !ok {
			return nil, false
		}
	}
	return value, true
}

func validTransport(raw []byte) bool {
	return uint64(len(raw)) <= AgentDiagnosticsV1OuterIngressBytes &&
		utf8.Valid(raw) &&
		validJSONStructure(raw)
}

// validJSONStructure walks the encoded tree before typed decoding: encoding/json
// otherwise keeps only the last duplicate object member, and its ordinary
// decoder imposes neither the depth nor the node ceiling.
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
	if depth > AgentDiagnosticsV1NestingDepth {
		return ErrInvalidProtocol
	}
	*nodes++
	if *nodes > AgentDiagnosticsV1AggregateJsonNodes {
		return ErrInvalidProtocol
	}
	token, err := decoder.Token()
	if err != nil {
		return ErrInvalidProtocol
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		if number, isNumber := token.(json.Number); isNumber {
			if !validCanonicalUnsignedInteger(number.String()) {
				return ErrInvalidProtocol
			}
		}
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

// validCanonicalUnsignedInteger rejects the fractional, exponent, signed and
// negative-zero spellings of a whole number, which JSON permits and this
// protocol does not.
func validCanonicalUnsignedInteger(text string) bool {
	if text == "" || len(text) > 16 {
		return false
	}
	if text == "0" {
		return true
	}
	if text[0] < '1' || text[0] > '9' {
		return false
	}
	for index := 1; index < len(text); index++ {
		if text[index] < '0' || text[index] > '9' {
			return false
		}
	}
	return true
}
