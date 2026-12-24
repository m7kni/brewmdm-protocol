package agentdiagnostics

import (
	"encoding/json"
	"errors"
	"slices"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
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

// validJSONStructure checks the encoded tree before typed decoding. A canonical
// integer longer than 16 digits is above every bound in this protocol.
func validJSONStructure(raw []byte) bool {
	rules := strictjson.Tokens{
		RejectNull:       true,
		MaximumDepth:     AgentDiagnosticsV1NestingDepth,
		MaximumNodes:     AgentDiagnosticsV1AggregateJsonNodes,
		ScalarsHaveDepth: true,
		Number: func(number json.Number) bool {
			return len(number) <= 16 && strictjson.CanonicalUnsigned(number)
		},
	}
	return rules.Valid(raw)
}
