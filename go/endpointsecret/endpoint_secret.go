package endpointsecret

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

var ErrInvalidProtocol = errors.New("invalid endpoint secret protocol")

var (
	uuidPattern            = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	digestPattern          = regexp.MustCompile(`^[A-Za-z0-9_-]{43}$`)
	environmentNamePattern = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

func DecodeDeliveryV1(raw []byte) (DeliveryV1, error) {
	if !validTransport(raw) || !deliveryShape(raw) {
		return DeliveryV1{}, ErrInvalidProtocol
	}
	var value DeliveryV1
	if json.Unmarshal(raw, &value) != nil || !validDelivery(value) {
		return DeliveryV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func DecodeReceiptV1(raw []byte) (ReceiptV1, error) {
	if !validTransport(raw) || !receiptShape(raw) {
		return ReceiptV1{}, ErrInvalidProtocol
	}
	var value ReceiptV1
	if json.Unmarshal(raw, &value) != nil || !validReceipt(value) {
		return ReceiptV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func validDelivery(value DeliveryV1) bool {
	if value.SchemaID != DeliverySchemaIDV1 || value.ProtocolVersion != 1 ||
		!validCommon(value.OperationID, value.DeliveryAttemptID, value.OfferDigest, value.DeliveryID) ||
		len(value.Bindings) == 0 || len(value.Bindings) > int(EndpointSecretV1DeliverySecretsMaximum) {
		return false
	}
	previous := ""
	for _, binding := range value.Bindings {
		if !uuidPattern.MatchString(binding.SecretID) || !uuidPattern.MatchString(binding.RevisionID) ||
			!validName(binding.EnvironmentVariableName) || binding.EnvironmentVariableName <= previous ||
			binding.WrappedValue == "" || strings.ContainsRune(binding.WrappedValue, 0) ||
			!utf8.ValidString(binding.WrappedValue) || uint64(len(binding.WrappedValue)) > EndpointSecretV1WrappedValueUtf8BytesMaximum {
			return false
		}
		previous = binding.EnvironmentVariableName
	}
	return true
}

func validReceipt(value ReceiptV1) bool {
	if value.SchemaID != ReceiptSchemaIDV1 || value.ProtocolVersion != 1 ||
		!validCommon(value.OperationID, value.DeliveryAttemptID, value.OfferDigest, value.DeliveryID) ||
		value.AcceptedAt > EndpointSecretV1MaximumSafeInteger || len(value.Bindings) == 0 ||
		len(value.Bindings) > int(EndpointSecretV1DeliverySecretsMaximum) {
		return false
	}
	previous := ""
	for _, binding := range value.Bindings {
		if !uuidPattern.MatchString(binding.SecretID) || !uuidPattern.MatchString(binding.RevisionID) ||
			!validName(binding.EnvironmentVariableName) || binding.EnvironmentVariableName <= previous {
			return false
		}
		previous = binding.EnvironmentVariableName
	}
	return true
}

func validCommon(operationID, attemptID, digest, deliveryID string) bool {
	return uuidPattern.MatchString(operationID) && uuidPattern.MatchString(attemptID) &&
		digestPattern.MatchString(digest) && uuidPattern.MatchString(deliveryID)
}

func validName(value string) bool {
	return uint64(len(value)) <= EndpointSecretV1EnvironmentVariableNameAsciiBytesMaximum &&
		environmentNamePattern.MatchString(value)
}

func deliveryShape(raw []byte) bool {
	object, ok := rawObject(raw, "schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "deliveryId", "bindings")
	if !ok {
		return false
	}
	var bindings []json.RawMessage
	if json.Unmarshal(object["bindings"], &bindings) != nil {
		return false
	}
	for _, binding := range bindings {
		if _, ok := rawObject(binding, "secretId", "revisionId", "environmentVariableName", "wrappedValue"); !ok {
			return false
		}
	}
	return true
}

func receiptShape(raw []byte) bool {
	object, ok := rawObject(raw, "schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "deliveryId", "bindings", "acceptedAt")
	if !ok {
		return false
	}
	var bindings []json.RawMessage
	if json.Unmarshal(object["bindings"], &bindings) != nil {
		return false
	}
	for _, binding := range bindings {
		if _, ok := rawObject(binding, "secretId", "revisionId", "environmentVariableName"); !ok {
			return false
		}
	}
	return true
}

func rawObject(raw []byte, fields ...string) (map[string]json.RawMessage, bool) {
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || len(object) != len(fields) {
		return nil, false
	}
	for _, field := range fields {
		if _, ok := object[field]; !ok {
			return nil, false
		}
	}
	return object, true
}

func validTransport(raw []byte) bool {
	if uint64(len(raw)) > EndpointSecretV1OuterIngressBytes || !utf8.Valid(raw) || hasUnpairedSurrogateEscape(raw) {
		return false
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	nodes := uint64(0)
	if walkJSON(decoder, 0, &nodes) != nil {
		return false
	}
	_, err := decoder.Token()
	return err == io.EOF
}

func walkJSON(decoder *json.Decoder, parentDepth uint64, nodes *uint64) error {
	depth := parentDepth + 1
	if depth > EndpointSecretV1NestingDepth {
		return ErrInvalidProtocol
	}
	*nodes++
	if *nodes > EndpointSecretV1AggregateJsonNodes {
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
			keyToken, err := decoder.Token()
			if err != nil {
				return ErrInvalidProtocol
			}
			key, ok := keyToken.(string)
			if !ok {
				return ErrInvalidProtocol
			}
			if _, exists := seen[key]; exists {
				return ErrInvalidProtocol
			}
			seen[key] = struct{}{}
			if walkJSON(decoder, depth, nodes) != nil {
				return ErrInvalidProtocol
			}
		}
	case '[':
		for decoder.More() {
			if walkJSON(decoder, depth, nodes) != nil {
				return ErrInvalidProtocol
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

// hasUnpairedSurrogateEscape reports an escaped UTF-16 surrogate in a string that is not half of a
// high-then-low pair. encoding/json would silently rewrite it to U+FFFD, which utf8.Valid on the raw
// bytes cannot see. A backslash outside a string is invalid JSON and is refused by the walk.
func hasUnpairedSurrogateEscape(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if i >= len(raw) || raw[i] != 'u' {
			continue
		}
		unit, ok := hexUnit(raw, i+1)
		if !ok {
			continue
		}
		i += 4
		switch {
		case unit >= 0xd800 && unit <= 0xdbff:
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return true
			}
			low, ok := hexUnit(raw, i+3)
			if !ok || low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 6
		case unit >= 0xdc00 && unit <= 0xdfff:
			return true
		}
	}
	return false
}

func hexUnit(raw []byte, start int) (uint16, bool) {
	if start+4 > len(raw) {
		return 0, false
	}
	var unit uint16
	for _, b := range raw[start : start+4] {
		var digit byte
		switch {
		case b >= '0' && b <= '9':
			digit = b - '0'
		case b >= 'a' && b <= 'f':
			digit = b - 'a' + 10
		case b >= 'A' && b <= 'F':
			digit = b - 'A' + 10
		default:
			return 0, false
		}
		unit = unit<<4 | uint16(digit)
	}
	return unit, true
}
