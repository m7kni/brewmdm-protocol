package runtimesurfacestatus

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"strconv"
	"unicode/utf8"
)

var ErrInvalidProtocol = errors.New("invalid runtime surface status protocol")

// DecodeStatusV1 validates the original JSON token stream before typed decoding.
// The preflight is necessary because encoding/json otherwise keeps only the last
// value for a duplicate member and accepts non-canonical number spellings.
func DecodeStatusV1(raw []byte) (StatusV1, error) {
	if uint64(len(raw)) > RuntimeSurfaceStatusMaximumDocumentBytesV1 || !utf8.Valid(raw) {
		return StatusV1{}, ErrInvalidProtocol
	}
	if !validJSONDocument(raw) {
		return StatusV1{}, ErrInvalidProtocol
	}
	var object map[string]json.RawMessage
	if err := json.Unmarshal(raw, &object); err != nil || !exactKeys(object,
		"schemaId", "protocolVersion", "state", "reportedAtUnixMilliseconds") {
		return StatusV1{}, ErrInvalidProtocol
	}
	var value StatusV1
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&value); err != nil {
		return StatusV1{}, ErrInvalidProtocol
	}
	if value.SchemaID != RuntimeSurfaceStatusSchemaIDV1 ||
		value.ProtocolVersion != RuntimeSurfaceStatusV1ProtocolVersion ||
		(value.State != StateV1StartupRetrying && value.State != StateV1SurfacesReady) ||
		value.ReportedAtUnixMilliseconds > RuntimeSurfaceStatusMaximumUnixMillisecondsV1 {
		return StatusV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func exactKeys(value map[string]json.RawMessage, expected ...string) bool {
	if len(value) != len(expected) {
		return false
	}
	for _, key := range expected {
		if _, ok := value[key]; !ok {
			return false
		}
	}
	return true
}

func validJSONDocument(raw []byte) bool {
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := walkJSONValue(decoder); err != nil {
		return false
	}
	_, err := decoder.Token()
	return errors.Is(err, io.EOF)
}

func walkJSONValue(decoder *json.Decoder) error {
	token, err := decoder.Token()
	if err != nil {
		return ErrInvalidProtocol
	}
	delimiter, ok := token.(json.Delim)
	if !ok {
		if number, ok := token.(json.Number); ok && !validCanonicalUnsignedInteger(number.String()) {
			return ErrInvalidProtocol
		}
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
			if _, duplicate := seen[key]; duplicate {
				return ErrInvalidProtocol
			}
			seen[key] = struct{}{}
			if err := walkJSONValue(decoder); err != nil {
				return err
			}
		}
	case '[':
		for decoder.More() {
			if err := walkJSONValue(decoder); err != nil {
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

func validCanonicalUnsignedInteger(value string) bool {
	if value == "0" {
		return true
	}
	if value == "" || value[0] < '1' || value[0] > '9' {
		return false
	}
	for index := 1; index < len(value); index++ {
		if value[index] < '0' || value[index] > '9' {
			return false
		}
	}
	_, err := strconv.ParseUint(value, 10, 64)
	return err == nil
}
