package runtimesurfacestatus

import (
	"bytes"
	"encoding/json"
	"errors"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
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
	rules := strictjson.Tokens{
		RejectNull:   true,
		MaximumDepth: strictjson.Unlimited,
		MaximumNodes: strictjson.Unlimited,
		Number: func(number json.Number) bool {
			_, ok := strictjson.CanonicalUint64(number)
			return ok
		},
	}
	return rules.Valid(raw)
}
