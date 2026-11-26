package protocol

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"time"
	"unicode/utf8"
)

var brewConfigurationTimestampV2 = regexp.MustCompile(brewConfigurationV2TimestampPattern)

// ValidBrewConfigurationV2 checks a typed configuration without changing its settings.
// Integer setting values use json.Number, as in v1.
func ValidBrewConfigurationV2(v BrewConfigurationV2) bool {
	if v.HashRevision != BrewConfigurationV2HashRevision ||
		v.Revision < BrewConfigurationV2MinimumRevision || v.Revision > BrewConfigurationV2MaximumRevision ||
		v.Settings == nil || uint64(len(v.Settings)) > BrewConfigurationV2MaximumSettingRecords ||
		!brewConfigurationTimestampV2.MatchString(v.IssuedAt) {
		return false
	}
	if _, err := time.Parse(time.RFC3339, v.IssuedAt); err != nil {
		return false
	}
	seen := make(map[string]struct{}, len(v.Settings))
	for _, s := range v.Settings {
		if _, duplicate := seen[s.Name]; duplicate || !validBrewConfigurationSettingV2(s) {
			return false
		}
		seen[s.Name] = struct{}{}
	}
	return true
}

func validBrewConfigurationSettingV2(s BrewConfigurationSettingV2) bool {
	if _, boolean := brewConfigurationV2BooleanNames[s.Name]; boolean {
		_, ok := s.Value.(bool)
		return ok
	}
	bounds, known := brewConfigurationV2IntegerBounds[s.Name]
	number, numeric := s.Value.(json.Number)
	if !known || !numeric || (len(number) > 1 && number[0] == '0') {
		return false
	}
	value, err := strconv.ParseUint(string(number), 10, 64)
	return err == nil && value >= bounds[0] && value <= bounds[1]
}

// DecodeBrewConfigurationV2 reads one closed v2 document without falling back to v1.
func DecodeBrewConfigurationV2(raw []byte) (BrewConfigurationV2, error) {
	if uint64(len(raw)) > BrewConfigurationV2OuterIngressBytes || !utf8.Valid(raw) {
		return BrewConfigurationV2{}, ErrInvalidProtocol
	}
	p := jsonPreflight{raw: raw, maximumNodes: int(BrewConfigurationV2AggregateJSONNodes), maximumDepth: int(BrewConfigurationV2NestingDepth)}
	if p.run() != nil {
		return BrewConfigurationV2{}, ErrInvalidProtocol
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object, "hashRevision", "revision", "issuedAt", "settings") {
		return BrewConfigurationV2{}, ErrInvalidProtocol
	}
	// encoding/json accepts null into a uint64 without an error. Require an
	// actual number token; typed decoding then rules out fractions and exponents.
	revision := object["revision"]
	if revision[0] < '0' || revision[0] > '9' {
		return BrewConfigurationV2{}, ErrInvalidProtocol
	}
	var settings []json.RawMessage
	if json.Unmarshal(object["settings"], &settings) != nil || settings == nil || uint64(len(settings)) > BrewConfigurationV2MaximumSettingRecords {
		return BrewConfigurationV2{}, ErrInvalidProtocol
	}
	for _, rawSetting := range settings {
		var setting map[string]json.RawMessage
		if json.Unmarshal(rawSetting, &setting) != nil || !exactRawKeys(setting, "name", "value") {
			return BrewConfigurationV2{}, ErrInvalidProtocol
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v BrewConfigurationV2
	if d.Decode(&v) != nil || !ValidBrewConfigurationV2(v) {
		return BrewConfigurationV2{}, ErrInvalidProtocol
	}
	return v, nil
}

// EncodeBrewConfigurationV2 writes a valid v2 document, not a receipt or canonical digest input.
func EncodeBrewConfigurationV2(v BrewConfigurationV2) ([]byte, error) {
	if !ValidBrewConfigurationV2(v) {
		return nil, ErrInvalidProtocol
	}
	raw, err := json.Marshal(v)
	if err != nil || uint64(len(raw)) > BrewConfigurationV2OuterIngressBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
