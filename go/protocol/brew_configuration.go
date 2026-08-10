package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"time"
	"unicode/utf8"
)

func ValidBrewConfigurationV1(v BrewConfigurationV1) bool {
	if v.HashRevision != BrewConfigurationV1HashRevision || v.IssuedAt == "" || uint64(len(v.Settings)) > BrewConfigurationV1MaximumSettingRecords {
		return false
	}
	if _, e := time.Parse(time.RFC3339, v.IssuedAt); e != nil {
		return false
	}
	names := map[string]bool{}
	for _, s := range v.Settings {
		if names[s.Name] || !validBrewConfigurationSetting(s) {
			return false
		}
		names[s.Name] = true
	}
	return true
}
func validBrewConfigurationSetting(s BrewConfigurationSettingV1) bool {
	switch s.Name {
	case "HOMEBREW_NO_ANALYTICS", "HOMEBREW_NO_AUTO_UPDATE", "HOMEBREW_NO_INSTALL_CLEANUP", "HOMEBREW_NO_INSTALL_UPGRADE", "HOMEBREW_NO_ENV_HINTS", "HOMEBREW_DISPLAY_INSTALL_TIMES", "HOMEBREW_VERBOSE", "HOMEBREW_BAT", "HOMEBREW_NO_COLOR", "HOMEBREW_NO_EMOJI":
		_, ok := s.Value.(bool)
		return ok
	case "HOMEBREW_AUTO_UPDATE_SECS":
		return boundedInteger(s.Value, 60, 604800)
	case "HOMEBREW_CLEANUP_MAX_AGE_DAYS":
		return boundedInteger(s.Value, 0, 365)
	case "HOMEBREW_DOWNLOAD_CONCURRENCY":
		return boundedInteger(s.Value, 1, 16)
	}
	return false
}
func boundedInteger(v any, min, max uint64) bool {
	n, ok := v.(json.Number)
	if !ok {
		return false
	}
	i, err := n.Int64()
	return err == nil && i >= int64(min) && i <= int64(max)
}
func DecodeBrewConfigurationV1(raw []byte) (BrewConfigurationV1, error) {
	if uint64(len(raw)) > BrewConfigurationV1OuterIngressBytes || !utf8.Valid(raw) {
		return BrewConfigurationV1{}, ErrInvalidProtocol
	}
	p := jsonPreflight{raw: raw, maximumNodes: int(BrewConfigurationV1AggregateJSONNodes), maximumDepth: int(BrewConfigurationV1NestingDepth)}
	if p.run() != nil {
		return BrewConfigurationV1{}, ErrInvalidProtocol
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object, "hashRevision", "revision", "issuedAt", "settings") {
		return BrewConfigurationV1{}, ErrInvalidProtocol
	}
	var settings []json.RawMessage
	if json.Unmarshal(object["settings"], &settings) != nil || uint64(len(settings)) > BrewConfigurationV1MaximumSettingRecords {
		return BrewConfigurationV1{}, ErrInvalidProtocol
	}
	for _, rawSetting := range settings {
		var setting map[string]json.RawMessage
		if json.Unmarshal(rawSetting, &setting) != nil || !exactRawKeys(setting, "name", "value") {
			return BrewConfigurationV1{}, ErrInvalidProtocol
		}
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.UseNumber()
	var v BrewConfigurationV1
	if d.Decode(&v) != nil {
		return BrewConfigurationV1{}, ErrInvalidProtocol
	}
	var extra any
	if !errors.Is(d.Decode(&extra), io.EOF) || !ValidBrewConfigurationV1(v) {
		return BrewConfigurationV1{}, ErrInvalidProtocol
	}
	return v, nil
}
func EncodeBrewConfigurationV1(v BrewConfigurationV1) ([]byte, error) {
	if !ValidBrewConfigurationV1(v) {
		return nil, ErrInvalidProtocol
	}
	raw, err := json.Marshal(v)
	if err != nil || uint64(len(raw)) > BrewConfigurationV1OuterIngressBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
