package protocol

import (
	"encoding/json"
	"regexp"
)

var commandLineToolsVersionV4 = regexp.MustCompile(`\A[0-9]+(\.[0-9]+)*\z`)

// DecodeDeviceFactsV4 reads a strict macOS observation from the original JSON bytes.
// A malformed or different revision never falls back to another device facts reader.
func DecodeDeviceFactsV4(raw []byte) (DeviceFactsV4, error) {
	type wire DeviceFactsV4 // Avoid recursively calling UnmarshalJSON.
	var decoded wire
	if strictInventoryDecode(raw, DeviceFactsV1OuterIngressBytes, DeviceFactsV1NestingDepth, DeviceFactsV1AggregateJsonNodes, &decoded) != nil ||
		decoded.HashRevision != "brewmdm.device-facts/v4" || decoded.Platform != DeviceFactsPlatformV4MacOS {
		return DeviceFactsV4{}, ErrInvalidDeviceInventory
	}
	body := MacOSDeviceFactsV3{
		CollectedAt: decoded.CollectedAt, OperatingSystem: decoded.OperatingSystem,
		Hardware: decoded.Hardware, Runtime: decoded.Runtime, Security: decoded.Security,
		ConfigurationProfiles: decoded.ConfigurationProfiles, HomebrewPrefixObservations: decoded.HomebrewPrefixObservations,
	}
	if !validMacOSDeviceFactsBody(raw, body, append(deviceFactsV3RequiredMembers(), "commandLineTools")) ||
		!exactObject(rawField(raw, "commandLineTools"), "state", "version", "path") ||
		!decoded.CommandLineTools.valid() {
		return DeviceFactsV4{}, ErrInvalidDeviceInventory
	}
	return DeviceFactsV4(decoded), nil
}

func (v CommandLineToolsV4) valid() bool {
	switch v.State {
	case CommandLineToolsStateV4Installed:
		return v.Path != nil && *v.Path == CommandLineToolsPathV4 &&
			(v.Version == nil || (textBound(v.Version, DeviceFactsV4CommandLineToolsVersionUtf8Bytes) && commandLineToolsVersionV4.MatchString(*v.Version)))
	case CommandLineToolsStateV4NotInstalled, CommandLineToolsStateV4Incomplete, CommandLineToolsStateV4Undetermined:
		return v.Path == nil && v.Version == nil
	default:
		return false
	}
}

// MarshalJSON writes a complete, valid observation, including explicit CLT nulls.
func (v DeviceFactsV4) MarshalJSON() ([]byte, error) {
	type wire DeviceFactsV4
	raw, err := json.Marshal(wire(v))
	if err != nil {
		return nil, ErrInvalidDeviceInventory
	}
	if _, err := DecodeDeviceFactsV4(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// UnmarshalJSON applies the strict decoder.
func (v *DeviceFactsV4) UnmarshalJSON(raw []byte) error {
	decoded, err := DecodeDeviceFactsV4(raw)
	if err != nil {
		return err
	}
	*v = decoded
	return nil
}
