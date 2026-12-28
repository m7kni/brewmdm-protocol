package protocol

import (
	"encoding/json"
	"regexp"
	"time"
)

var (
	ubuntuPackageNameV5  = regexp.MustCompile("^[a-z0-9][a-z0-9+.-]+$")
	ubuntuArchitectureV5 = regexp.MustCompile("^[a-z0-9-]+$")
	ubuntuVersionV5      = regexp.MustCompile("^[A-Za-z0-9.+:~-]+$")
)

// DecodeDeviceFactsV5 reads Ubuntu facts and a security update assessment from the
// original JSON bytes. Freshness here is relative to collection, not the reader's clock.
func DecodeDeviceFactsV5(raw []byte) (DeviceFactsV5, error) {
	type wire DeviceFactsV5
	var decoded wire
	if decodeDeviceFactsV5JSON(raw, &decoded) != nil || decoded.HashRevision != "brewmdm.device-facts/v5" ||
		!exactObject(raw, append(deviceFactsV3RequiredMembers(), "ubuntuSecurityUpdates")...) {
		return DeviceFactsV5{}, ErrInvalidDeviceInventory
	}
	collected, ok := utcSecondV5(decoded.CollectedAt)
	os := decoded.OperatingSystem
	if !ok || os.DistributionID == nil || *os.DistributionID != "ubuntu" || os.Version == nil || *os.Version != "24.04" ||
		!validLinuxDeviceFactsBody(raw, decoded.LinuxDeviceFactsV3, collected) ||
		!decoded.UbuntuSecurityUpdates.valid(rawField(raw, "ubuntuSecurityUpdates"), collected) {
		return DeviceFactsV5{}, ErrInvalidDeviceInventory
	}
	return DeviceFactsV5(decoded), nil
}

func decodeDeviceFactsV5JSON(raw []byte, out any) error {
	return strictInventoryDecode(raw, DeviceFactsV5OuterIngressBytes, DeviceFactsV5NestingDepth, DeviceFactsV5AggregateJsonNodes, out)
}

func utcSecondV5(value string) (time.Time, bool) {
	if len(value) != len("2006-01-02T15:04:05Z") {
		return time.Time{}, false
	}
	parsed, ok := inventoryTimestamp(value)
	return parsed, ok && parsed.Year() > 0
}

func (v UbuntuSecurityUpdatesV5) valid(raw json.RawMessage, collected time.Time) bool {
	switch v.State {
	case "stale", "unavailable":
		// On the wire, even a null optional member makes these states ambiguous.
		return exactObject(raw, "state")
	case "complete":
		if !exactObject(raw, "state", "observedAt", "indexExpiresAt", "updates") ||
			v.ObservedAt == nil || v.IndexExpiresAt == nil || v.Updates == nil ||
			uint64(len(*v.Updates)) > DeviceFactsV5MaximumUpdates {
			return false
		}
	default:
		return false
	}
	observed, ok := utcSecondV5(*v.ObservedAt)
	if !ok || observed.After(collected) || collected.Sub(observed) > time.Duration(DeviceFactsV5MaximumAssessmentAgeSeconds)*time.Second {
		return false
	}
	expiry, ok := utcSecondV5(*v.IndexExpiresAt)
	if !ok || !expiry.After(collected) || expiry.Sub(observed) > time.Duration(DeviceFactsV5MaximumIndexLifetimeSeconds)*time.Second {
		return false
	}
	if !exactObjectArray(rawField(raw, "updates"), "name", "architecture", "installed", "candidate", "eligibility") {
		return false
	}
	seen := make(map[[2]string]bool, len(*v.Updates))
	for _, row := range *v.Updates {
		key := [2]string{row.Name, row.Architecture}
		if seen[key] || !row.valid() {
			return false
		}
		seen[key] = true
	}
	return true
}

func (v UbuntuPackageUpdateV5) valid() bool {
	return uint64(len(v.Name)) <= DeviceFactsV5PackageNameUtf8Bytes && ubuntuPackageNameV5.MatchString(v.Name) &&
		uint64(len(v.Architecture)) <= DeviceFactsV5PackageArchitectureUtf8Bytes && ubuntuArchitectureV5.MatchString(v.Architecture) &&
		uint64(len(v.Installed)) <= DeviceFactsV5PackageVersionUtf8Bytes && ubuntuVersionV5.MatchString(v.Installed) &&
		uint64(len(v.Candidate)) <= DeviceFactsV5PackageVersionUtf8Bytes && ubuntuVersionV5.MatchString(v.Candidate) &&
		v.Installed != v.Candidate && (v.Eligibility == "eligible" || v.Eligibility == "held" || v.Eligibility == "blocked")
}

// MarshalJSON refuses to write an observation the strict reader would reject.
func (v DeviceFactsV5) MarshalJSON() ([]byte, error) {
	type wire DeviceFactsV5
	raw, err := json.Marshal(wire(v))
	if err != nil {
		return nil, ErrInvalidDeviceInventory
	}
	if _, err := DecodeDeviceFactsV5(raw); err != nil {
		return nil, err
	}
	return raw, nil
}

// UnmarshalJSON applies the strict decoder.
func (v *DeviceFactsV5) UnmarshalJSON(raw []byte) error {
	decoded, err := DecodeDeviceFactsV5(raw)
	if err != nil {
		return err
	}
	*v = decoded
	return nil
}
