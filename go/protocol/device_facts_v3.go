package protocol

import (
	"encoding/json"
	"regexp"
	"time"
)

var linuxDistributionIDV1 = regexp.MustCompile(`^[a-z0-9._-]+$`)

// DeviceFactsV3 is the platform-keyed device facts union. Exactly one branch is set, so a member of
// one platform cannot be expressed on a record of the other.
type DeviceFactsV3 struct {
	MacOS *MacOSDeviceFactsV3
	Linux *LinuxDeviceFactsV3
}

// Platform returns the platform of the set branch, or an empty value when no single branch is set.
func (v DeviceFactsV3) Platform() DeviceFactsPlatformV3 {
	switch {
	case v.MacOS != nil && v.Linux == nil:
		return DeviceFactsPlatformV3MacOS
	case v.Linux != nil && v.MacOS == nil:
		return DeviceFactsPlatformV3Linux
	default:
		return ""
	}
}

// MarshalJSON writes the set branch and refuses a record the strict decoder would refuse.
func (v DeviceFactsV3) MarshalJSON() ([]byte, error) {
	var branch any
	switch v.Platform() {
	case DeviceFactsPlatformV3MacOS:
		branch = v.MacOS
	case DeviceFactsPlatformV3Linux:
		branch = v.Linux
	default:
		return nil, ErrInvalidDeviceInventory
	}
	raw, err := json.Marshal(branch)
	if err != nil {
		return nil, ErrInvalidDeviceInventory
	}
	decoded, err := DecodeDeviceFactsV3(raw)
	if err != nil || decoded.Platform() != v.Platform() {
		return nil, ErrInvalidDeviceInventory
	}
	return raw, nil
}

// UnmarshalJSON applies the strict decoder.
func (v *DeviceFactsV3) UnmarshalJSON(raw []byte) error {
	decoded, err := DecodeDeviceFactsV3(raw)
	if err != nil {
		return err
	}
	*v = decoded
	return nil
}

// DecodeDeviceFactsV3 reads the platform discriminator first and then decodes only that branch. An
// unknown platform is refused; there is no default branch.
func DecodeDeviceFactsV3(raw []byte) (DeviceFactsV3, error) {
	var members map[string]json.RawMessage
	if decodeDeviceFactsV3JSON(raw, &members) != nil {
		return DeviceFactsV3{}, ErrInvalidDeviceInventory
	}
	var platform DeviceFactsPlatformV3
	if json.Unmarshal(members["platform"], &platform) != nil {
		return DeviceFactsV3{}, ErrInvalidDeviceInventory
	}
	switch platform {
	case DeviceFactsPlatformV3MacOS:
		facts, err := decodeMacOSDeviceFactsV3(raw)
		if err != nil {
			return DeviceFactsV3{}, err
		}
		return DeviceFactsV3{MacOS: &facts}, nil
	case DeviceFactsPlatformV3Linux:
		facts, err := decodeLinuxDeviceFactsV3(raw)
		if err != nil {
			return DeviceFactsV3{}, err
		}
		return DeviceFactsV3{Linux: &facts}, nil
	default:
		return DeviceFactsV3{}, ErrInvalidDeviceInventory
	}
}

func decodeDeviceFactsV3JSON(raw []byte, out any) error {
	return strictInventoryDecode(raw, DeviceFactsV1OuterIngressBytes, DeviceFactsV1NestingDepth, DeviceFactsV1AggregateJsonNodes, out)
}

func deviceFactsV3RequiredMembers() []string {
	return []string{"hashRevision", "platform", "collectedAt", "operatingSystem", "hardware", "runtime", "security"}
}

func decodeMacOSDeviceFactsV3(raw []byte) (MacOSDeviceFactsV3, error) {
	var v MacOSDeviceFactsV3
	if decodeDeviceFactsV3JSON(raw, &v) != nil ||
		v.HashRevision != "brewmdm.device-facts/v3" || v.Platform != DeviceFactsPlatformV3MacOS ||
		!validMacOSDeviceFactsBody(raw, v, deviceFactsV3RequiredMembers()) {
		return v, ErrInvalidDeviceInventory
	}
	return v, nil
}

// The Mac facts revisions share their inherited members, but not the discriminator or exact root keys.
func validMacOSDeviceFactsBody(raw []byte, v MacOSDeviceFactsV3, requiredMembers []string) bool {
	security := rawField(raw, "security")
	if !exactObjectOptional(raw, requiredMembers, []string{"configurationProfiles", "homebrewPrefixObservations"}) ||
		!exactObject(rawField(raw, "operatingSystem"), "name", "version", "build") ||
		!exactObjectOptional(security, []string{"systemIntegrityProtectionEnabled", "fileVaultEnabled", "gatekeeperEnabled", "firewallEnabled", "secureBoot", "xprotectVersion"}, []string{"daemonPrivacyGrants"}) {
		return false
	}
	if g := v.Security.DaemonPrivacyGrants; g != nil {
		if !exactObject(rawField(security, "daemonPrivacyGrants"), "fullDiskAccess", "appManagement") || !grantState(g.FullDiskAccess) || !grantState(g.AppManagement) {
			return false
		}
	}
	if p := v.HomebrewPrefixObservations; p != nil {
		if !exactObject(rawField(raw, "homebrewPrefixObservations"), "optHomebrew", "usrLocal") || !prefixObservationState(p.OptHomebrew) || !prefixObservationState(p.UsrLocal) {
			return false
		}
	}
	collected, ok := inventoryTimestamp(v.CollectedAt)
	if !ok ||
		v.OperatingSystem.Name != "macOS" ||
		v.OperatingSystem.Version == "" || uint64(len(v.OperatingSystem.Version)) > DeviceFactsV1OsVersionUtf8Bytes ||
		v.OperatingSystem.Build == "" || uint64(len(v.OperatingSystem.Build)) > DeviceFactsV1OsBuildUtf8Bytes ||
		!validDeviceHardwareV3(rawField(raw, "hardware"), v.Hardware) ||
		!validDeviceRuntimeV3(rawField(raw, "runtime"), v.Runtime, collected) ||
		!textBound(v.Security.XprotectVersion, DeviceFactsV1XprotectVersionUtf8Bytes) {
		return false
	}
	if s := v.Security.SecureBoot; s != nil && *s != "full" && *s != "medium" && *s != "none" {
		return false
	}
	return validConfigurationProfiles(rawField(raw, "configurationProfiles"), v.ConfigurationProfiles, collected)
}

func decodeLinuxDeviceFactsV3(raw []byte) (LinuxDeviceFactsV3, error) {
	var v LinuxDeviceFactsV3
	if decodeDeviceFactsV3JSON(raw, &v) != nil || v.HashRevision != "brewmdm.device-facts/v3" ||
		!exactObject(raw, deviceFactsV3RequiredMembers()...) {
		return v, ErrInvalidDeviceInventory
	}
	collected, ok := inventoryTimestamp(v.CollectedAt)
	if !ok || !validLinuxDeviceFactsBody(raw, v, collected) {
		return v, ErrInvalidDeviceInventory
	}
	return v, nil
}

// Each Linux revision checks its own discriminator, root members and collection time.
func validLinuxDeviceFactsBody(raw []byte, v LinuxDeviceFactsV3, collected time.Time) bool {
	if v.Platform != DeviceFactsPlatformV3Linux ||
		!exactObject(rawField(raw, "operatingSystem"), "name", "distributionId", "version", "kernelRelease") ||
		!exactObject(rawField(raw, "security"), "uefiSecureBoot", "kernelLockdown", "selinux", "appArmor", "rootVolumeEncryption") ||
		v.OperatingSystem.Name != "Linux" ||
		!textBound(v.OperatingSystem.DistributionID, DeviceFactsV3DistributionIdUtf8Bytes) ||
		(v.OperatingSystem.DistributionID != nil && !linuxDistributionIDV1.MatchString(*v.OperatingSystem.DistributionID)) ||
		!textBound(v.OperatingSystem.Version, DeviceFactsV1OsVersionUtf8Bytes) ||
		v.OperatingSystem.KernelRelease == "" || uint64(len(v.OperatingSystem.KernelRelease)) > DeviceFactsV3KernelReleaseUtf8Bytes ||
		!validDeviceHardwareV3(rawField(raw, "hardware"), v.Hardware) ||
		v.Hardware.MarketingName != nil || v.Hardware.SerialNumber != nil ||
		!validDeviceRuntimeV3(rawField(raw, "runtime"), v.Runtime, collected) ||
		!validLinuxSecurityV1(v.Security) {
		return false
	}
	return true
}

func validDeviceHardwareV3(raw json.RawMessage, h DeviceHardwareV1) bool {
	if !exactObject(raw, "modelIdentifier", "marketingName", "architecture", "chip", "physicalMemoryBytes", "storageCapacityBytes", "storageFreeBytes", "serialNumber") ||
		!textBound(h.ModelIdentifier, DeviceFactsV1ModelIdentifierUtf8Bytes) ||
		!textBound(h.MarketingName, DeviceFactsV1MarketingNameUtf8Bytes) ||
		!textBound(h.Chip, DeviceFactsV1ChipUtf8Bytes) ||
		!textBound(h.SerialNumber, DeviceFactsV1SerialNumberUtf8Bytes) ||
		(h.Architecture != "arm64" && h.Architecture != "x86_64") {
		return false
	}
	for _, n := range []*uint64{h.PhysicalMemoryBytes, h.StorageCapacityBytes, h.StorageFreeBytes} {
		if n != nil && *n > DeviceFactsV1MaximumByteQuantity {
			return false
		}
	}
	return h.StorageFreeBytes == nil || h.StorageCapacityBytes == nil || *h.StorageFreeBytes <= *h.StorageCapacityBytes
}

func validDeviceRuntimeV3(raw json.RawMessage, r DeviceRuntimeV1, collected time.Time) bool {
	if !exactObject(raw, "uptimeSeconds", "lastBootAt", "locale", "timeZone") ||
		!textBound(r.Locale, DeviceFactsV1LocaleUtf8Bytes) ||
		!textBound(r.TimeZone, DeviceFactsV1TimeZoneUtf8Bytes) ||
		(r.UptimeSeconds != nil && *r.UptimeSeconds > DeviceFactsV1MaximumUptimeSeconds) {
		return false
	}
	if r.LastBootAt == nil {
		return true
	}
	boot, ok := inventoryTimestamp(*r.LastBootAt)
	return ok && !boot.After(collected)
}

func validLinuxSecurityV1(s LinuxSecurityV1) bool {
	switch s.UefiSecureBoot {
	case LinuxUefiSecureBootStateV1Enabled, LinuxUefiSecureBootStateV1Disabled, LinuxUefiSecureBootStateV1NotUefi, LinuxUefiSecureBootStateV1Unknown:
	default:
		return false
	}
	switch s.KernelLockdown {
	case LinuxKernelLockdownStateV1None, LinuxKernelLockdownStateV1Integrity, LinuxKernelLockdownStateV1Confidentiality, LinuxKernelLockdownStateV1Unknown:
	default:
		return false
	}
	switch s.Selinux {
	case LinuxSelinuxStateV1Enforcing, LinuxSelinuxStateV1Permissive, LinuxSelinuxStateV1NotActive, LinuxSelinuxStateV1Unknown:
	default:
		return false
	}
	switch s.AppArmor {
	case LinuxAppArmorStateV1Enabled, LinuxAppArmorStateV1NotActive, LinuxAppArmorStateV1Unknown:
	default:
		return false
	}
	switch s.RootVolumeEncryption {
	case LinuxRootVolumeEncryptionStateV1DmCrypt, LinuxRootVolumeEncryptionStateV1None, LinuxRootVolumeEncryptionStateV1Unknown:
	default:
		return false
	}
	return true
}
