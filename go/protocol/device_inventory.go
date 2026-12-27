package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

var ErrInvalidDeviceInventory = errors.New("invalid device inventory protocol record")
var uuidV1 = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)
var inventoryTimestampPattern = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]+)?(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$`)

func strictInventoryDecode(raw []byte, maximumBytes, maximumDepth, maximumNodes uint64, out any) error {
	if uint64(len(raw)) > maximumBytes || !utf8.Valid(raw) {
		return ErrInvalidDeviceInventory
	}
	p := jsonPreflight{raw: raw, maximumDepth: maximumDepth, maximumNodes: maximumNodes}
	if p.run() != nil {
		return ErrInvalidDeviceInventory
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	d.UseNumber()
	if d.Decode(out) != nil {
		return ErrInvalidDeviceInventory
	}
	var extra any
	if !errors.Is(d.Decode(&extra), io.EOF) {
		return ErrInvalidDeviceInventory
	}
	return nil
}
func textBound(v *string, max uint64) bool {
	return v == nil || (*v != "" && uint64(len([]byte(*v))) <= max)
}
func timestamp(v string) (time.Time, bool) { t, e := time.Parse(time.RFC3339, v); return t, e == nil }

// The inventory wire grammar excludes time.Parse extensions such as comma fractions.
func inventoryTimestamp(v string) (time.Time, bool) {
	if !inventoryTimestampPattern.MatchString(v) {
		return time.Time{}, false
	}
	return timestamp(v)
}

func exactObject(raw json.RawMessage, keys ...string) bool {
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) != nil || len(o) != len(keys) {
		return false
	}
	for _, k := range keys {
		if _, ok := o[k]; !ok {
			return false
		}
	}
	return true
}
func exactObjectOptional(raw json.RawMessage, required []string, optional []string) bool {
	var o map[string]json.RawMessage
	if json.Unmarshal(raw, &o) != nil {
		return false
	}
	for _, k := range required {
		if _, ok := o[k]; !ok {
			return false
		}
	}
	allowed := map[string]bool{}
	for _, k := range required {
		allowed[k] = true
	}
	for _, k := range optional {
		allowed[k] = true
	}
	for k, v := range o {
		if !allowed[k] || (!containsKey(required, k) && bytes.Equal(bytes.TrimSpace(v), []byte("null"))) {
			return false
		}
	}
	return true
}
func containsKey(list []string, key string) bool {
	for _, k := range list {
		if k == key {
			return true
		}
	}
	return false
}
func grantState(v string) bool { return v == "granted" || v == "denied" || v == "undetermined" }
func validConfigurationProfiles(raw json.RawMessage, profiles *[]ConfigurationProfileV1, collected time.Time) bool {
	if profiles == nil {
		return raw == nil
	}
	if raw == nil || !exactObjectArray(raw, "identifier", "uuid", "displayName", "organization", "installedAt", "scope") || uint64(len(*profiles)) > DeviceFactsV1MaximumConfigurationProfiles {
		return false
	}
	seen := map[string]bool{}
	for _, p := range *profiles {
		if p.Identifier == "" || uint64(len(p.Identifier)) > DeviceFactsV1ProfileIdentifierUtf8Bytes || p.UUID == "" || uint64(len(p.UUID)) > DeviceFactsV1ProfileUuidUtf8Bytes || !textBound(p.DisplayName, DeviceFactsV1ProfileDisplayNameUtf8Bytes) || !textBound(p.Organization, DeviceFactsV1ProfileOrganizationUtf8Bytes) || (p.Scope != "device" && p.Scope != "user") {
			return false
		}
		if p.InstalledAt != nil {
			at, valid := inventoryTimestamp(*p.InstalledAt)
			if !valid || at.After(collected) {
				return false
			}
		}
		k := p.Scope + "\x00" + p.UUID
		if seen[k] {
			return false
		}
		seen[k] = true
	}
	return true
}
func rawField(raw json.RawMessage, key string) json.RawMessage {
	var o map[string]json.RawMessage
	_ = json.Unmarshal(raw, &o)
	return o[key]
}
func exactObjectArray(raw json.RawMessage, keys ...string) bool {
	var values []json.RawMessage
	if json.Unmarshal(raw, &values) != nil {
		return false
	}
	for _, value := range values {
		if !exactObject(value, keys...) {
			return false
		}
	}
	return true
}
func exactDependencyPackages(raw json.RawMessage) bool {
	var packages []map[string]json.RawMessage
	if json.Unmarshal(raw, &packages) != nil {
		return false
	}
	for _, p := range packages {
		encoded, _ := json.Marshal(p)
		if !exactObject(encoded, "identity", "declaredDependencies", "installedDependencies") || !exactObject(p["identity"], "tap", "token") || !exactObjectArray(p["declaredDependencies"], "tap", "token") || !exactObjectArray(p["installedDependencies"], "tap", "token") {
			return false
		}
	}
	return true
}

func DecodeDeviceFactsV1(raw []byte) (DeviceFactsV1, error) {
	var v DeviceFactsV1
	if strictInventoryDecode(raw, DeviceFactsV1OuterIngressBytes, DeviceFactsV1NestingDepth, DeviceFactsV1AggregateJsonNodes, &v) != nil {
		return v, ErrInvalidDeviceInventory
	}
	if !exactObjectOptional(raw, []string{"hashRevision", "collectedAt", "operatingSystem", "hardware", "runtime", "security"}, []string{"configurationProfiles"}) || !exactObject(rawField(raw, "operatingSystem"), "name", "version", "build") || !exactObject(rawField(raw, "hardware"), "modelIdentifier", "marketingName", "architecture", "chip", "physicalMemoryBytes", "storageCapacityBytes", "storageFreeBytes", "serialNumber") || !exactObject(rawField(raw, "runtime"), "uptimeSeconds", "lastBootAt", "locale", "timeZone") || !exactObjectOptional(rawField(raw, "security"), []string{"systemIntegrityProtectionEnabled", "fileVaultEnabled", "gatekeeperEnabled", "firewallEnabled", "secureBoot", "xprotectVersion"}, []string{"daemonPrivacyGrants"}) || (v.Security.DaemonPrivacyGrants != nil && (!exactObject(rawField(rawField(raw, "security"), "daemonPrivacyGrants"), "fullDiskAccess", "appManagement") || !grantState(v.Security.DaemonPrivacyGrants.FullDiskAccess) || !grantState(v.Security.DaemonPrivacyGrants.AppManagement))) {
		return v, ErrInvalidDeviceInventory
	}
	collected, ok := inventoryTimestamp(v.CollectedAt)
	if v.HashRevision != "brewmdm.device-facts/v1" || !ok || v.OperatingSystem.Name != "macOS" || v.OperatingSystem.Version == "" || uint64(len(v.OperatingSystem.Version)) > DeviceFactsV1OsVersionUtf8Bytes || v.OperatingSystem.Build == "" || uint64(len(v.OperatingSystem.Build)) > DeviceFactsV1OsBuildUtf8Bytes || !textBound(v.Hardware.ModelIdentifier, DeviceFactsV1ModelIdentifierUtf8Bytes) || !textBound(v.Hardware.MarketingName, DeviceFactsV1MarketingNameUtf8Bytes) || !textBound(v.Hardware.Chip, DeviceFactsV1ChipUtf8Bytes) || !textBound(v.Hardware.SerialNumber, DeviceFactsV1SerialNumberUtf8Bytes) || (v.Hardware.Architecture != "arm64" && v.Hardware.Architecture != "x86_64") || !textBound(v.Runtime.Locale, DeviceFactsV1LocaleUtf8Bytes) || !textBound(v.Runtime.TimeZone, DeviceFactsV1TimeZoneUtf8Bytes) || !textBound(v.Security.XprotectVersion, DeviceFactsV1XprotectVersionUtf8Bytes) {
		return v, ErrInvalidDeviceInventory
	}
	for _, n := range []*uint64{v.Hardware.PhysicalMemoryBytes, v.Hardware.StorageCapacityBytes, v.Hardware.StorageFreeBytes} {
		if n != nil && *n > DeviceFactsV1MaximumByteQuantity {
			return v, ErrInvalidDeviceInventory
		}
	}
	if v.Runtime.UptimeSeconds != nil && *v.Runtime.UptimeSeconds > DeviceFactsV1MaximumUptimeSeconds {
		return v, ErrInvalidDeviceInventory
	}
	if v.Hardware.StorageFreeBytes != nil && v.Hardware.StorageCapacityBytes != nil && *v.Hardware.StorageFreeBytes > *v.Hardware.StorageCapacityBytes {
		return v, ErrInvalidDeviceInventory
	}
	if v.Runtime.LastBootAt != nil {
		boot, valid := inventoryTimestamp(*v.Runtime.LastBootAt)
		if !valid || boot.After(collected) {
			return v, ErrInvalidDeviceInventory
		}
	}
	if v.Security.SecureBoot != nil && *v.Security.SecureBoot != "full" && *v.Security.SecureBoot != "medium" && *v.Security.SecureBoot != "none" {
		return v, ErrInvalidDeviceInventory
	}
	if !validConfigurationProfiles(rawField(raw, "configurationProfiles"), v.ConfigurationProfiles, collected) {
		return v, ErrInvalidDeviceInventory
	}
	return v, nil
}
func DecodeDeviceFactsV2(raw []byte) (DeviceFactsV2, error) {
	var v DeviceFactsV2
	if strictInventoryDecode(raw, DeviceFactsV1OuterIngressBytes, DeviceFactsV1NestingDepth, DeviceFactsV1AggregateJsonNodes, &v) != nil {
		return v, ErrInvalidDeviceInventory
	}
	if !exactObjectOptional(raw, []string{"hashRevision", "collectedAt", "operatingSystem", "hardware", "runtime", "security"}, []string{"configurationProfiles", "homebrewPrefixObservations"}) || !exactObject(rawField(raw, "operatingSystem"), "name", "version", "build") || !exactObject(rawField(raw, "hardware"), "modelIdentifier", "marketingName", "architecture", "chip", "physicalMemoryBytes", "storageCapacityBytes", "storageFreeBytes", "serialNumber") || !exactObject(rawField(raw, "runtime"), "uptimeSeconds", "lastBootAt", "locale", "timeZone") || !exactObjectOptional(rawField(raw, "security"), []string{"systemIntegrityProtectionEnabled", "fileVaultEnabled", "gatekeeperEnabled", "firewallEnabled", "secureBoot", "xprotectVersion"}, []string{"daemonPrivacyGrants"}) || (v.Security.DaemonPrivacyGrants != nil && (!exactObject(rawField(rawField(raw, "security"), "daemonPrivacyGrants"), "fullDiskAccess", "appManagement") || !grantState(v.Security.DaemonPrivacyGrants.FullDiskAccess) || !grantState(v.Security.DaemonPrivacyGrants.AppManagement))) {
		return v, ErrInvalidDeviceInventory
	}
	if p := v.HomebrewPrefixObservations; p != nil {
		if !exactObject(rawField(raw, "homebrewPrefixObservations"), "optHomebrew", "usrLocal") || !prefixObservationState(p.OptHomebrew) || !prefixObservationState(p.UsrLocal) {
			return v, ErrInvalidDeviceInventory
		}
	}
	collected, ok := inventoryTimestamp(v.CollectedAt)
	if v.HashRevision != "brewmdm.device-facts/v2" || !ok || v.OperatingSystem.Name != "macOS" || v.OperatingSystem.Version == "" || uint64(len(v.OperatingSystem.Version)) > DeviceFactsV1OsVersionUtf8Bytes || v.OperatingSystem.Build == "" || uint64(len(v.OperatingSystem.Build)) > DeviceFactsV1OsBuildUtf8Bytes || !textBound(v.Hardware.ModelIdentifier, DeviceFactsV1ModelIdentifierUtf8Bytes) || !textBound(v.Hardware.MarketingName, DeviceFactsV1MarketingNameUtf8Bytes) || !textBound(v.Hardware.Chip, DeviceFactsV1ChipUtf8Bytes) || !textBound(v.Hardware.SerialNumber, DeviceFactsV1SerialNumberUtf8Bytes) || (v.Hardware.Architecture != "arm64" && v.Hardware.Architecture != "x86_64") || !textBound(v.Runtime.Locale, DeviceFactsV1LocaleUtf8Bytes) || !textBound(v.Runtime.TimeZone, DeviceFactsV1TimeZoneUtf8Bytes) || !textBound(v.Security.XprotectVersion, DeviceFactsV1XprotectVersionUtf8Bytes) {
		return v, ErrInvalidDeviceInventory
	}
	for _, n := range []*uint64{v.Hardware.PhysicalMemoryBytes, v.Hardware.StorageCapacityBytes, v.Hardware.StorageFreeBytes} {
		if n != nil && *n > DeviceFactsV1MaximumByteQuantity {
			return v, ErrInvalidDeviceInventory
		}
	}
	if v.Runtime.UptimeSeconds != nil && *v.Runtime.UptimeSeconds > DeviceFactsV1MaximumUptimeSeconds {
		return v, ErrInvalidDeviceInventory
	}
	if v.Hardware.StorageFreeBytes != nil && v.Hardware.StorageCapacityBytes != nil && *v.Hardware.StorageFreeBytes > *v.Hardware.StorageCapacityBytes {
		return v, ErrInvalidDeviceInventory
	}
	if v.Runtime.LastBootAt != nil {
		boot, valid := inventoryTimestamp(*v.Runtime.LastBootAt)
		if !valid || boot.After(collected) {
			return v, ErrInvalidDeviceInventory
		}
	}
	if v.Security.SecureBoot != nil && *v.Security.SecureBoot != "full" && *v.Security.SecureBoot != "medium" && *v.Security.SecureBoot != "none" {
		return v, ErrInvalidDeviceInventory
	}
	if !validConfigurationProfiles(rawField(raw, "configurationProfiles"), v.ConfigurationProfiles, collected) {
		return v, ErrInvalidDeviceInventory
	}
	return v, nil
}
func prefixObservationState(v HomebrewPrefixObservationStateV1) bool {
	return v == "present" || v == "absent" || v == "undetermined"
}
func DecodeCustomAttributeDefinitionsV1(raw []byte) (CustomAttributeDefinitionsV1, error) {
	var v CustomAttributeDefinitionsV1
	if strictInventoryDecode(raw, CustomAttributesV1OuterIngressBytes, CustomAttributesV1NestingDepth, CustomAttributesV1AggregateJsonNodes, &v) != nil || !exactObject(raw, "hashRevision", "revision", "issuedAt", "definitions") || !exactObjectArray(rawField(raw, "definitions"), "definitionId", "name", "valueType") || v.HashRevision != "brewmdm.custom-attribute-definitions/v1" || v.Revision > CustomAttributesV1MaximumRevision || uint64(len(v.Definitions)) > CustomAttributesV1MaximumDefinitions {
		return v, ErrInvalidDeviceInventory
	}
	if _, ok := inventoryTimestamp(v.IssuedAt); !ok {
		return v, ErrInvalidDeviceInventory
	}
	seen := map[string]bool{}
	for _, d := range v.Definitions {
		if !uuidV1.MatchString(d.DefinitionID) || seen[d.DefinitionID] || d.Name == "" || uint64(len([]byte(d.Name))) > CustomAttributesV1DefinitionNameUtf8Bytes || !attributeType(d.ValueType) {
			return v, ErrInvalidDeviceInventory
		}
		seen[d.DefinitionID] = true
	}
	return v, nil
}
func attributeType(v string) bool {
	return v == "string" || v == "integer" || v == "boolean" || v == "date-time"
}
func DecodeCustomAttributeValuesV1(raw []byte) (CustomAttributeValuesV1, error) {
	var v CustomAttributeValuesV1
	if strictInventoryDecode(raw, CustomAttributesV1OuterIngressBytes, CustomAttributesV1NestingDepth, CustomAttributesV1AggregateJsonNodes, &v) != nil || !exactObject(raw, "hashRevision", "collectedAt", "values") || !exactObjectArray(rawField(raw, "values"), "definitionId", "valueType", "value") || v.HashRevision != "brewmdm.custom-attribute-values/v1" || uint64(len(v.Values)) > CustomAttributesV1MaximumValues {
		return v, ErrInvalidDeviceInventory
	}
	if _, ok := inventoryTimestamp(v.CollectedAt); !ok {
		return v, ErrInvalidDeviceInventory
	}
	seen := map[string]bool{}
	for _, x := range v.Values {
		if !uuidV1.MatchString(x.DefinitionID) || seen[x.DefinitionID] || !attributeType(x.ValueType) || !validAttributeValue(x) {
			return v, ErrInvalidDeviceInventory
		}
		seen[x.DefinitionID] = true
	}
	return v, nil
}
func validAttributeValue(x CustomAttributeValueV1) bool {
	if x.Value == nil {
		return true
	}
	switch x.ValueType {
	case "string":
		v, ok := x.Value.(string)
		return ok && uint64(len([]byte(v))) <= CustomAttributesV1StringValueUtf8Bytes
	case "date-time":
		v, ok := x.Value.(string)
		if !ok {
			return false
		}
		_, valid := inventoryTimestamp(v)
		return valid && uint64(len(v)) <= CustomAttributesV1StringValueUtf8Bytes
	case "boolean":
		_, ok := x.Value.(bool)
		return ok
	case "integer":
		v, ok := x.Value.(json.Number)
		if !ok {
			return false
		}
		n, e := strconv.ParseInt(string(v), 10, 64)
		return e == nil && n >= -int64(CustomAttributesV1MaximumIntegerMagnitude) && n <= int64(CustomAttributesV1MaximumIntegerMagnitude)
	}
	return false
}
func DecodeHomebrewDependencyEdgesV1(raw []byte) (HomebrewDependencyEdgesV1, error) {
	var v HomebrewDependencyEdgesV1
	if strictInventoryDecode(raw, HomebrewDependencyEdgesV1OuterIngressBytes, HomebrewDependencyEdgesV1NestingDepth, HomebrewDependencyEdgesV1AggregateJsonNodes, &v) != nil || !exactObject(raw, "hashRevision", "collectedAt", "packages") || !exactDependencyPackages(rawField(raw, "packages")) || v.HashRevision != "brewmdm.homebrew-dependency-edges/v1" || uint64(len(v.Packages)) > HomebrewDependencyEdgesV1MaximumPackageRecords {
		return v, ErrInvalidDeviceInventory
	}
	if _, ok := inventoryTimestamp(v.CollectedAt); !ok {
		return v, ErrInvalidDeviceInventory
	}
	seen := map[string]bool{}
	for _, p := range v.Packages {
		k := identityKey(p.Identity)
		if k == "" || seen[k] || uint64(len(p.DeclaredDependencies)) > HomebrewDependencyEdgesV1MaximumEdgesPerPackage || uint64(len(p.InstalledDependencies)) > HomebrewDependencyEdgesV1MaximumEdgesPerPackage {
			return v, ErrInvalidDeviceInventory
		}
		seen[k] = true
		for _, list := range [][]HomebrewFormulaIdentityV1{p.DeclaredDependencies, p.InstalledDependencies} {
			edges := map[string]bool{}
			for _, i := range list {
				e := identityKey(i)
				if e == "" || edges[e] {
					return v, ErrInvalidDeviceInventory
				}
				edges[e] = true
			}
		}
	}
	return v, nil
}
func identityKey(i HomebrewFormulaIdentityV1) string {
	if i.Token == "" || strings.Contains(i.Token, "/") || uint64(len(i.Token)) > HomebrewDependencyEdgesV1TokenUtf8Bytes || (i.Tap != nil && (*i.Tap == "" || strings.Count(*i.Tap, "/") != 1 || strings.HasPrefix(*i.Tap, "/") || strings.HasSuffix(*i.Tap, "/") || uint64(len(*i.Tap)) > HomebrewDependencyEdgesV1TapUtf8Bytes)) {
		return ""
	}
	tap := ""
	if i.Tap != nil {
		tap = *i.Tap
	}
	return tap + "\x00" + i.Token
}
