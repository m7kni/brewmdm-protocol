package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func inventoryVector(t *testing.T, name string) []byte {
	t.Helper()
	b, e := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", name))
	if e != nil {
		t.Fatal(e)
	}
	return b
}
func TestDeviceFactsV2RevisionMatrix(t *testing.T) {
	raw := inventoryVector(t, "device-facts-prefix-observations-v2.json")
	old := inventoryVector(t, "device-facts-extended-v1.json")
	if _, e := DecodeDeviceFactsV1(old); e != nil {
		t.Fatal(e)
	}
	if _, e := DecodeDeviceFactsV2(old); e == nil {
		t.Fatal("V2 accepted V1")
	}
	if _, e := DecodeDeviceFactsV1(raw); e == nil {
		t.Fatal("V1 accepted V2")
	}
	v, e := DecodeDeviceFactsV2(raw)
	if e != nil {
		t.Fatal(e)
	}
	if v.HomebrewPrefixObservations == nil || v.HomebrewPrefixObservations.OptHomebrew != "present" || v.HomebrewPrefixObservations.UsrLocal != "undetermined" || v.Security.DaemonPrivacyGrants == nil || v.ConfigurationProfiles == nil {
		t.Fatal("lost observations/common optionals")
	}
	for _, pair := range []*HomebrewPrefixObservationsV1{nil, {OptHomebrew: "absent", UsrLocal: "present"}, {OptHomebrew: "present", UsrLocal: "present"}} {
		v.HomebrewPrefixObservations = pair
		b, _ := json.Marshal(v)
		decoded, e := DecodeDeviceFactsV2(b)
		if e != nil {
			t.Fatal(e)
		}
		if (decoded.HomebrewPrefixObservations == nil) != (pair == nil) || pair != nil && *decoded.HomebrewPrefixObservations != *pair {
			t.Fatal("pair not preserved")
		}
		if pair == nil && bytes.Contains(b, []byte("homebrewPrefixObservations")) {
			t.Fatal("omission lost")
		}
	}
	v.HashRevision = "brewmdm.device-facts/v1"
	v.HomebrewPrefixObservations = &HomebrewPrefixObservationsV1{OptHomebrew: "present", UsrLocal: "present"}
	b, _ := json.Marshal(v)
	if _, e := DecodeDeviceFactsV1(b); e == nil {
		t.Fatal("V1 accepted prefix member")
	}
	if _, e := DecodeDeviceFactsV2(b); e == nil {
		t.Fatal("V2 accepted V1 plus pair")
	}
	v.HashRevision = "brewmdm.device-facts/v2"
	v.Hardware = DeviceHardwareV1{Architecture: "arm64"}
	v.Runtime = DeviceRuntimeV1{}
	v.Security = DeviceSecurityV1{}
	b, _ = json.Marshal(v)
	if _, e := DecodeDeviceFactsV2(b); e != nil {
		t.Fatal("required null encoding", e)
	}
	var object map[string]any
	_ = json.Unmarshal(b, &object)
	for group, except := range map[string]string{"hardware": "architecture", "runtime": "", "security": ""} {
		for key, value := range object[group].(map[string]any) {
			if key != except && value != nil {
				t.Fatalf("%s.%s not null", group, key)
			}
		}
	}
	delete(object["hardware"].(map[string]any), "serialNumber")
	b, _ = json.Marshal(object)
	if _, e := DecodeDeviceFactsV2(b); e == nil {
		t.Fatal("omitted nullable key accepted")
	}
}
func TestDeviceFactsV2RawAndShape(t *testing.T) {
	raw := inventoryVector(t, "device-facts-prefix-observations-v2.json")
	mutate := func(pair any) []byte {
		var v map[string]any
		_ = json.Unmarshal(raw, &v)
		v["homebrewPrefixObservations"] = pair
		b, _ := json.Marshal(v)
		return b
	}
	for _, pair := range []any{nil, map[string]any{}, map[string]any{"optHomebrew": "present"}, map[string]any{"optHomebrew": nil, "usrLocal": "absent"}, map[string]any{"optHomebrew": "maybe", "usrLocal": "absent"}, map[string]any{"optHomebrew": "present", "usrLocal": "absent", "extra": true}, []any{}, "present"} {
		if _, e := DecodeDeviceFactsV2(mutate(pair)); e == nil {
			t.Fatalf("accepted pair %#v", pair)
		}
	}
	for name, b := range map[string][]byte{
		"revision duplicate": bytes.Replace(raw, []byte(`"hashRevision":`), []byte(`"hashRevision":"brewmdm.device-facts/v1","hashRevision":`), 1),
		"escaped revision":   bytes.Replace(raw, []byte(`"hashRevision":`), []byte(`"hashRev\u0069sion":"brewmdm.device-facts/v2","hashRevision":`), 1),
		"pair duplicate":     bytes.Replace(raw, []byte(`"optHomebrew":`), []byte(`"optHomebrew":"absent","optHomebrew":`), 1),
		"escaped pair":       bytes.Replace(raw, []byte(`"usrLocal":`), []byte(`"usrLoc\u0061l":"absent","usrLocal":`), 1),
		"surrogate":          bytes.Replace(raw, []byte(`"5301"`), []byte(`"\ud800"`), 1),
		"BOM":                append([]byte{0xef, 0xbb, 0xbf}, raw...),
		"UTF8":               bytes.Replace(raw, []byte(`"5301"`), []byte{'"', 0xff, '"'}, 1),
	} {
		if _, e := DecodeDeviceFactsV2(b); e == nil {
			t.Fatal(name, "accepted")
		}
	}
}
func TestDeviceFactsV2SharedLimits(t *testing.T) {
	raw := inventoryVector(t, "device-facts-prefix-observations-v2.json")
	v, e := DecodeDeviceFactsV2(raw)
	if e != nil {
		t.Fatal(e)
	}
	v.OperatingSystem.Version = strings.Repeat("x", int(DeviceFactsV1OsVersionUtf8Bytes))
	b, _ := json.Marshal(v)
	if _, e := DecodeDeviceFactsV2(b); e != nil {
		t.Fatal("at scalar bound", e)
	}
	v.OperatingSystem.Version += "x"
	b, _ = json.Marshal(v)
	if _, e := DecodeDeviceFactsV2(b); e == nil {
		t.Fatal("scalar overflow accepted")
	}
	v, _ = DecodeDeviceFactsV2(raw)
	maxQuantity := DeviceFactsV1MaximumByteQuantity
	v.Hardware.PhysicalMemoryBytes = &maxQuantity
	b, _ = json.Marshal(v)
	if _, e := DecodeDeviceFactsV2(b); e != nil {
		t.Fatal("at numeric bound", e)
	}
	maxQuantity++
	b, _ = json.Marshal(v)
	if _, e := DecodeDeviceFactsV2(b); e == nil {
		t.Fatal("numeric overflow accepted")
	}
	v, _ = DecodeDeviceFactsV2(raw)
	profileList := *v.ConfigurationProfiles
	profileList[0].Identifier = strings.Repeat("x", int(DeviceFactsV1ProfileIdentifierUtf8Bytes))
	b, _ = json.Marshal(v)
	if _, e := DecodeDeviceFactsV2(b); e != nil {
		t.Fatal("at profile scalar bound", e)
	}
	profileList[0].Identifier += "x"
	b, _ = json.Marshal(v)
	if _, e := DecodeDeviceFactsV2(b); e == nil {
		t.Fatal("profile scalar overflow accepted")
	}
	v, _ = DecodeDeviceFactsV2(raw)
	profiles := []ConfigurationProfileV1{}
	for i := uint64(0); i < DeviceFactsV1MaximumConfigurationProfiles; i++ {
		profiles = append(profiles, ConfigurationProfileV1{Identifier: "app.brewmdm.test", UUID: fmt.Sprintf("profile-%d", i), Scope: "device"})
	}
	v.ConfigurationProfiles = &profiles
	b, _ = json.Marshal(v)
	if _, e := DecodeDeviceFactsV2(b); e != nil {
		t.Fatal("at profiles bound", e)
	}
	profiles = append(profiles, ConfigurationProfileV1{Identifier: "app.brewmdm.test", UUID: "overflow", Scope: "device"})
	b, _ = json.Marshal(v)
	if _, e := DecodeDeviceFactsV2(b); e == nil {
		t.Fatal("profile overflow accepted")
	}
	atLimit := append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), int(DeviceFactsV1OuterIngressBytes)-len(raw))...)
	if _, e := DecodeDeviceFactsV2(atLimit); e != nil {
		t.Fatal("at bytes bound", e)
	}
	if _, e := DecodeDeviceFactsV2(append(atLimit, ' ')); e == nil {
		t.Fatal("byte overflow accepted")
	}
	var object map[string]any
	_ = json.Unmarshal(raw, &object)
	var nested any = "present"
	for i := uint64(0); i < DeviceFactsV1NestingDepth; i++ {
		nested = []any{nested}
	}
	object["homebrewPrefixObservations"].(map[string]any)["optHomebrew"] = nested
	b, _ = json.Marshal(object)
	if _, e := DecodeDeviceFactsV2(b); e == nil {
		t.Fatal("depth overflow accepted")
	}
	object["homebrewPrefixObservations"].(map[string]any)["optHomebrew"] = make([]any, int(DeviceFactsV1AggregateJsonNodes))
	b, _ = json.Marshal(object)
	if _, e := DecodeDeviceFactsV2(b); e == nil {
		t.Fatal("node overflow accepted")
	}
}
func TestDeviceInventoryVectorsV1(t *testing.T) {
	if _, e := DecodeDeviceFactsV1(inventoryVector(t, "device-facts-v1.json")); e != nil {
		t.Fatal(e)
	}
	if _, e := DecodeCustomAttributeDefinitionsV1(inventoryVector(t, "custom-attribute-definitions-v1.json")); e != nil {
		t.Fatal(e)
	}
	if _, e := DecodeCustomAttributeValuesV1(inventoryVector(t, "custom-attribute-values-v1.json")); e != nil {
		t.Fatal(e)
	}
	if _, e := DecodeHomebrewDependencyEdgesV1(inventoryVector(t, "homebrew-dependency-edges-v1.json")); e != nil {
		t.Fatal(e)
	}
}
func TestDeviceInventoryRejectsUnknownMember(t *testing.T) {
	raw := append([]byte(nil), inventoryVector(t, "device-facts-v1.json")...)
	raw[len(raw)-2] = ','
	raw = append(raw[:len(raw)-1], []byte(`"hostname":"bad"}`)...)
	if _, e := DecodeDeviceFactsV1(raw); e == nil {
		t.Fatal("accepted unknown member")
	}
}
func TestCustomAttributeValueRequiresExplicitValue(t *testing.T) {
	raw := []byte(`{"hashRevision":"brewmdm.custom-attribute-values/v1","collectedAt":"2026-08-11T12:01:00Z","values":[{"definitionId":"018f3f66-2bd9-7b70-8000-000000000001","valueType":"string"}]}`)
	if _, e := DecodeCustomAttributeValuesV1(raw); e == nil {
		t.Fatal("accepted omitted value")
	}
}
func TestDeviceFactsOptionalMembers(t *testing.T) {
	legacy, e := DecodeDeviceFactsV1(inventoryVector(t, "device-facts-v1.json"))
	if e != nil || legacy.ConfigurationProfiles != nil || legacy.Security.DaemonPrivacyGrants != nil {
		t.Fatal("legacy vector must decode with both optional members absent")
	}
	extended, e := DecodeDeviceFactsV1(inventoryVector(t, "device-facts-extended-v1.json"))
	if e != nil || extended.ConfigurationProfiles == nil || len(*extended.ConfigurationProfiles) != 2 || extended.Security.DaemonPrivacyGrants == nil || extended.Security.DaemonPrivacyGrants.FullDiskAccess != "denied" || extended.Security.DaemonPrivacyGrants.AppManagement != "undetermined" {
		t.Fatal("extended vector must decode", e)
	}
	encoded, _ := json.Marshal(legacy)
	if bytes.Contains(encoded, []byte("configurationProfiles")) || bytes.Contains(encoded, []byte("daemonPrivacyGrants")) {
		t.Fatal("absent members must be omitted on re-encode")
	}
	mutate := func(edit func(map[string]any)) []byte {
		var v map[string]any
		if json.Unmarshal(inventoryVector(t, "device-facts-extended-v1.json"), &v) != nil {
			t.Fatal("vector")
		}
		edit(v)
		b, _ := json.Marshal(v)
		return b
	}
	for name, raw := range map[string][]byte{
		"null profiles": mutate(func(v map[string]any) { v["configurationProfiles"] = nil }),
		"null grants":   mutate(func(v map[string]any) { v["security"].(map[string]any)["daemonPrivacyGrants"] = nil }),
		"unknown grant": mutate(func(v map[string]any) {
			v["security"].(map[string]any)["daemonPrivacyGrants"].(map[string]any)["fullDiskAccess"] = "maybe"
		}),
		"duplicate pair": mutate(func(v map[string]any) {
			p := v["configurationProfiles"].([]any)
			p[1].(map[string]any)["scope"] = "device"
			p[1].(map[string]any)["uuid"] = p[0].(map[string]any)["uuid"]
		}),
		"installed after collected": mutate(func(v map[string]any) {
			v["configurationProfiles"].([]any)[0].(map[string]any)["installedAt"] = "2026-09-07T00:00:00Z"
		}),
		"unknown scope": mutate(func(v map[string]any) { v["configurationProfiles"].([]any)[0].(map[string]any)["scope"] = "system" }),
	} {
		if _, e := DecodeDeviceFactsV1(raw); e == nil {
			t.Fatalf("%s accepted", name)
		}
	}
	if v, e := DecodeDeviceFactsV1(mutate(func(v map[string]any) { v["configurationProfiles"] = []any{} })); e != nil || v.ConfigurationProfiles == nil || len(*v.ConfigurationProfiles) != 0 {
		t.Fatal("empty profile list must decode as present and empty")
	}
}
