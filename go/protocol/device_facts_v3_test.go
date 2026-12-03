package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

type deviceFactsV3Change struct {
	Path   []string `json:"path"`
	Value  any      `json:"value"`
	Remove bool     `json:"remove"`
}

type deviceFactsV3Case struct {
	ID      string                `json:"id"`
	Base    string                `json:"base"`
	Changes []deviceFactsV3Change `json:"changes"`
}

type deviceFactsV3Cases struct {
	Records []struct {
		ID        string `json:"id"`
		File      string `json:"file"`
		Canonical string `json:"canonical"`
		SHA256Hex string `json:"sha256Hex"`
	} `json:"records"`
	LegacyRecords []struct {
		File      string `json:"file"`
		Revision  int    `json:"revision"`
		SHA256Hex string `json:"sha256Hex"`
	} `json:"legacyRecords"`
	Cases []deviceFactsV3Case `json:"cases"`
}

func deviceFactsV3CaseFile(t *testing.T, path ...string) deviceFactsV3Cases {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(append([]string{"..", "..", "vectors"}, path...)...))
	if err != nil {
		t.Fatal(err)
	}
	var cases deviceFactsV3Cases
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	if len(cases.Cases) == 0 {
		t.Fatal("no cases")
	}
	return cases
}

func (c deviceFactsV3Case) apply(t *testing.T) []byte {
	t.Helper()
	var record map[string]any
	if err := json.Unmarshal(inventoryVector(t, "device-facts-"+c.Base+"-v3.json"), &record); err != nil {
		t.Fatal(err)
	}
	for _, change := range c.Changes {
		target := record
		for _, key := range change.Path[:len(change.Path)-1] {
			target = target[key].(map[string]any)
		}
		key := change.Path[len(change.Path)-1]
		if !change.Remove {
			target[key] = change.Value
			continue
		}
		if _, ok := target[key]; !ok {
			t.Fatalf("%s removes a missing member", c.ID)
		}
		delete(target, key)
	}
	raw, err := json.Marshal(record)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestDeviceFactsV3CanonicalRecords(t *testing.T) {
	cases := deviceFactsV3CaseFile(t, "valid", "device-facts-cases-v3.json")
	if len(cases.Records) != 2 {
		t.Fatalf("records = %d, want one for each platform", len(cases.Records))
	}
	for _, record := range cases.Records {
		facts, err := DecodeDeviceFactsV3(inventoryVector(t, record.File))
		if err != nil {
			t.Fatal(record.ID, err)
		}
		if string(facts.Platform()) != record.ID {
			t.Fatalf("%s decoded as %q", record.ID, facts.Platform())
		}
		encoded, err := json.Marshal(facts)
		if err != nil {
			t.Fatal(record.ID, err)
		}
		if canonical := assertDeviceFactsDigest(t, encoded, record.SHA256Hex); string(canonical) != record.Canonical {
			t.Fatalf("%s canonical bytes differ:\n%s\n%s", record.ID, canonical, record.Canonical)
		}
		var again DeviceFactsV3
		if err := json.Unmarshal(encoded, &again); err != nil || !reflect.DeepEqual(again, facts) {
			t.Fatalf("%s does not round-trip: %v", record.ID, err)
		}
	}
}

func assertDeviceFactsDigest(t *testing.T, encoded []byte, want string) []byte {
	t.Helper()
	var members map[string]any
	if err := json.Unmarshal(encoded, &members); err != nil {
		t.Fatal(err)
	}
	canonical, err := json.Marshal(members)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	if got := hex.EncodeToString(digest[:]); got != want {
		t.Fatalf("digest = %s, want %s", got, want)
	}
	return canonical
}

func TestLegacyDeviceFactsCanonicalDigests(t *testing.T) {
	vectors := deviceFactsV3CaseFile(t, "valid", "device-facts-cases-v3.json").LegacyRecords
	if len(vectors) != 3 {
		t.Fatal("expected both v1 fixtures and the v2 fixture")
	}
	for _, vector := range vectors {
		t.Run(vector.File, func(t *testing.T) {
			raw := inventoryVector(t, vector.File)
			var decoded any
			var err error
			switch vector.Revision {
			case 1:
				decoded, err = DecodeDeviceFactsV1(raw)
			case 2:
				decoded, err = DecodeDeviceFactsV2(raw)
			default:
				t.Fatalf("unexpected legacy revision %d", vector.Revision)
			}
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(decoded)
			if err != nil {
				t.Fatal(err)
			}
			assertDeviceFactsDigest(t, encoded, vector.SHA256Hex)
		})
	}
}

func TestDeviceFactsV3ValidCases(t *testing.T) {
	for _, testCase := range deviceFactsV3CaseFile(t, "valid", "device-facts-cases-v3.json").Cases {
		facts, err := DecodeDeviceFactsV3(testCase.apply(t))
		if err != nil {
			t.Errorf("%s refused", testCase.ID)
			continue
		}
		if string(facts.Platform()) != testCase.Base {
			t.Errorf("%s decoded as %q", testCase.ID, facts.Platform())
		}
	}
}

func TestDeviceFactsV3InvalidCases(t *testing.T) {
	for _, testCase := range deviceFactsV3CaseFile(t, "invalid", "device-facts-v3.json").Cases {
		facts, err := DecodeDeviceFactsV3(testCase.apply(t))
		if err == nil {
			t.Errorf("%s accepted", testCase.ID)
		}
		if facts.MacOS != nil || facts.Linux != nil {
			t.Errorf("%s returned a branch", testCase.ID)
		}
	}
}

func TestDeviceFactsV3RevisionMatrix(t *testing.T) {
	for _, name := range []string{"device-facts-macos-v3.json", "device-facts-linux-v3.json"} {
		raw := inventoryVector(t, name)
		if _, err := DecodeDeviceFactsV1(raw); err == nil {
			t.Fatalf("V1 accepted %s", name)
		}
		if _, err := DecodeDeviceFactsV2(raw); err == nil {
			t.Fatalf("V2 accepted %s", name)
		}
	}
	for _, name := range []string{"device-facts-v1.json", "device-facts-extended-v1.json", "device-facts-prefix-observations-v2.json"} {
		if _, err := DecodeDeviceFactsV3(inventoryVector(t, name)); err == nil {
			t.Fatalf("V3 accepted %s", name)
		}
	}
}

func TestDeviceFactsV3MarshalRefusesAnythingButOneValidBranch(t *testing.T) {
	macOS, err := DecodeDeviceFactsV3(inventoryVector(t, "device-facts-macos-v3.json"))
	if err != nil {
		t.Fatal(err)
	}
	linux, err := DecodeDeviceFactsV3(inventoryVector(t, "device-facts-linux-v3.json"))
	if err != nil {
		t.Fatal(err)
	}
	crossed := *linux.Linux
	crossed.Platform = DeviceFactsPlatformV3MacOS
	unset := *linux.Linux
	unset.Security.Selinux = ""
	for name, facts := range map[string]DeviceFactsV3{
		"no branch":        {},
		"both branches":    {MacOS: macOS.MacOS, Linux: linux.Linux},
		"crossed platform": {Linux: &crossed},
		"unset state":      {Linux: &unset},
	} {
		if _, err := json.Marshal(facts); err == nil {
			t.Errorf("%s was encoded", name)
		}
	}
}

func TestDeviceFactsV3RawStrictness(t *testing.T) {
	raw := inventoryVector(t, "device-facts-linux-v3.json")
	for name, candidate := range map[string][]byte{
		"duplicate platform":         bytes.Replace(raw, []byte(`"platform":`), []byte(`"platform":"macos","platform":`), 1),
		"escaped duplicate platform": bytes.Replace(raw, []byte(`"platform":`), []byte(`"pl\u0061tform":"macos","platform":`), 1),
		"platform key case":          bytes.Replace(raw, []byte(`"platform":`), []byte(`"Platform":`), 1),
		"duplicate state":            bytes.Replace(raw, []byte(`"selinux":`), []byte(`"selinux":"enforcing","selinux":`), 1),
		"state key case":             bytes.Replace(raw, []byte(`"selinux":`), []byte(`"SELinux":`), 1),
		"surrogate":                  bytes.Replace(raw, []byte(`"en_GB"`), []byte(`"\ud800"`), 1),
		"UTF-8":                      bytes.Replace(raw, []byte(`"en_GB"`), []byte{'"', 0xff, '"'}, 1),
		"byte order mark":            append([]byte{0xef, 0xbb, 0xbf}, raw...),
		"trailing value":             append(append([]byte{}, raw...), []byte("{}")...),
		"array":                      append(append([]byte("["), raw...), ']'),
		"null":                       []byte("null"),
		"empty":                      nil,
	} {
		if bytes.Equal(candidate, raw) {
			t.Fatalf("%s did not change the record", name)
		}
		if _, err := DecodeDeviceFactsV3(candidate); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	atLimit := append(append([]byte{}, raw...), bytes.Repeat([]byte(" "), int(DeviceFactsV1OuterIngressBytes)-len(raw))...)
	if _, err := DecodeDeviceFactsV3(atLimit); err != nil {
		t.Fatal("at bytes bound", err)
	}
	if _, err := DecodeDeviceFactsV3(append(atLimit, ' ')); err == nil {
		t.Fatal("byte overflow accepted")
	}
}

func TestDeviceFactsV3LimitsMatchAuthoritativeSource(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "device-facts-v3-limits.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var source map[string]uint64
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	decodeWith := func(set func(*LinuxDeviceFactsV3, string), value string) error {
		facts, err := DecodeDeviceFactsV3(inventoryVector(t, "device-facts-linux-v3.json"))
		if err != nil {
			t.Fatal(err)
		}
		set(facts.Linux, value)
		encoded, err := json.Marshal(facts.Linux)
		if err != nil {
			t.Fatal(err)
		}
		_, err = DecodeDeviceFactsV3(encoded)
		return err
	}
	for key, set := range map[string]func(*LinuxDeviceFactsV3, string){
		"distributionIdUtf8Bytes": func(v *LinuxDeviceFactsV3, s string) { v.OperatingSystem.DistributionID = &s },
		"kernelReleaseUtf8Bytes":  func(v *LinuxDeviceFactsV3, s string) { v.OperatingSystem.KernelRelease = s },
	} {
		bound, ok := source[key]
		if !ok {
			t.Fatalf("device-facts-v3-limits.v1.json has no %s", key)
		}
		atBound := strings.Repeat("a", int(bound))
		if key == "kernelReleaseUtf8Bytes" {
			atBound = strings.Repeat("é", int(bound/2)) + strings.Repeat("a", int(bound%2))
		}
		if decodeWith(set, atBound) != nil {
			t.Errorf("%s refused at its bound", key)
		}
		if decodeWith(set, atBound+"a") == nil {
			t.Errorf("%s accepted one past its bound", key)
		}
	}
}
