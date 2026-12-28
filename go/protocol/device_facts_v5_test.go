package protocol

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
	"time"
)

const ubuntuFactsV5Vector = "device-facts-linux-v5.json"

func TestDeviceFactsV5SharedCases(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "device-facts-v5-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			ID     string
			Accept bool
			Raw    string
		}
	}
	if err := json.Unmarshal(data, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatalf("missing or invalid V5 cases: %v", err)
	}
	for _, tc := range corpus.Cases {
		t.Run(tc.ID, func(t *testing.T) {
			raw := []byte(tc.Raw)
			facts, err := DecodeDeviceFactsV5(raw)
			var viaJSON DeviceFactsV5
			jsonErr := json.Unmarshal(raw, &viaJSON)
			if (err == nil) != tc.Accept || (jsonErr == nil) != tc.Accept {
				t.Fatalf("want accept=%t, decoder=%v, unmarshal=%v", tc.Accept, err, jsonErr)
			}
			if tc.Accept {
				encoded := mustJSON(t, facts)
				if !reflect.DeepEqual(facts, viaJSON) || !reflect.DeepEqual(factsV4Object(t, raw), factsV4Object(t, encoded)) {
					t.Fatalf("changed members on round trip: %s", encoded)
				}
			}
		})
	}
}

func TestDeviceFactsV5RevisionIsolation(t *testing.T) {
	legacy := inventoryVector(t, "device-facts-linux-v3.json")
	if _, err := DecodeDeviceFactsV3(legacy); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeDeviceFactsV5(legacy); err == nil {
		t.Fatal("V5 accepted a report without an assessment")
	}
	raw := inventoryVector(t, ubuntuFactsV5Vector)
	for _, input := range [][]byte{raw, bytes.Replace(raw, []byte("device-facts/v5"), []byte("device-facts/v3"), 1)} {
		if _, err := DecodeDeviceFactsV3(input); err == nil {
			t.Fatal("V3 accepted a V5 assessment")
		}
	}
	facts, err := DecodeDeviceFactsV5(raw)
	if err != nil {
		t.Fatal(err)
	}
	rows := *facts.UbuntuSecurityUpdates.Updates
	rows[1].Name, rows[1].Architecture, rows[1].Eligibility = rows[0].Name, "i386", "blocked"
	if got, err := DecodeDeviceFactsV5(mustJSON(t, facts)); err != nil || !reflect.DeepEqual(got, facts) {
		t.Fatalf("lost a foreign architecture of the same package: %v", err)
	}
	facts.UbuntuSecurityUpdates.State = "stale"
	if _, err := json.Marshal(facts); err == nil {
		t.Fatal("wrote stale rows")
	}
}

func TestDeviceFactsV5OriginalBytes(t *testing.T) {
	raw := inventoryVector(t, ubuntuFactsV5Vector)
	if _, err := DecodeDeviceFactsV5(bytes.ReplaceAll(raw, []byte("2026-"), []byte("0000-"))); err == nil {
		t.Fatal("accepted year zero")
	}
	for _, edit := range []struct{ find, replace string }{
		{`"ubuntu"`, "null"},
		{`"24.04"`, "null"},
		{`"marketingName": null`, `"marketingName": "Laptop"`},
		{`"marketingName": null,`, ""},
		{`"uefiSecureBoot": "enabled"`, `"uefiSecureBoot": null`},
		{`"collectedAt": "2026-11-30T12:00:00Z"`, `"collectedAt": "2026-11-30T12:00:00+00:00"`},
		{"2026-11-30T11:59:00Z", "2026-11-30T11:59:00.0Z"},
		{`"2026-12-01T00:00:00Z"`, "null"},
		{`"name": "jq"`, `"Name": "jq"`},
		{`"name": "jq"`, `"na\u006de": "jq", "name": "jq"`},
		{`"name": "jq"`, `"name": "x"`},
		{`"eligible"`, `"unknown"`},
		{`"1.7.1-3build1"`, `"bad version"`},
		{`"jq"`, `"\ud800"`},
		{"Example CPU", "\xff"},
	} {
		input := bytes.Replace(raw, []byte(edit.find), []byte(edit.replace), 1)
		if bytes.Equal(raw, input) {
			t.Fatalf("missing fixture member %q", edit.find)
		}
		if _, err := DecodeDeviceFactsV5(input); err == nil {
			t.Errorf("accepted %q replaced with %q", edit.find, edit.replace)
		}
	}
	object := factsV4Object(t, raw)
	assessment := object["ubuntuSecurityUpdates"].(map[string]any)
	row := assessment["updates"].([]any)[0].(map[string]any)
	for field, value := range row {
		row[field] = nil
		if _, err := DecodeDeviceFactsV5(mustJSON(t, object)); err == nil {
			t.Errorf("accepted null %s", field)
		}
		row[field] = value
	}
	row["architecture"] = "x86_64"
	if _, err := DecodeDeviceFactsV5(mustJSON(t, object)); err == nil {
		t.Error("accepted hardware spelling as a package architecture")
	}
	for _, update := range []any{nil, map[string]any{"state": "unavailable", "updates": nil}, map[string]any{"state": "stale", "observedAt": nil}} {
		object["ubuntuSecurityUpdates"] = update
		if _, err := DecodeDeviceFactsV5(mustJSON(t, object)); err == nil {
			t.Errorf("accepted assessment with explicit null: %v", update)
		}
	}
}

func TestDeviceFactsV5Limits(t *testing.T) {
	source, err := os.ReadFile(filepath.Join("..", "..", "schema", "device-facts-v5-limits.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var limits map[string]int
	if err := json.Unmarshal(source, &limits); err != nil {
		t.Fatal(err)
	}
	raw := inventoryVector(t, ubuntuFactsV5Vector)
	for _, extra := range []int{0, 1} {
		check := func(name string, input []byte) {
			t.Helper()
			if _, err := DecodeDeviceFactsV5(input); (err == nil) != (extra == 0) {
				t.Errorf("%s at limit + %d: %v", name, extra, err)
			}
		}
		check("bytes", append(bytes.Clone(raw), bytes.Repeat([]byte(" "), limits["outerIngressBytes"]+extra-len(raw))...))

		// The closed record cannot reach either preflight limit. Exercise the same
		// original-byte reader before shape checking with an otherwise valid document.
		depth := limits["nestingDepth"] + extra
		nodes := limits["aggregateJsonNodes"] + extra
		for name, input := range map[string]string{
			"depth": strings.Repeat("[", depth) + strings.Repeat("]", depth),
			"nodes": "[" + strings.Repeat("0,", nodes-2) + "0]",
		} {
			var document json.RawMessage
			if err := decodeDeviceFactsV5JSON([]byte(input), &document); (err == nil) != (extra == 0) {
				t.Errorf("%s at limit + %d: %v", name, extra, err)
			}
		}

		object := factsV4Object(t, raw)
		assessment := object["ubuntuSecurityUpdates"].(map[string]any)
		first := assessment["updates"].([]any)[0].(map[string]any)
		for field, key := range map[string]string{
			"name": "packageNameUtf8Bytes", "architecture": "packageArchitectureUtf8Bytes",
			"installed": "packageVersionUtf8Bytes", "candidate": "packageVersionUtf8Bytes",
		} {
			original := first[field]
			first[field] = strings.Repeat("1", limits[key]+extra)
			check(field, mustJSON(t, object))
			first[field] = original
		}
		collected, err := time.Parse(time.RFC3339, object["collectedAt"].(string))
		if err != nil {
			t.Fatal(err)
		}
		observed := collected.Add(-time.Duration(limits["maximumAssessmentAgeSeconds"]+extra) * time.Second)
		assessment["observedAt"] = observed.Format(time.RFC3339)
		check("assessment age", mustJSON(t, object))
		assessment["observedAt"] = object["collectedAt"]
		assessment["indexExpiresAt"] = collected.Add(time.Duration(limits["maximumIndexLifetimeSeconds"]+extra) * time.Second).Format(time.RFC3339)
		check("index lifetime", mustJSON(t, object))
		assessment["indexExpiresAt"] = collected.Add(time.Second).Format(time.RFC3339)
		rows := make([]UbuntuPackageUpdateV5, limits["maximumUpdates"]+extra)
		for i := range rows {
			rows[i] = UbuntuPackageUpdateV5{Name: fmt.Sprintf("pkg%d", i), Architecture: "all", Installed: "1", Candidate: "2", Eligibility: "eligible"}
		}
		assessment["updates"] = rows
		check("updates", mustJSON(t, object))
	}
}
