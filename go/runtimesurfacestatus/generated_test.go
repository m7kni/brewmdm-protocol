package runtimesurfacestatus

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type invalidVectorV1 struct {
	Cases []struct {
		ID           string `json:"id"`
		Raw          string `json:"raw"`
		Hex          string `json:"hex"`
		Generator    string `json:"generator"`
		MinimumBytes int    `json:"minimumBytes"`
	} `json:"cases"`
}

func TestDecodeStatusV1EnforcesTheFrozenContract(t *testing.T) {
	valid, err := os.ReadFile("../../vectors/valid/runtime-surface-status-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeStatusV1(valid)
	if err != nil || value.State != StateV1SurfacesReady || value.ReportedAtUnixMilliseconds != 1_735_689_600_000 {
		t.Fatalf("DecodeStatusV1(valid) = %#v, %v", value, err)
	}
	for _, raw := range [][]byte{
		[]byte(`{"schemaId":"urn:brewmdm:protocol:runtime-surface-status:v1","protocolVersion":1,"state":"startup-retrying","reportedAtUnixMilliseconds":0}`),
		[]byte(`{"schemaId":"urn:brewmdm:protocol:runtime-surface-status:v1","protocolVersion":1,"state":"surfaces-ready","reportedAtUnixMilliseconds":253402300799000}`),
	} {
		if _, err := DecodeStatusV1(raw); err != nil {
			t.Fatalf("DecodeStatusV1(%s) failed: %v", raw, err)
		}
	}
}

func TestDecodeStatusV1RejectsSharedInvalidVectors(t *testing.T) {
	rawVector, err := os.ReadFile("../../vectors/invalid/runtime-surface-status-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector invalidVectorV1
	if err := json.Unmarshal(rawVector, &vector); err != nil {
		t.Fatal(err)
	}
	for _, testCase := range vector.Cases {
		var raw []byte
		switch {
		case testCase.Hex != "":
			raw, err = hex.DecodeString(testCase.Hex)
		case testCase.Generator == "valid-plus-spaces":
			base := []byte(`{"schemaId":"urn:brewmdm:protocol:runtime-surface-status:v1","protocolVersion":1,"state":"surfaces-ready","reportedAtUnixMilliseconds":1}`)
			raw = append(base, []byte(strings.Repeat(" ", testCase.MinimumBytes-len(base)))...)
		case testCase.Raw != "":
			raw = []byte(testCase.Raw)
		default:
			t.Fatalf("unknown runtime-surface vector %q", testCase.ID)
		}
		if err != nil {
			t.Fatalf("decode source for %q: %v", testCase.ID, err)
		}
		if _, err := DecodeStatusV1(raw); err == nil {
			t.Errorf("DecodeStatusV1(%s) unexpectedly succeeded", testCase.ID)
		}
	}
}
