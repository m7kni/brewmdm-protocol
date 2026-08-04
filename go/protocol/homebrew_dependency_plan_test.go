package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestHomebrewDependencyPlanBytesV1(t *testing.T) {
	identities := []string{"homebrew/core/curl", "homebrew/core/libnghttp2"}
	got, err := BuildHomebrewDependencyPlanBytesV1(HomebrewPolicyOperationV1Install, "homebrew/core/curl", identities)
	if err != nil {
		t.Fatal(err)
	}
	want, err := concatenateFrames([][]byte{[]byte(homebrewDependencyPlanDomainV1), {homebrewDependencyPlanProtocolVersionV1}, []byte("install"), []byte("homebrew/core/curl"), []byte("homebrew/core/curl"), []byte("homebrew/core/libnghttp2")})
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("framing differs")
	}
}

func TestHomebrewDependencyPlanV1Vector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-dependency-plan-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Operation  HomebrewPolicyOperationV1 `json:"operation"`
		Target     string                    `json:"target"`
		Identities []string                  `json:"identities"`
		FramedHex  string                    `json:"framedHex"`
		SHA256Hex  string                    `json:"sha256Hex"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	got, err := BuildHomebrewDependencyPlanBytesV1(vector.Operation, vector.Target, vector.Identities)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(vector.FramedHex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("vector frames differ")
	}
	hash, err := HashHomebrewDependencyPlanV1(vector.Operation, vector.Target, vector.Identities)
	if err != nil {
		t.Fatal(err)
	}
	wantHash, err := hex.DecodeString(vector.SHA256Hex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(hash[:], wantHash) {
		t.Fatal("vector hash differs")
	}
}

func TestHashHomebrewDependencyPlanV1IsRawSHA256(t *testing.T) {
	identities := []string{"homebrew/core/curl"}
	plan, err := BuildHomebrewDependencyPlanBytesV1(HomebrewPolicyOperationV1Install, identities[0], identities)
	if err != nil {
		t.Fatal(err)
	}
	got, err := HashHomebrewDependencyPlanV1(HomebrewPolicyOperationV1Install, identities[0], identities)
	if err != nil {
		t.Fatal(err)
	}
	if got != sha256.Sum256(plan) {
		t.Fatal("hash is not raw SHA-256")
	}
}
func TestHomebrewDependencyPlanRejectsNonCanonicalClosure(t *testing.T) {
	_, err := BuildHomebrewDependencyPlanBytesV1(HomebrewPolicyOperationV1Install, "homebrew/core/curl", []string{"homebrew/core/curl", "homebrew/core/curl"})
	if err == nil {
		t.Fatal("accepted duplicate closure")
	}
	_, err = BuildHomebrewDependencyPlanBytesV1(HomebrewPolicyOperationV1Install, "homebrew/core/curl", []string{"homebrew/core/libnghttp2"})
	if err == nil {
		t.Fatal("accepted closure without target")
	}
}
