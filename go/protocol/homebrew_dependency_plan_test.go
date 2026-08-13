package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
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

func TestHomebrewDependencyPlanV2VectorAndKindBinding(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-dependency-plan-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Operation  HomebrewPolicyOperationV1    `json:"operation"`
		Target     HomebrewPackageReferenceV1   `json:"target"`
		References []HomebrewPackageReferenceV1 `json:"references"`
		FramedHex  string                       `json:"framedHex"`
		SHA256Hex  string                       `json:"sha256Hex"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	got, err := BuildHomebrewDependencyPlanBytesV2(vector.Operation, vector.Target, vector.References)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(vector.FramedHex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatal("v2 vector frames differ")
	}
	digest, err := HashHomebrewDependencyPlanV2(vector.Operation, vector.Target, vector.References)
	if err != nil {
		t.Fatal(err)
	}
	wantDigest, err := hex.DecodeString(vector.SHA256Hex)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(digest[:], wantDigest) {
		t.Fatal("v2 vector digest differs")
	}

	changed := append([]HomebrewPackageReferenceV1(nil), vector.References...)
	changed[0].Kind = HomebrewPackageKindV1Formula
	changedBytes, err := BuildHomebrewDependencyPlanBytesV2(vector.Operation, vector.Target, changed)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(got, changedBytes) {
		t.Fatal("package kind substitution did not change authorized bytes")
	}
}

func TestCanonicalizeHomebrewPackageReferencesV1(t *testing.T) {
	formula := HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Formula, Identity: "homebrew/core/curl"}
	cask := HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Cask, Identity: "homebrew/core/curl"}
	got, err := CanonicalizeHomebrewPackageReferencesV1([]HomebrewPackageReferenceV1{formula, cask})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(got, []HomebrewPackageReferenceV1{cask, formula}) {
		t.Fatalf("canonical=%#v", got)
	}
	if _, err := CanonicalizeHomebrewPackageReferencesV1([]HomebrewPackageReferenceV1{formula, formula}); err == nil {
		t.Fatal("accepted duplicate typed reference")
	}
}

// TestHomebrewDependencyPlanV3TapAdd catches a plan input that still rejects tap-add, accepts a package-shaped tap, or permits closure members.
func TestHomebrewDependencyPlanV3TapAdd(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-dependency-plan-v3.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Operation  HomebrewPolicyOperationV1      `json:"operation"`
		Target     HomebrewDependencyPlanTargetV1 `json:"target"`
		References []HomebrewPackageReferenceV1   `json:"references"`
		FramedHex  string                         `json:"framedHex"`
		SHA256Hex  string                         `json:"sha256Hex"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	got, err := BuildHomebrewDependencyPlanBytesV3(vector.Operation, vector.Target, vector.References)
	if err != nil {
		t.Fatal(err)
	}
	want, err := hex.DecodeString(vector.FramedHex)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatal("v3 vector frames differ")
	}
	digest, err := HashHomebrewDependencyPlanV3(vector.Operation, vector.Target, vector.References)
	if err != nil {
		t.Fatal(err)
	}
	wantDigest, err := hex.DecodeString(vector.SHA256Hex)
	if err != nil || !bytes.Equal(digest[:], wantDigest) {
		t.Fatal("v3 vector digest differs")
	}
	if _, err := BuildHomebrewDependencyPlanBytesV3(HomebrewPolicyOperationV1TapAdd, HomebrewDependencyPlanTargetV1{Kind: HomebrewDependencyPlanTargetKindV1Formula, Identity: "homebrew/core/curl"}, nil); err == nil {
		t.Fatal("accepted package-shaped tap target")
	}
	if _, err := BuildHomebrewDependencyPlanBytesV3(HomebrewPolicyOperationV1TapAdd, vector.Target, []HomebrewPackageReferenceV1{{Kind: HomebrewPackageKindV1Formula, Identity: "homebrew/core/curl"}}); err == nil {
		t.Fatal("accepted dependency closure for tap-add")
	}
	packageTarget := HomebrewPackageReferenceV1{Kind: HomebrewPackageKindV1Formula, Identity: "homebrew/core/curl"}
	if _, err := BuildHomebrewDependencyPlanBytesV2(HomebrewPolicyOperationV1TapAdd, packageTarget, []HomebrewPackageReferenceV1{packageTarget}); err == nil {
		t.Fatal("accepted tap-add through package-only v2")
	}
}
