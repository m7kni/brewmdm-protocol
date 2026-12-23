package protocol

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func TestHomebrewInventoryV2GoldenVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-inventory-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Snapshot  HomebrewInventorySnapshotV2 `json:"snapshot"`
		Canonical string                      `json:"canonicalContent"`
		Hash      string                      `json:"sha256Base64url"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	canonical, err := CanonicalizeHomebrewInventoryContentV2(vector.Snapshot.Content)
	if err != nil {
		t.Fatal(err)
	}
	if string(canonical) != vector.Canonical {
		t.Fatalf("canonical bytes differ")
	}
	hash, err := HashHomebrewInventoryContentV2(vector.Snapshot.Content)
	if err != nil || hash != vector.Hash {
		t.Fatalf("hash = %q, %v", hash, err)
	}
	if _, err := DecodeHomebrewInventorySnapshotV2(rawSnapshot(t, raw)); err != nil {
		t.Fatal(err)
	}
}

func TestHomebrewCatalogueAvailabilityCaptureVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-catalogue-availability-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Captures []struct {
			File    string          `json:"file"`
			Entries json.RawMessage `json:"entries"`
		} `json:"captures"`
		BottleTagCases []struct {
			ID           string                                   `json:"id"`
			Valid        bool                                     `json:"valid"`
			Availability HomebrewInventoryCatalogueAvailabilityV2 `json:"availability"`
		} `json:"bottleTagCases"`
		InvalidEntries []struct {
			ID    string          `json:"id"`
			Entry json.RawMessage `json:"entry"`
		} `json:"invalidEntries"`
		InvalidCatalogueMetadata []struct {
			ID    string          `json:"id"`
			Value json.RawMessage `json:"value"`
		} `json:"invalidCatalogueMetadata"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for _, capture := range vector.Captures {
		if err := requireCatalogueMetadataShape(capture.Entries); err != nil {
			t.Fatalf("%s shape: %v", capture.File, err)
		}
		var entries []HomebrewInventoryCatalogueMetadataEntryV2
		if err := json.Unmarshal(capture.Entries, &entries); err != nil || !validCatalogueMetadata(entries) {
			t.Fatalf("%s semantics: %v", capture.File, err)
		}
	}
	if len(vector.BottleTagCases) == 0 {
		t.Fatal("the vector has no bottle tag cases")
	}
	for _, testCase := range vector.BottleTagCases {
		if got := validAvailability(HomebrewInventoryPackageKindV1Formula, testCase.Availability); got != testCase.Valid {
			t.Errorf("%s: valid = %t, want %t", testCase.ID, got, testCase.Valid)
		}
	}
	for _, invalid := range vector.InvalidEntries {
		entries := append([]byte{'['}, invalid.Entry...)
		entries = append(entries, ']')
		if err := requireCatalogueMetadataShape(entries); err != nil {
			if !errors.Is(err, ErrInvalidProtocol) {
				t.Fatalf("%s returned unexpected error: %v", invalid.ID, err)
			}
			continue
		}
		var decoded []HomebrewInventoryCatalogueMetadataEntryV2
		if err := json.Unmarshal(entries, &decoded); err != nil {
			continue
		}
		if validCatalogueMetadata(decoded) {
			t.Fatalf("%s was accepted", invalid.ID)
		}
	}
	for _, invalid := range vector.InvalidCatalogueMetadata {
		if err := requireCatalogueMetadataShape(invalid.Value); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("%s was accepted: %v", invalid.ID, err)
		}
	}
}

func TestHomebrewInventoryLicenseVectorsV1(t *testing.T) {
	fixtureRaw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "homebrew-inventory-license.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Valid   map[string]*string `json:"valid"`
		Invalid map[string]any     `json:"invalid"`
	}
	if err := json.Unmarshal(fixtureRaw, &fixture); err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"simple", "compound", "null"} {
		snapshot := goldenHomebrewInventoryV2(t)
		snapshot.Content.Installed.Formulae[0].License = fixture.Valid[name]
		if !validContentV1(snapshot.Content.Installed) {
			t.Fatalf("valid licence vector %q was refused", name)
		}
	}

	goldenRaw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-inventory-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(map[string]any){
		func(snapshot map[string]any) {
			content := snapshot["content"].(map[string]any)
			installed := content["installed"].(map[string]any)
			formula := installed["formulae"].([]any)[0].(map[string]any)
			formula["license"] = fixture.Invalid["overBound"]
		},
		func(snapshot map[string]any) {
			content := snapshot["content"].(map[string]any)
			installed := content["installed"].(map[string]any)
			cask := installed["casks"].([]any)[0].(map[string]any)
			cask["license"] = fixture.Invalid["caskLicense"]
		},
		func(snapshot map[string]any) {
			content := snapshot["content"].(map[string]any)
			installed := content["installed"].(map[string]any)
			formula := installed["formulae"].([]any)[0].(map[string]any)
			delete(formula, "license")
		},
		func(snapshot map[string]any) {
			content := snapshot["content"].(map[string]any)
			installed := content["installed"].(map[string]any)
			formula := installed["formulae"].([]any)[0].(map[string]any)
			formula["licenseTruncated"] = nil
		},
	} {
		var vector struct {
			Snapshot map[string]any `json:"snapshot"`
		}
		if err := json.Unmarshal(goldenRaw, &vector); err != nil {
			t.Fatal(err)
		}
		mutate(vector.Snapshot)
		broken, err := json.Marshal(vector.Snapshot)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeHomebrewInventorySnapshotV2(broken); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("invalid licence vector was accepted: %v", err)
		}
	}
}

func TestDecodeHomebrewInventorySnapshotV2RejectsNestedRequiredMemberAbsence(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-inventory-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Snapshot map[string]any `json:"snapshot"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	content := vector.Snapshot["content"].(map[string]any)
	installed := content["installed"].(map[string]any)
	formula := installed["formulae"].([]any)[0].(map[string]any)
	delete(formula, "kegOnly")
	broken, err := json.Marshal(vector.Snapshot)
	if err != nil {
		t.Fatal(err)
	}
	_, err = DecodeHomebrewInventorySnapshotV2(broken)
	if !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("error = %v", err)
	}
}

func TestHomebrewInventoryV2EndpointUpdateVariantIsClosedMetadata(t *testing.T) {
	snapshot := goldenHomebrewInventoryV2(t)
	originalHash := snapshot.ContentHash
	for _, variant := range []EndpointUpdateVariantV1{EndpointUpdateVariantV1Test, EndpointUpdateVariantV1Production} {
		snapshot.EndpointUpdateVariant = variant
		if err := VerifyHomebrewInventorySnapshotV2(snapshot); err != nil {
			t.Fatalf("verify %s snapshot: %v", variant, err)
		}
		if snapshot.ContentHash != originalHash {
			t.Fatalf("metadata variant changed content hash")
		}
	}
	snapshot.EndpointUpdateVariant = "development"
	if err := VerifyHomebrewInventorySnapshotV2(snapshot); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("accepted unknown endpoint update variant: %v", err)
	}
}

func TestHomebrewInventoryV2RejectsInvalidPinnedVersions(t *testing.T) {
	snapshot := goldenHomebrewInventoryV2(t)
	bad := "\x00"
	snapshot.Content.Installed.Casks[0].Pinned = true
	snapshot.Content.Installed.Casks[0].PinnedVersion = &bad
	if err := ValidateHomebrewInventoryContentV2(snapshot.Content); err == nil {
		t.Fatal("accepted invalid cask pin")
	}
	snapshot = goldenHomebrewInventoryV2(t)
	snapshot.Content.Outdated.Formulae[0].Pinned = true
	snapshot.Content.Outdated.Formulae[0].PinnedVersion = &bad
	if err := ValidateHomebrewInventoryContentV2(snapshot.Content); err == nil {
		t.Fatal("accepted invalid outdated pin")
	}
}
func TestHomebrewInventoryV2ReconcilesFormulaPinnedVersion(t *testing.T) {
	snapshot := goldenHomebrewInventoryV2(t)
	pinned := "not-installed"
	snapshot.Content.Installed.Formulae[0].Pinned = true
	snapshot.Content.Outdated.Formulae[0].Pinned = true
	snapshot.Content.Outdated.Formulae[0].PinnedVersion = &pinned
	if err := ValidateHomebrewInventoryContentV2(snapshot.Content); err == nil {
		t.Fatal("accepted formula pin absent from installed versions")
	}
}
func goldenHomebrewInventoryV2(t *testing.T) HomebrewInventorySnapshotV2 {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-inventory-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var v struct {
		Snapshot HomebrewInventorySnapshotV2 `json:"snapshot"`
	}
	if err = json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Snapshot
}
func rawSnapshot(t *testing.T, raw []byte) []byte {
	t.Helper()
	var v struct {
		Snapshot json.RawMessage `json:"snapshot"`
	}
	if err := json.Unmarshal(raw, &v); err != nil {
		t.Fatal(err)
	}
	return v.Snapshot
}
