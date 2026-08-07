package endpointupdate

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestSharedVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		PinnedPublicKey                          string              `json:"pinnedPublicKey"`
		Manifest                                 ManifestV1          `json:"manifest"`
		ManifestSignedBytesHex                   string              `json:"manifestSignedBytesHex"`
		ManifestDigest                           string              `json:"manifestDigest"`
		RollbackDirective                        RollbackDirectiveV1 `json:"rollbackDirective"`
		RollbackDirectiveSignedBytesHex          string              `json:"rollbackDirectiveSignedBytesHex"`
		RollbackDirectiveProjectReleaseSignature string              `json:"rollbackDirectiveProjectReleaseSignature"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	manifestBytes, err := BuildManifestSignedBytesV1(vector.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(manifestBytes) != vector.ManifestSignedBytesHex {
		t.Fatal("manifest signed bytes differ")
	}
	if digest, err := ManifestDigestV1(vector.Manifest); err != nil || digest != vector.ManifestDigest {
		t.Fatalf("manifest digest=%q err=%v", digest, err)
	}
	if ok, err := VerifyManifestV1(vector.Manifest); err != nil || ok {
		t.Fatalf("manifest verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyManifestTestVectorV1(vector.Manifest); err != nil || !ok {
		t.Fatalf("test-vector manifest verification=%t err=%v", ok, err)
	}
	rollbackBytes, err := BuildRollbackDirectiveSignedBytesV1(vector.RollbackDirective)
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(rollbackBytes) != vector.RollbackDirectiveSignedBytesHex {
		t.Fatal("rollback signed bytes differ")
	}
	if ok, err := VerifyRollbackDirectiveV1(vector.RollbackDirective); err != nil || ok {
		t.Fatalf("rollback verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyRollbackDirectiveTestVectorV1(vector.RollbackDirective); err != nil || !ok {
		t.Fatalf("test-vector rollback verification=%t err=%v", ok, err)
	}
	releaseSignedRollback := vector.RollbackDirective
	releaseSignedRollback.Signature = vector.RollbackDirectiveProjectReleaseSignature
	if ok, err := VerifyRollbackDirectiveTestVectorV1(releaseSignedRollback); err != nil || ok {
		t.Fatalf("release-root rollback verification=%t err=%v", ok, err)
	}
}

func TestRotationOverlapRootsRemainValidWhileProductionStaysClosed(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-overlap-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest          ManifestV1          `json:"manifest"`
		RollbackDirective RollbackDirectiveV1 `json:"rollbackDirective"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	if ok, err := VerifyManifestTestVectorV1(vector.Manifest); err != nil || !ok {
		t.Fatalf("overlap manifest verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyRollbackDirectiveTestVectorV1(vector.RollbackDirective); err != nil || !ok {
		t.Fatalf("overlap rollback verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyManifestV1(vector.Manifest); err != nil || ok {
		t.Fatalf("production overlap manifest verification=%t err=%v", ok, err)
	}
	if ok, err := VerifyRollbackDirectiveV1(vector.RollbackDirective); err != nil || ok {
		t.Fatalf("production overlap rollback verification=%t err=%v", ok, err)
	}
}

func TestInvalidVectorsCannotVerifyWithTestRoot(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest          ManifestV1          `json:"manifest"`
		RollbackDirective RollbackDirectiveV1 `json:"rollbackDirective"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	invalidRaw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var invalid struct {
		Cases []struct {
			ID    string            `json:"id"`
			Kind  string            `json:"kind"`
			Patch map[string]string `json:"patch"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(invalidRaw, &invalid); err != nil {
		t.Fatal(err)
	}
	for _, testCase := range invalid.Cases {
		switch testCase.ID {
		case "manifest-package-digest", "manifest-signature":
			manifest := vector.Manifest
			if value, ok := testCase.Patch["packageSha256"]; ok {
				manifest.PackageSHA256 = value
			}
			if value, ok := testCase.Patch["signature"]; ok {
				manifest.Signature = value
			}
			ok, err := VerifyManifestTestVectorV1(manifest)
			if err != nil || ok {
				t.Fatalf("invalid manifest vector %q verification=%t err=%v", testCase.ID, ok, err)
			}
		case "directive-signature":
			directive := vector.RollbackDirective
			directive.Signature = testCase.Patch["signature"]
			ok, err := VerifyRollbackDirectiveTestVectorV1(directive)
			if err != nil || ok {
				t.Fatalf("invalid directive vector verification=%t err=%v", ok, err)
			}
		case "directive-target-equals-source":
			directive := vector.RollbackDirective
			directive.ToManifestDigest = testCase.Patch["toManifestDigest"]
			if _, err := VerifyRollbackDirectiveTestVectorV1(directive); err == nil {
				t.Fatalf("invalid directive vector %q was accepted", testCase.ID)
			}
		}
	}
}

func TestManifestEnforcesSharedPackageSizeBoundaryVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest ManifestV1 `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	boundariesRaw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "endpoint-update-package-size-boundaries.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var boundaries struct {
		SchemaID string `json:"schemaId"`
		Cases    []struct {
			ID       string `json:"id"`
			Selector string `json:"selector"`
			Accepted bool   `json:"accepted"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(boundariesRaw, &boundaries); err != nil {
		t.Fatal(err)
	}
	if boundaries.SchemaID != "urn:brewmdm:protocol:endpoint-update-package-size-boundaries:v1" {
		t.Fatal("unexpected package size boundary vector schema")
	}
	for _, boundary := range boundaries.Cases {
		manifest := vector.Manifest
		switch boundary.Selector {
		case "minimum":
			manifest.PackageSizeBytes = EndpointUpdateV1MinimumPackageSizeBytes
		case "maximum":
			manifest.PackageSizeBytes = EndpointUpdateV1MaximumPackageSizeBytes
		case "above-maximum":
			manifest.PackageSizeBytes = EndpointUpdateV1MaximumPackageSizeBytes + 1
		default:
			t.Fatalf("unknown selector %q", boundary.Selector)
		}
		_, err := BuildManifestSignedBytesV1(manifest)
		if boundary.Accepted && err != nil {
			t.Fatalf("accepted package size %q: %v", boundary.ID, err)
		}
		if !boundary.Accepted && err == nil {
			t.Fatalf("rejected package size %q was accepted", boundary.ID)
		}
	}
}

func TestDecodersRejectDuplicateKeysAndUnknownFields(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "endpoint-update-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Manifest ManifestV1 `json:"manifest"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(vector.Manifest)
	if err != nil {
		t.Fatal(err)
	}
	duplicate := append([]byte(`{"schemaId":"urn:brewmdm:protocol:endpoint-update-manifest:v1",`), encoded[1:]...)
	if _, err := DecodeManifestV1(duplicate); err == nil {
		t.Fatal("duplicate schemaId was accepted")
	}
	unknown := append(encoded[:len(encoded)-1], []byte(`,"unknown":true}`)...)
	if _, err := DecodeManifestV1(unknown); err == nil {
		t.Fatal("unknown field was accepted")
	}
}
