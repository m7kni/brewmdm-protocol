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
		PinnedPublicKey                 string              `json:"pinnedPublicKey"`
		Manifest                        ManifestV1          `json:"manifest"`
		ManifestSignedBytesHex          string              `json:"manifestSignedBytesHex"`
		ManifestDigest                  string              `json:"manifestDigest"`
		RollbackDirective               RollbackDirectiveV1 `json:"rollbackDirective"`
		RollbackDirectiveSignedBytesHex string              `json:"rollbackDirectiveSignedBytesHex"`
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
