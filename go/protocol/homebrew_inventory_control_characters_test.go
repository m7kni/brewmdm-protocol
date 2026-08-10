package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHomebrewInventoryV2CanonicalizationEscapesEveryJSONControlCharacter(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-inventory-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Content   HomebrewInventoryContentV2 `json:"content"`
		Canonical string                     `json:"canonicalContent"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	controls := make([]byte, 0x20)
	for index := range controls {
		controls[index] = byte(index)
	}
	description := string(controls)
	if len(vector.Content.CatalogueMetadata) == 0 {
		t.Fatal("missing catalogue metadata vector")
	}
	vector.Content.CatalogueMetadata[0].Description = &description

	escapedControls := `\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r\u000e\u000f\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f`
	expected := strings.Replace(
		vector.Canonical,
		`"description":"A terminal"`,
		`"description":"`+escapedControls+`"`,
		1,
	)
	canonical, err := CanonicalizeHomebrewInventoryContentV2(vector.Content)
	if err != nil {
		t.Fatal(err)
	}
	if string(canonical) != expected {
		t.Fatal("canonical bytes differ")
	}
	if !json.Valid(canonical) {
		t.Fatal("canonical bytes are not strict JSON")
	}
}
