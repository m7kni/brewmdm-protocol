package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestInventoryCodecParity(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "inventory-codec-parity.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Base  map[string]json.RawMessage
		Cases []struct {
			Name, Record string
			Valid        bool
			Overrides    map[string]any
		}
	}
	if err := json.Unmarshal(raw, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatalf("missing inventory codec cases: %v", err)
	}
	for _, c := range corpus.Cases {
		t.Run(c.Name, func(t *testing.T) {
			var payload map[string]any
			if err := json.Unmarshal(corpus.Base[c.Record], &payload); err != nil {
				t.Fatal(err)
			}
			applyInventoryOverrides(payload, c.Overrides)
			wire, err := json.Marshal(payload)
			if err != nil {
				t.Fatal(err)
			}
			switch c.Record {
			case "homebrew-snapshot":
				_, err = DecodeHomebrewInventorySnapshotV2(wire)
			case "device-facts":
				_, err = DecodeDeviceFactsV4(wire)
			case "definitions":
				_, err = DecodeCustomAttributeDefinitionsV1(wire)
			case "values":
				_, err = DecodeCustomAttributeValuesV1(wire)
			case "dependency-edges":
				_, err = DecodeHomebrewDependencyEdgesV1(wire)
			default:
				t.Fatalf("unknown record %q", c.Record)
			}
			if c.Valid && err != nil {
				t.Fatalf("expected acceptance: %v", err)
			}
			if !c.Valid && err == nil {
				t.Fatal("expected rejection")
			}
		})
	}
}

// Objects merge; arrays and all other JSON values replace the base value.
func applyInventoryOverrides(dst, overrides map[string]any) {
	for key, value := range overrides {
		base, baseObject := dst[key].(map[string]any)
		patch, patchObject := value.(map[string]any)
		if baseObject && patchObject {
			applyInventoryOverrides(base, patch)
		} else {
			dst[key] = value
		}
	}
}
