package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type homebrewMirrorInvalidVectorV1 struct {
	Name   string          `json:"name"`
	Value  json.RawMessage `json:"value"`
	Recipe *struct {
		Field  string `json:"field"`
		Path   string `json:"path"`
		Repeat string `json:"repeat"`
		Count  int    `json:"count"`
	} `json:"recipe"`
}

func TestHomebrewMirrorConfigurationV1SharedValidVector(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-mirror-configuration-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	value, err := DecodeHomebrewMirrorConfigurationV1(raw)
	if err != nil {
		t.Fatal(err)
	}
	if value.APIBaseURL != "https://mirror.internal.example:8443/homebrew/api" ||
		value.ArtifactBaseURL != "https://10.20.30.40/homebrew/v2" {
		t.Fatalf("decoded coordinates = %#v", value)
	}
	encoded, err := EncodeHomebrewMirrorConfigurationV1(value)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeHomebrewMirrorConfigurationV1(encoded)
	if err != nil {
		t.Fatal(err)
	}
	if decoded != value {
		t.Fatalf("round-trip changed value: got %#v want %#v", decoded, value)
	}
	if !ValidHomebrewMirrorURLV1("https://[2001:db8::1]:9443/homebrew/v2") {
		t.Fatal("accepted URL helper rejected a canonical IPv6 coordinate")
	}
}

func TestHomebrewMirrorConfigurationV1RejectsSharedInvalidVectors(t *testing.T) {
	validRaw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "homebrew-mirror-configuration-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var baseline map[string]any
	if err := json.Unmarshal(validRaw, &baseline); err != nil {
		t.Fatal(err)
	}
	invalidRaw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "homebrew-mirror-configuration-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []homebrewMirrorInvalidVectorV1 `json:"cases"`
	}
	if err := json.Unmarshal(invalidRaw, &corpus); err != nil {
		t.Fatal(err)
	}
	for _, item := range corpus.Cases {
		t.Run(item.Name, func(t *testing.T) {
			candidate := item.Value
			if item.Recipe != nil {
				mutated := make(map[string]any, len(baseline))
				for key, value := range baseline {
					mutated[key] = value
				}
				mutated[item.Recipe.Field] = item.Recipe.Path + strings.Repeat(item.Recipe.Repeat, item.Recipe.Count)
				candidate, err = json.Marshal(mutated)
				if err != nil {
					t.Fatal(err)
				}
			}
			if len(candidate) == 0 {
				t.Fatal("invalid vector has neither value nor recipe")
			}
			if _, err := DecodeHomebrewMirrorConfigurationV1(candidate); err == nil {
				t.Fatal("accepted invalid shared vector")
			}
		})
	}
}

func TestHomebrewMirrorConfigurationV1RejectsDuplicateMembers(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "homebrew-mirror-configuration-duplicate-key.raw"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeHomebrewMirrorConfigurationV1(raw); err == nil {
		t.Fatal("accepted duplicate member")
	}
}
