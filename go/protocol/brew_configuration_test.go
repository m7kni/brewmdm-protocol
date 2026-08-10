package protocol

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBrewConfigurationVectorsV1(t *testing.T) {
	for _, name := range []string{"brew-configuration-v1.json", "brew-configuration-empty-v1.json"} {
		raw, _ := os.ReadFile(filepath.Join("../../vectors/valid", name))
		if _, err := DecodeBrewConfigurationV1(raw); err != nil {
			t.Fatal(name, err)
		}
	}
	for _, name := range []string{"brew-configuration-duplicate-name-v1.json", "brew-configuration-bool-for-integer-v1.json", "brew-configuration-out-of-bound-v1.json", "brew-configuration-unknown-name-v1.json", "brew-configuration-too-many-v1.json"} {
		raw, _ := os.ReadFile(filepath.Join("../../vectors/invalid", name))
		if _, err := DecodeBrewConfigurationV1(raw); err == nil {
			t.Fatal("accepted", name)
		}
	}
}
