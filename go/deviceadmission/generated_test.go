package deviceadmission

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestGeneratedLimitsMatchAuthoritativeSource(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "schema", "device-admission-limits.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var source map[string]uint64
	if err := json.Unmarshal(raw, &source); err != nil {
		t.Fatal(err)
	}
	for name, got := range map[string]uint64{
		"formatVersion":                    DeviceAdmissionFormatVersion,
		"failedProofAttempts":              DeviceAdmissionFailedProofAttempts,
		"failedProofWindowSeconds":         DeviceAdmissionFailedProofWindowSeconds,
		"activeChallengeSlotsPerDeviceKey": DeviceAdmissionActiveChallengeSlotsPerDeviceKey,
	} {
		if source[name] != got {
			t.Fatalf("generated %s differs from its source", name)
		}
	}
}
