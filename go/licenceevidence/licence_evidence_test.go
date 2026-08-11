package licenceevidence

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWave19CandidateEvidenceIsStrict(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "install-candidate-licence-evidence-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeV1(valid); err != nil {
		t.Fatalf("valid vector: %v", err)
	}
	contradictory := []byte(`{"schemaId":"urn:brewmdm:protocol:install-candidate-licence-evidence:v1","protocolVersion":1,"observationId":"11111111-1111-4111-8111-111111111111","collectedAt":"2026-08-11T22:00:00.000Z","candidate":{"kind":"formula","identity":"homebrew/core/example-formula"},"closureComplete":true,"packages":[{"package":{"kind":"formula","identity":"homebrew/core/example-formula"},"direct":true,"closureDepth":1,"licenceExpression":"Apache-2.0"}]}`)
	if _, err := DecodeV1(contradictory); err == nil {
		t.Fatal("candidate evidence accepted a direct entry beyond the origin depth")
	}

	unknownMember := []byte(`{"schemaId":"urn:brewmdm:protocol:install-candidate-licence-evidence:v1","protocolVersion":1,"observationId":"11111111-1111-4111-8111-111111111111","collectedAt":"2026-08-11T22:00:00.000Z","candidate":{"kind":"formula","identity":"homebrew/core/example-formula"},"closureComplete":true,"packages":[],"installedFleetFallback":true}`)
	if _, err := DecodeV1(unknownMember); err == nil {
		t.Fatal("candidate evidence accepted installed-fleet substitution")
	}
}
