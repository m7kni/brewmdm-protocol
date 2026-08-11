package protocol

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestWave19PolicyTermsAreStrict(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-policy-terms-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeEffectivePolicyPayloadV2(valid); err != nil {
		var payload EffectivePolicyPayloadV2
		_ = json.Unmarshal(valid, &payload)
		t.Fatalf("valid vector: %v payload=%#v validPayload=%v", err, payload, validPayload(payload))
	}
	for _, raw := range []string{
		`{"schemaRevision":"brewmdm.effective-policy/v2","formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"allowedTaps":["z/repo","a/repo"]}`,
		`{"schemaRevision":"brewmdm.effective-policy/v2","formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"forbiddenLicences":["Apache-2.0 OR GPL-3.0-only"]}`,
	} {
		if _, err := DecodeEffectivePolicyPayloadV2([]byte(raw)); err == nil {
			t.Fatalf("accepted malformed Wave 19 policy terms: %s", raw)
		}
	}
}
