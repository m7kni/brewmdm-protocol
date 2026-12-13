package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"os"
	"testing"
)

func TestEffectivePolicyV3RequiresVisibilityCapabilityAndV2Refuses(t *testing.T) {
	raw, e := os.ReadFile("../../vectors/valid/effective-policy-v2.json")
	if e != nil {
		t.Fatal(e)
	}
	var root map[string]any
	_ = json.Unmarshal(raw, &root)
	bundle := root["bundle"].(map[string]any)
	bundle["schemaId"] = EffectivePolicySchemaIDV3
	bundle["protocolVersion"] = float64(3)
	payload := bundle["payload"].(map[string]any)
	payload["schemaRevision"] = "brewmdm.effective-policy/v3"
	payload["versionLockAssignment"] = map[string]any{"schemaId": "urn:brewmdm:protocol:version-lock-assignment:v1", "schemaVersion": float64(1), "semantic": "advisory-desired-state", "requiredConsumerCapability": VisibilityCapabilityV1, "effectiveRevision": bundle["effectiveRevision"], "manifestDigest": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "snapshotId": "snapshot-1", "issuedAt": "2026-08-29T21:00:00Z"}
	payloadBytes, _ := json.Marshal(payload)
	var typedPayload EffectivePolicyPayloadV3
	_ = json.Unmarshal(payloadBytes, &typedPayload)
	canonical, _ := CanonicalizeEffectivePolicyPayloadV3(typedPayload)
	digest := sha256.Sum256(canonical)
	bundle["canonicalPayloadLength"] = float64(len(canonical))
	bundle["canonicalPayloadSha256"] = encodeBase64URL(digest[:])
	candidate, _ := json.Marshal(bundle)
	if _, e = DecodeEffectivePolicyTransportV3(candidate, nil); e == nil {
		t.Fatal("unsupported consumer accepted v3")
	}
	decoded, e := DecodeEffectivePolicyTransportV3(candidate, []string{VisibilityCapabilityV1})
	if e != nil {
		t.Fatal(e)
	}
	signed, e := BuildEffectivePolicySignedBytesV3(decoded, []string{VisibilityCapabilityV1})
	if e != nil {
		t.Fatal(e)
	}
	frames, e := parseFrames(signed, effectivePolicySignedFrames)
	if e != nil || len(frames[1]) != 1 || frames[1][0] != 3 {
		t.Fatal("v3 signed envelope did not bind protocol version 3")
	}
	if _, e = DecodeEffectivePolicyTransportV2(candidate); e == nil {
		t.Fatal("v2 decoder accepted v3")
	}

	for name, mutate := range map[string]func(map[string]any){
		"unknown outer member": func(value map[string]any) { value["unknown"] = true },
		"invalid inherited payload": func(value map[string]any) {
			value["payload"].(map[string]any)["formulae"].(map[string]any)["admission"] = "invalid"
		},
		"stale canonical digest": func(value map[string]any) { value["canonicalPayloadLength"] = float64(1) },
		"invalid signature shape": func(value map[string]any) {
			value["signatures"].([]any)[0].(map[string]any)["signature"] = "AA"
		},
	} {
		t.Run(name, func(t *testing.T) {
			var value map[string]any
			_ = json.Unmarshal(candidate, &value)
			mutate(value)
			mutation, _ := json.Marshal(value)
			if _, err := DecodeEffectivePolicyTransportV3(mutation, []string{VisibilityCapabilityV1}); err == nil {
				t.Fatal("accepted invalid v3 transport")
			}
		})
	}

	for _, tc := range []struct {
		name, from, to string
	}{
		{"fractional protocolVersion", `"protocolVersion":3`, `"protocolVersion":3.0`},
		{"exponent baselineRevision", `"baselineRevision":7`, `"baselineRevision":7e0`},
		{"negative zero baselineRevision", `"baselineRevision":7`, `"baselineRevision":-0`},
		{"fractional nested schemaVersion", `"schemaVersion":1`, `"schemaVersion":1.0`},
		{"escaped outer member name", `"protocolVersion":3`, `"\u0070rotocolVersion":3`},
		{"escaped nested member name", `"schemaVersion":1`, `"\u0073chemaVersion":1`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if bytes.Count(candidate, []byte(tc.from)) != 1 {
				t.Fatalf("%q did not match exactly once", tc.from)
			}
			mutation := bytes.Replace(candidate, []byte(tc.from), []byte(tc.to), 1)
			if _, err := DecodeEffectivePolicyTransportV3(mutation, []string{VisibilityCapabilityV1}); err == nil {
				t.Fatalf("accepted invalid v3 wire spelling %s", tc.name)
			}
		})
	}
}
