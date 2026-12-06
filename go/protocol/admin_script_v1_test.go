package protocol

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func readAdminScriptFixture(t *testing.T, relative string, into any) {
	t.Helper()
	raw, err := os.ReadFile("../../" + relative)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

func TestAdminScriptSignedAuthorityAndBoundResultV1(t *testing.T) {
	var valid struct {
		Bundle         json.RawMessage
		Capabilities   []string
		PublicKey      string
		SignedBytesHex string
		Result         map[string]json.RawMessage
	}
	readAdminScriptFixture(t, "vectors/valid/admin-script-v1.json", &valid)
	policy, err := DecodeEffectivePolicyTransportV4(valid.Bundle, valid.Capabilities)
	if err != nil {
		t.Fatal(err)
	}
	preimage, err := BuildEffectivePolicySignedBytesV4(policy, valid.Capabilities)
	if err != nil || hex.EncodeToString(preimage) != valid.SignedBytesHex {
		t.Fatalf("signed bytes do not match the independent vector: %v", err)
	}
	if ok, err := VerifyEffectivePolicySignatureV4(valid.PublicKey, policy.Signatures[0].Signature, policy, valid.Capabilities); err != nil || !ok {
		t.Fatalf("signature refused: %v", err)
	}
	if _, err := DecodeEffectivePolicyTransportV4(valid.Bundle, []string{deviceauthv2.VersionCeilingsEnforcementCapabilityV1}); err == nil {
		t.Fatal("accepted authority without script capability")
	}
	tampered := bytes.Replace(valid.Bundle, []byte("Synthetic inert"), []byte("Modified inert"), 1)
	if _, err := DecodeEffectivePolicyTransportV4(tampered, valid.Capabilities); err == nil {
		t.Fatal("accepted changed source under original digest")
	}
	candidate := []byte(`{"schemaId":"urn:brewmdm:protocol:reader-capability-candidate:v2","deviceId":"10000000-0000-4000-8000-000000000001","keyId":"10000000-0000-4000-8000-000000000002","readerCapabilities":["admin-script-policy/v1","version-ceilings-enforcement/v1"]}`)
	if c, err := deviceauthv2.DecodeReaderCapabilityCandidateV2(candidate); err != nil || len(c.ReaderCapabilities) != 2 || c.ReaderCapabilities[0] != deviceauthv2.AdminScriptPolicyCapabilityV1 {
		t.Fatalf("candidate did not carry script capability: %v", err)
	}
	decode := func(t *testing.T, overrides map[string]json.RawMessage) (AdminScriptResultV1, error) {
		t.Helper()
		result := make(map[string]json.RawMessage)
		for k, v := range valid.Result {
			result[k] = v
		}
		for k, v := range overrides {
			result[k] = v
		}
		raw, err := json.Marshal(result)
		if err != nil {
			t.Fatal(err)
		}
		return DecodeAdminScriptResultV1(raw)
	}
	accepted, err := decode(t, nil)
	if err != nil || accepted.Attribute == nil || accepted.Attribute.Value != "$(literal-data)" || ValidateAdminScriptResultContextV1(accepted, policy) != nil {
		t.Fatalf("valid masked result or inert attribute refused: %v", err)
	}
	var invalid struct {
		Policies []struct {
			ID     string
			Bundle json.RawMessage
		}
		Results []struct {
			ID          string
			WireInvalid bool
			Overrides   map[string]json.RawMessage
		}
	}
	readAdminScriptFixture(t, "vectors/invalid/admin-script-v1.json", &invalid)
	for _, c := range invalid.Policies {
		t.Run(c.ID, func(t *testing.T) {
			if _, err := DecodeEffectivePolicyTransportV4(c.Bundle, valid.Capabilities); err == nil {
				t.Fatal("accepted independently digested invalid authority")
			}
		})
	}
	for _, c := range invalid.Results {
		t.Run(c.ID, func(t *testing.T) {
			decoded, err := decode(t, c.Overrides)
			if c.WireInvalid {
				if err == nil {
					t.Fatal("accepted invalid result wire shape")
				}
			} else if err != nil || ValidateAdminScriptResultContextV1(decoded, policy) == nil {
				t.Fatalf("wanted refusal at binding, not decode: %v", err)
			}
		})
	}
	var limits struct {
		MaximumOutput int `json:"maximumOutputUtf8Bytes"`
		SourceBytes   int `json:"sourceUtf8Bytes"`
		ResultIngress int `json:"resultOuterIngressBytes"`
	}
	readAdminScriptFixture(t, "schema/admin-script-limits.v1.json", &limits)
	output := strings.Repeat("x", limits.MaximumOutput-2)
	for _, extra := range []string{"", "x"} {
		stdout, _ := json.Marshal(output + extra)
		_, err := decode(t, map[string]json.RawMessage{"stdout": stdout, "stderr": []byte(`"é"`)})
		if (err != nil) != (extra != "") {
			t.Fatalf("combined UTF-8 output bound off at %d + %d", limits.MaximumOutput, len(extra))
		}
		policy.Payload.AdminScripts[0].Source = strings.Repeat("s", limits.SourceBytes-2) + "é" + extra
		if _, err := CanonicalizeEffectivePolicyPayloadV4(policy.Payload); (err != nil) != (extra != "") {
			t.Fatalf("UTF-8 source bound off at %d + %d", limits.SourceBytes, len(extra))
		}
	}
	raw, err := json.Marshal(valid.Result)
	if err != nil {
		t.Fatal(err)
	}
	padded := append(raw, bytes.Repeat([]byte(" "), limits.ResultIngress-len(raw))...)
	if _, err := DecodeAdminScriptResultV1(padded); err != nil {
		t.Fatal("refused exact ingress bound", err)
	}
	if _, err := DecodeAdminScriptResultV1(append(padded, ' ')); err == nil {
		t.Fatal("accepted over ingress bound")
	}
}
