package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

type repositoryVectorV2 struct {
	Bundle                        EffectivePolicyBundleV2 `json:"bundle"`
	Bootstrap                     PolicyTrustBootstrapV2  `json:"bootstrap"`
	Transition                    PolicyTrustTransitionV2 `json:"transition"`
	RootPublicKey                 string                  `json:"rootPublicKey"`
	NextRootPublicKey             string                  `json:"nextRootPublicKey"`
	UpgradeSafetyCanonicalization struct {
		Payload                EffectivePolicyPayloadV2 `json:"payload"`
		CanonicalPayload       string                   `json:"canonicalPayload"`
		CanonicalPayloadSHA256 string                   `json:"canonicalPayloadSha256"`
		CanonicalPayloadLength uint64                   `json:"canonicalPayloadLength"`
	} `json:"upgradeSafetyCanonicalization"`
}

type invalidVectorCorpusV2 struct {
	Cases []struct {
		ID          string          `json:"id"`
		Operation   string          `json:"operation"`
		Field       string          `json:"field"`
		Value       json.RawMessage `json:"value"`
		PairedField string          `json:"pairedField"`
		PairedValue json.RawMessage `json:"pairedValue"`
		Payload     string          `json:"payload"`
		Mutation    string          `json:"mutation"`
		Source      json.RawMessage `json:"source"`
		DropBytes   int             `json:"dropBytes"`
		AppendHex   string          `json:"appendHex"`
	} `json:"cases"`
	Payloads map[string]json.RawMessage `json:"payloads"`
}

func loadRepositoryVectorV2(t *testing.T) repositoryVectorV2 {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector repositoryVectorV2
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

func TestEffectivePolicyUpgradeSafetySharedCanonicalization(t *testing.T) {
	vector := loadRepositoryVectorV2(t).UpgradeSafetyCanonicalization
	encoded, err := CanonicalizeEffectivePolicyPayloadV2(vector.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if string(encoded) != vector.CanonicalPayload {
		t.Fatalf("canonical payload differs\nwant %s\ngot  %s", vector.CanonicalPayload, encoded)
	}
	if uint64(len(encoded)) != vector.CanonicalPayloadLength {
		t.Fatalf("canonical payload length differs: want %d, got %d", vector.CanonicalPayloadLength, len(encoded))
	}
	digest := sha256.Sum256(encoded)
	if encodeBase64URL(digest[:]) != vector.CanonicalPayloadSHA256 {
		t.Fatalf("canonical payload digest differs")
	}

	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var invalid invalidVectorCorpusV2
	if err := json.Unmarshal(raw, &invalid); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"upgrade-safety-blocking-behavior-unknown",
		"upgrade-safety-packages-null",
		"upgrade-safety-blocking-processes-null",
	} {
		negative, ok := invalid.Payloads[name]
		if !ok {
			t.Fatalf("missing shared upgrade-safety negative payload %s", name)
		}
		if _, err := DecodeEffectivePolicyPayloadV2(negative); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("accepted invalid shared upgrade-safety payload %s: %v", name, err)
		}
	}
}

func TestEffectivePolicyV2MatchesRepositoryVector(t *testing.T) {
	bytes, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bundle struct {
			InstanceID, DeviceID, CanonicalPayloadSha256                                           string
			BaselineRevision, EffectiveRevision, SigningKeyEpoch, IssuedAt, CanonicalPayloadLength uint64
		} `json:"bundle"`
		SignedEnvelope struct{ SignedBytesHex string } `json:"signedEnvelope"`
	}
	if err := json.Unmarshal(bytes, &vector); err != nil {
		t.Fatal(err)
	}
	signed, err := BuildEffectivePolicySignedBytesV2(EffectivePolicySignedEnvelopeV2{
		InstanceID: vector.Bundle.InstanceID, DeviceID: vector.Bundle.DeviceID,
		BaselineRevision: vector.Bundle.BaselineRevision, EffectiveRevision: vector.Bundle.EffectiveRevision,
		SigningKeyEpoch: vector.Bundle.SigningKeyEpoch, IssuedAt: vector.Bundle.IssuedAt,
		CanonicalPayloadSHA256: vector.Bundle.CanonicalPayloadSha256, CanonicalPayloadLength: vector.Bundle.CanonicalPayloadLength,
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", signed); got != vector.SignedEnvelope.SignedBytesHex {
		t.Fatalf("signed bytes differ\nwant %s\ngot  %s", vector.SignedEnvelope.SignedBytesHex, got)
	}
	parsed, err := parseEffectivePolicySignedBytesV2(signed)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.InstanceID != vector.Bundle.InstanceID || parsed.DeviceID != vector.Bundle.DeviceID {
		t.Fatal("instance or device identity changed while parsing")
	}
}

func TestEffectivePolicyV2DecodesAndVerifiesAllRepositoryVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bundle        EffectivePolicyBundleV2 `json:"bundle"`
		Bootstrap     PolicyTrustBootstrapV2  `json:"bootstrap"`
		Transition    PolicyTrustTransitionV2 `json:"transition"`
		RootPublicKey string                  `json:"rootPublicKey"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	transport, err := json.Marshal(vector.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	bundle, err := DecodeEffectivePolicyTransportV2(transport)
	if err != nil {
		t.Fatalf("decode bundle: %v", err)
	}
	if verified, err := VerifyEffectivePolicySignatureV2(vector.RootPublicKey, bundle.Signatures[0].Signature, EffectivePolicySignedEnvelopeV2{InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, BaselineRevision: bundle.BaselineRevision, EffectiveRevision: bundle.EffectiveRevision, SigningKeyEpoch: bundle.SigningKeyEpoch, IssuedAt: bundle.IssuedAt, CanonicalPayloadSHA256: bundle.CanonicalPayloadSHA256, CanonicalPayloadLength: bundle.CanonicalPayloadLength}); err != nil || !verified {
		t.Fatal("valid bundle did not verify")
	}
	bootstrapRaw, _ := json.Marshal(vector.Bootstrap)
	bootstrap, err := DecodePolicyTrustBootstrapTransportV2(bootstrapRaw)
	if err != nil {
		t.Fatalf("decode bootstrap: %v", err)
	}
	if verified, err := VerifyPolicyTrustBootstrapSignatureV2(bootstrap); err != nil || !verified {
		t.Fatal("valid bootstrap did not verify")
	}
	transitionRaw, _ := json.Marshal(vector.Transition)
	transition, err := DecodePolicyTrustTransitionTransportV2(transitionRaw)
	if err != nil {
		t.Fatalf("decode transition: %v", err)
	}
	if verified, err := VerifyPolicyTrustTransitionV2(vector.RootPublicKey, transition); err != nil || !verified {
		t.Fatal("valid transition did not verify")
	}
}

func TestEffectivePolicyV2RawIngressIsByteFirstAndStrict(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bundle EffectivePolicyBundleV2 `json:"bundle"`
	}
	if err := json.Unmarshal(valid, &vector); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(vector.Bundle)
	for _, mutation := range [][]byte{
		append([]byte{0xef, 0xbb, 0xbf}, raw...),
		[]byte(`{"schemaId":"urn:brewmdm:protocol:effective-policy:v2","schemaId":"urn:brewmdm:protocol:effective-policy:v2"}`),
		[]byte(`{"x":"\ud800"}`),
		[]byte(`{"x":"` + string([]byte{0xc3, 0x28}) + `"}`),
		[]byte(`[[[[[[[[[null]]]]]]]]]`),
		append(raw, []byte("x")...),
		bytes.Repeat([]byte(" "), int(effectivePolicyOuterIngressBytes)+1),
	} {
		if _, err := DecodeEffectivePolicyTransportV2(mutation); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("accepted malformed ingress %q: %v", mutation[:min(len(mutation), 30)], err)
		}
	}
	var shaped map[string]any
	if err := json.Unmarshal(raw, &shaped); err != nil {
		t.Fatal(err)
	}
	delete(shaped, "baselineRevision")
	missing, _ := json.Marshal(shaped)
	if _, err := DecodeEffectivePolicyTransportV2(missing); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("accepted missing required zero-value numeric field: %v", err)
	}
	if err := json.Unmarshal(raw, &shaped); err != nil {
		t.Fatal(err)
	}
	shaped["payload"].(map[string]any)["formulae"].(map[string]any)["unexpected"] = true
	unknown, _ := json.Marshal(shaped)
	if _, err := DecodeEffectivePolicyTransportV2(unknown); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("accepted recursive unknown key: %v", err)
	}
}

func TestJSONPreflightAcceptsCompleteEscapesAndSurrogatePairs(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte(`{"key":"\u0061"}`),
		[]byte(`{"key":"\ud83d\ude00"}`),
	} {
		preflight := jsonPreflight{raw: raw}
		if err := preflight.run(); err != nil {
			t.Fatalf("rejected legal JSON string %s: %v", raw, err)
		}
	}
}

func TestEffectivePolicyV2RefusesNonCanonicalIntegerSpellingsAndEscapedMemberNames(t *testing.T) {
	vector := loadRepositoryVectorV2(t)
	replaceOnce := func(raw []byte, from, to string) []byte {
		t.Helper()
		if bytes.Count(raw, []byte(from)) != 1 {
			t.Fatalf("%q did not match exactly once", from)
		}
		return bytes.Replace(raw, []byte(from), []byte(to), 1)
	}

	bundleRaw, err := json.Marshal(vector.Bundle)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeEffectivePolicyTransportV2(bundleRaw); err != nil {
		t.Fatalf("valid v2 bundle control refused: %v", err)
	}
	escapedValue := replaceOnce(
		bundleRaw,
		`"schemaRevision":"brewmdm.effective-policy/v2"`,
		`"schemaRevision":"brewmdm.\u0065ffective-policy/v2"`,
	)
	if _, err := DecodeEffectivePolicyTransportV2(escapedValue); err != nil {
		t.Fatalf("escaped string value in v2 bundle refused: %v", err)
	}
	for _, tc := range []struct {
		name, from, to string
	}{
		{"baselineRevision-exponent", `"baselineRevision":7`, `"baselineRevision":7e0`},
		{"baselineRevision-fraction", `"baselineRevision":7`, `"baselineRevision":7.0`},
		{"baselineRevision-negative-zero", `"baselineRevision":7`, `"baselineRevision":-0`},
		{"baselineRevision-fractional", `"baselineRevision":7`, `"baselineRevision":7.5`},
		{"baselineRevision-negative-exponent", `"baselineRevision":7`, `"baselineRevision":7e-1`},
		{"baselineRevision-over-safe-integer", `"baselineRevision":7`, `"baselineRevision":9007199254740992`},
		{"baselineRevision-huge-exponent", `"baselineRevision":7`, `"baselineRevision":1e1000000000`},
		{"baselineRevision-tiny-exponent", `"baselineRevision":7`, `"baselineRevision":1e-1000000000`},
		{"baselineRevision-underflow-exponent", `"baselineRevision":7`, `"baselineRevision":1e-9223372036854775808`},
		{"effectiveRevision-exponent", `"effectiveRevision":11`, `"effectiveRevision":1.1e1`},
		{"signingKeyEpoch-fraction", `"signingKeyEpoch":3`, `"signingKeyEpoch":3.0`},
		{"issuedAt-exponent", `"issuedAt":1785753600`, `"issuedAt":17857536e2`},
		{"canonicalPayloadLength-fraction", `"canonicalPayloadLength":195`, `"canonicalPayloadLength":195.0`},
		{"signature-epoch-exponent", `"epoch":3`, `"epoch":3e0`},
		{"escaped-envelope-member-name", `"signingKeyEpoch":3`, `"\u0073igningKeyEpoch":3`},
		{"escaped-nested-member-name", `"formulae":{"admission":"open"`, `"formulae":{"\u0061dmission":"open"`},
	} {
		candidate := replaceOnce(bundleRaw, tc.from, tc.to)
		if _, err := DecodeEffectivePolicyTransportV2(candidate); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("%s: accepted invalid v2 bundle spelling: %v", tc.name, err)
		}
	}

	payloadRaw, err := json.Marshal(vector.UpgradeSafetyCanonicalization.Payload)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeEffectivePolicyPayloadV2(payloadRaw); err != nil {
		t.Fatalf("valid v2 payload control refused: %v", err)
	}
	for _, tc := range []struct {
		name, from, to string
	}{
		{"payload-startMinute-fraction", `"startMinute":60`, `"startMinute":60.0`},
		{"payload-startMinute-exponent", `"startMinute":60`, `"startMinute":60e0`},
		{"payload-startMinute-negative-zero", `"startMinute":60`, `"startMinute":-0`},
		{"payload-deadlineAt-fraction", `"deadlineAt":1785753600`, `"deadlineAt":1785753600.0`},
		{"payload-escaped-member-name", `"schemaRevision":`, `"\u0073chemaRevision":`},
		{"payload-escaped-nested-member-name", `"startMinute":60`, `"\u0073tartMinute":60`},
	} {
		candidate := replaceOnce(payloadRaw, tc.from, tc.to)
		if _, err := DecodeEffectivePolicyPayloadV2(candidate); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("%s: accepted invalid v2 payload spelling: %v", tc.name, err)
		}
	}

	bootstrapRaw, err := json.Marshal(vector.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodePolicyTrustBootstrapTransportV2(bootstrapRaw); err != nil {
		t.Fatalf("valid v2 bootstrap control refused: %v", err)
	}
	for _, tc := range []struct {
		name, from, to string
	}{
		{"bootstrap-authority-fraction", `"deviceAuthorityVersion":9`, `"deviceAuthorityVersion":9.0`},
		{"bootstrap-epoch-exponent", `"policyKeyEpoch":3`, `"policyKeyEpoch":3e0`},
		{"bootstrap-escaped-member-name", `"policyKeyEpoch":3`, `"\u0070olicyKeyEpoch":3`},
	} {
		candidate := replaceOnce(bootstrapRaw, tc.from, tc.to)
		if _, err := DecodePolicyTrustBootstrapTransportV2(candidate); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("%s: accepted invalid v2 bootstrap spelling: %v", tc.name, err)
		}
	}

	transitionRaw, err := json.Marshal(vector.Transition)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodePolicyTrustTransitionTransportV2(transitionRaw); err != nil {
		t.Fatalf("valid v2 transition control refused: %v", err)
	}
	for _, tc := range []struct {
		name, from, to string
	}{
		{"transition-current-fraction", `"currentKeyEpoch":3`, `"currentKeyEpoch":3.0`},
		{"transition-next-exponent", `"nextKeyEpoch":4`, `"nextKeyEpoch":4e0`},
		{"transition-escaped-member-name", `"nextKeyEpoch":4`, `"\u006eextKeyEpoch":4`},
	} {
		candidate := replaceOnce(transitionRaw, tc.from, tc.to)
		if _, err := DecodePolicyTrustTransitionTransportV2(candidate); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("%s: accepted invalid v2 transition spelling: %v", tc.name, err)
		}
	}
}

func TestEffectivePolicyV2PreflightLimitBoundaries(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, length := range []uint64{effectivePolicyOuterIngressBytes - 1, effectivePolicyOuterIngressBytes} {
		raw := append(append([]byte(nil), valid...), bytes.Repeat([]byte(" "), int(length)-len(valid))...)
		preflight := jsonPreflight{raw: raw}
		if err := preflight.run(); err != nil {
			t.Fatalf("rejected ingress boundary %d: %v", length, err)
		}
	}
	over := append(append([]byte(nil), valid...), bytes.Repeat([]byte(" "), int(effectivePolicyOuterIngressBytes)+1-len(valid))...)
	if _, err := DecodeEffectivePolicyTransportV2(over); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("accepted ingress over-limit: %v", err)
	}

	for depth, wantValid := range map[int]bool{int(effectivePolicyNestingDepth): true, int(effectivePolicyNestingDepth) + 1: false} {
		raw := []byte(strings.Repeat("[", depth) + "null" + strings.Repeat("]", depth))
		preflight := jsonPreflight{raw: raw}
		if (preflight.run() == nil) != wantValid {
			t.Fatalf("unexpected depth result %d", depth)
		}
	}
	for scalarNodes, wantValid := range map[int]bool{int(effectivePolicyAggregateJsonNodes) - 1: true, int(effectivePolicyAggregateJsonNodes): false} {
		raw := []byte("[" + strings.TrimSuffix(strings.Repeat("null,", scalarNodes), ",") + "]")
		preflight := jsonPreflight{raw: raw}
		if (preflight.run() == nil) != wantValid {
			t.Fatalf("unexpected node result %d", scalarNodes)
		}
	}
}

func TestEffectivePolicyV2ExecutesApplicableRawInvalidVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Cases []struct {
			ID        string          `json:"id"`
			Operation string          `json:"operation"`
			Value     json.RawMessage `json:"value"`
			Source    json.RawMessage `json:"source"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	count := 0
	for _, entry := range vector.Cases {
		switch entry.Operation {
		case "decode-base64url":
			var value string
			_ = json.Unmarshal(entry.Value, &value)
			if _, err := decodeBase64URL(value); !errors.Is(err, ErrInvalidProtocol) {
				t.Fatalf("%s: %v", entry.ID, err)
			}
			continue
		case "validate-signature":
			var value string
			_ = json.Unmarshal(entry.Value, &value)
			if _, err := decodeP1363Signature(value); !errors.Is(err, ErrInvalidProtocol) {
				t.Fatalf("%s: %v", entry.ID, err)
			}
			continue
		case "validate-public-key":
			var value string
			_ = json.Unmarshal(entry.Value, &value)
			if _, err := decodeP256PublicKey(value); !errors.Is(err, ErrInvalidProtocol) {
				t.Fatalf("%s: %v", entry.ID, err)
			}
			continue
		case "evaluate", "validate-payload", "evaluate-resolved-collection", "compare-local-state", "validate-pinned-trust", "verify-effective-policy", "validate-local-trust", "validate-bootstrap-context":
			continue // Frozen Go API deliberately has no evaluator, monotonic, or client trust-state surface.
		case "decode-effective-policy-raw":
		default:
			continue
		}
		count++
		var source struct {
			Kind, Text, Hex                  string
			Depth, ScalarNodes, EncodedBytes int
		}
		if err := json.Unmarshal(entry.Source, &source); err != nil {
			t.Fatalf("%s: %v", entry.ID, err)
		}
		var input []byte
		switch source.Kind {
		case "literal-utf8":
			input = []byte(source.Text)
		case "hex-bytes":
			input, err = hex.DecodeString(source.Hex)
		case "nested-arrays":
			input = []byte(strings.Repeat("[", source.Depth) + "null" + strings.Repeat("]", source.Depth))
		case "flat-null-array":
			input = []byte("[" + strings.TrimSuffix(strings.Repeat("null,", source.ScalarNodes), ",") + "]")
		case "generated-spaces":
			input = bytes.Repeat([]byte(" "), source.EncodedBytes)
		default:
			t.Fatalf("%s: unsupported raw source %q", entry.ID, source.Kind)
		}
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeEffectivePolicyTransportV2(input); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("%s: accepted invalid raw input: %v", entry.ID, err)
		}
	}
	if count == 0 {
		t.Fatal("no applicable raw invalid vectors executed")
	}
}

func TestEffectivePolicyV2RejectsPayloadAndNumericDrift(t *testing.T) {
	valid, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bundle EffectivePolicyBundleV2 `json:"bundle"`
	}
	if err := json.Unmarshal(valid, &vector); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*EffectivePolicyBundleV2){
		func(v *EffectivePolicyBundleV2) { v.CanonicalPayloadLength++ },
		func(v *EffectivePolicyBundleV2) { v.Payload.Formulae.Allowed = []string{"homebrew/core/git"} },
		func(v *EffectivePolicyBundleV2) {
			v.Payload.Formulae.Required = []string{"homebrew/core/zlib", "homebrew/core/git"}
		},
		func(v *EffectivePolicyBundleV2) { v.BaselineRevision = effectivePolicyMaximumSafeInteger + 1 },
	} {
		candidate := vector.Bundle
		mutate(&candidate)
		raw, _ := json.Marshal(candidate)
		if _, err := DecodeEffectivePolicyTransportV2(raw); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("accepted semantic drift: %v", err)
		}
	}
}

func TestEffectivePolicyV2PublicSignatureCountBoundary(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bundle EffectivePolicyBundleV2 `json:"bundle"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for count, accepted := range map[int]bool{int(effectivePolicySignaturesMaxItems): true, int(effectivePolicySignaturesMaxItems) + 1: false} {
		candidate := vector.Bundle
		candidate.Signatures = make([]EffectivePolicySignatureV2, count)
		for index := range candidate.Signatures {
			candidate.Signatures[index] = EffectivePolicySignatureV2{Epoch: uint64(index), Signature: vector.Bundle.Signatures[0].Signature}
		}
		candidate.SigningKeyEpoch = uint64(count - 1)
		encoded, _ := json.Marshal(candidate)
		_, err := DecodeEffectivePolicyTransportV2(encoded)
		if (err == nil) != accepted {
			t.Fatalf("signature count %d: %v", count, err)
		}
	}
}

func TestEffectivePolicyV2SignedSubstitutionsFailTheNamedVerifier(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bundle        EffectivePolicyBundleV2 `json:"bundle"`
		RootPublicKey string                  `json:"rootPublicKey"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for _, mutate := range []func(*EffectivePolicyBundleV2){
		func(value *EffectivePolicyBundleV2) { value.InstanceID = "ffffffff-ffff-ffff-ffff-ffffffffffff" },
		func(value *EffectivePolicyBundleV2) { value.DeviceID = "ffffffff-ffff-ffff-ffff-ffffffffffff" },
		func(value *EffectivePolicyBundleV2) { value.BaselineRevision++ },
		func(value *EffectivePolicyBundleV2) { value.EffectiveRevision++ },
		func(value *EffectivePolicyBundleV2) { value.SigningKeyEpoch++; value.Signatures[0].Epoch++ },
		func(value *EffectivePolicyBundleV2) { value.IssuedAt++ },
	} {
		candidate := vector.Bundle
		mutate(&candidate)
		envelope := EffectivePolicySignedEnvelopeV2{InstanceID: candidate.InstanceID, DeviceID: candidate.DeviceID, BaselineRevision: candidate.BaselineRevision, EffectiveRevision: candidate.EffectiveRevision, SigningKeyEpoch: candidate.SigningKeyEpoch, IssuedAt: candidate.IssuedAt, CanonicalPayloadSHA256: candidate.CanonicalPayloadSHA256, CanonicalPayloadLength: candidate.CanonicalPayloadLength}
		if verified, err := VerifyEffectivePolicySignatureV2(vector.RootPublicKey, candidate.Signatures[0].Signature, envelope); err != nil || verified {
			t.Fatalf("accepted signed substitution: %v", err)
		}
	}
}

// This pins the signature-only API boundary, not CP context authorization.
// CP must compare its persisted enrollment coordinates after signature verification.
func TestPolicyTrustV2SplitOriginSignaturesAreNotContextAuthority(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		SplitOriginBootstrap struct {
			Cases []struct {
				ID             string          `json:"id"`
				Accepted       bool            `json:"accepted"`
				Bootstrap      json.RawMessage `json:"bootstrap"`
				SignedBytesHex string          `json:"signedBytesHex"`
			} `json:"cases"`
		} `json:"splitOriginBootstrap"`
	}
	mustUnmarshal(t, raw, &vector)
	if len(vector.SplitOriginBootstrap.Cases) == 0 {
		t.Fatal("missing signed split-origin cases")
	}
	for _, entry := range vector.SplitOriginBootstrap.Cases {
		t.Run(entry.ID, func(t *testing.T) {
			bootstrap, err := DecodePolicyTrustBootstrapTransportV2(entry.Bootstrap)
			if err != nil {
				t.Fatal(err)
			}
			framed, err := BuildPolicyTrustBootstrapSignedBytesV2(bootstrap)
			if err != nil || hex.EncodeToString(framed) != entry.SignedBytesHex {
				t.Fatalf("split-origin signed frames differ: %v", err)
			}
			if verified, err := VerifyPolicyTrustBootstrapSignatureV2(bootstrap); err != nil || !verified {
				t.Fatalf("wrong-context negatives must still have VALID signatures: %v", err)
			}
			// Fixed local context, never copied from the response or approval URL.
			if matches := bootstrap.CanonicalOrigin == "https://device.brewmdm.example"; matches != entry.Accepted {
				t.Fatal("signature success did not establish the expected API origin")
			}
		})
	}
}

func TestCanonicalHTTPSOriginV2PublicPredicateUsesBootstrapGrammar(t *testing.T) {
	bootstrap := loadRepositoryVectorV2(t).Bootstrap
	rawLimits, err := os.ReadFile(filepath.Join("..", "..", "schema", "effective-policy-limits.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var limits struct {
		CanonicalOriginUtf8Bytes int `json:"canonicalOriginUtf8Bytes"`
	}
	mustUnmarshal(t, rawLimits, &limits)
	if limits.CanonicalOriginUtf8Bytes != int(policyTrustBootstrapCanonicalOriginMaxLength) {
		t.Fatal("bootstrap origin limit differs from normative limits file")
	}
	for _, entry := range []struct {
		origin string
		valid  bool
	}{
		{"https://device.brewmdm.example", true},
		{"https://device.brewmdm.example:8443", true},
		{"https://device.brewmdm.example:443", false},
		{"https://device.brewmdm.example:0443", false},
		{"https://device.brewmdm.example:65536", false},
		{"https://DEVICE.brewmdm.example", false},
		{"https://device.brewmdm.example/", false},
		{"https://user@device.brewmdm.example", false},
		{"https://device.brewmdm.example?code=1", false},
		{"https://device.brewmdm.example#fragment", false},
		{"https://-device.example", false},
		{"https://device..example", false},
		{canonicalOriginOfLength(limits.CanonicalOriginUtf8Bytes - 1), true},
		{canonicalOriginOfLength(limits.CanonicalOriginUtf8Bytes), true},
		{canonicalOriginOfLength(limits.CanonicalOriginUtf8Bytes + 1), false},
	} {
		bootstrap.CanonicalOrigin = entry.origin
		_, err := BuildPolicyTrustBootstrapSignedBytesV2(bootstrap)
		if IsCanonicalHTTPSOriginV2(entry.origin) != entry.valid || (err == nil) != entry.valid {
			t.Fatalf("predicate/bootstrap must enforce canonical grammar for %q", entry.origin)
		}
	}
}

func TestPolicyTrustV2SignedSubstitutionsFailNamedVerifiers(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bootstrap     PolicyTrustBootstrapV2  `json:"bootstrap"`
		Transition    PolicyTrustTransitionV2 `json:"transition"`
		RootPublicKey string                  `json:"rootPublicKey"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	bootstrap := vector.Bootstrap
	bootstrap.PolicyRootFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
	if _, err := DecodePolicyTrustBootstrapTransportV2(mustJSON(t, bootstrap)); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("bootstrap fingerprint substitution: %v", err)
	}
	for _, mutate := range []func(*PolicyTrustTransitionV2){
		func(value *PolicyTrustTransitionV2) {
			value.CurrentKeyFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		},
		func(value *PolicyTrustTransitionV2) { value.NextPolicyRootPublicKey = vector.RootPublicKey },
		func(value *PolicyTrustTransitionV2) {
			value.NextKeyFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		},
		func(value *PolicyTrustTransitionV2) { value.NextKeyEpoch++ },
		func(value *PolicyTrustTransitionV2) {
			value.NewKeyProof = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
		},
	} {
		candidate := vector.Transition
		mutate(&candidate)
		decoded, err := DecodePolicyTrustTransitionTransportV2(mustJSON(t, candidate))
		if err == nil {
			if verified, verifyErr := VerifyPolicyTrustTransitionV2(vector.RootPublicKey, decoded); verifyErr == nil && verified {
				t.Fatal("accepted transition substitution")
			}
		}
	}
}

func mustJSON(t *testing.T, value any) []byte {
	t.Helper()
	encoded, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return encoded
}

func TestEffectivePolicyV2RejectsOffCurveAndHighSSignatures(t *testing.T) {
	if _, err := decodeP256PublicKey("BFZAT9TlAGdaXki3RPVKk2jqoMnKUO7cVyDc_ju0lGksVpyNh1XoJDo6BSQVNXZs8ZmpbgcSS1_wfqHKMAhmQoo"); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("off-curve key: %v", err)
	}
	if _, err := decodeP1363Signature("AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAF_____gAAAAH__________3nN9VtOLz0J53OVhfjGSqQ"); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("high-S signature: %v", err)
	}
}

func TestPolicyTrustV2RejectsMalformedOriginsAndContextSubstitution(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bootstrap  PolicyTrustBootstrapV2  `json:"bootstrap"`
		Transition PolicyTrustTransitionV2 `json:"transition"`
	}
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	for _, origin := range []string{"https://control.brewmdm.example:443", "https://control.brewmdm.example:0443", "https://-control.example", "https://control-.example", "https://control..example", "https://control.example:65536"} {
		candidate := vector.Bootstrap
		candidate.CanonicalOrigin = origin
		if _, err := BuildPolicyTrustBootstrapSignedBytesV2(candidate); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("accepted invalid canonical origin %q: %v", origin, err)
		}
	}
	mutated := vector.Bootstrap
	mutated.DeviceAuthorityVersion++
	if verified, err := VerifyPolicyTrustBootstrapSignatureV2(mutated); err != nil || verified {
		t.Fatal("accepted substituted bootstrap frame")
	}
	transition := vector.Transition
	transition.NextKeyEpoch += 1
	if _, err := BuildPolicyTrustTransitionSignedBytesV2(transition); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("accepted non-successor epoch: %v", err)
	}
}

func min(a, b int) int {
	if a < b {
		return a
	}
	return b
}

func TestPolicyTrustV2MatchesRepositoryVectors(t *testing.T) {
	bytes, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Bootstrap             PolicyTrustBootstrapV2                                   `json:"bootstrap"`
		Transition            PolicyTrustTransitionV2                                  `json:"transition"`
		BootstrapSignedBytes  struct{ SignedBytesHex string }                          `json:"bootstrapSignedBytes"`
		TransitionSignedBytes struct{ RootSignedBytesHex, NewKeyProofBytesHex string } `json:"transitionSignedBytes"`
	}
	if err := json.Unmarshal(bytes, &vector); err != nil {
		t.Fatal(err)
	}
	bootstrap, err := BuildPolicyTrustBootstrapSignedBytesV2(vector.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", bootstrap); got != vector.BootstrapSignedBytes.SignedBytesHex {
		t.Fatal("bootstrap vector mismatch")
	}
	root, err := BuildPolicyTrustTransitionSignedBytesV2(vector.Transition)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", root); got != vector.TransitionSignedBytes.RootSignedBytesHex {
		t.Fatal("transition root vector mismatch")
	}
	proof, err := BuildPolicyTrustTransitionNewKeyProofBytesV2(vector.Transition)
	if err != nil {
		t.Fatal(err)
	}
	if got := fmt.Sprintf("%x", proof); got != vector.TransitionSignedBytes.NewKeyProofBytesHex {
		t.Fatal("transition proof vector mismatch")
	}
}

func TestEffectivePolicyV2RejectsFrameDrift(t *testing.T) {
	_, err := parseEffectivePolicySignedBytesV2([]byte{0, 1, 2})
	if !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("got %v", err)
	}
}

// TestEffectivePolicyV2ExecutesInvalidCorpus deliberately dispatches each vector
// operation to the API which owns it.  The six excluded operations are client
// evaluator, monotonic-state, or local-trust operations: the frozen Go package
// exposes none of those surfaces.
func TestEffectivePolicyV2ExecutesInvalidCorpus(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "effective-policy-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus invalidVectorCorpusV2
	if err := json.Unmarshal(raw, &corpus); err != nil {
		t.Fatal(err)
	}
	vector := loadRepositoryVectorV2(t)
	executed := make([]string, 0, len(corpus.Cases))
	excluded := make([]string, 0, 6)
	for _, entry := range corpus.Cases {
		entry := entry
		t.Run(entry.ID, func(t *testing.T) {
			switch entry.Operation {
			case "evaluate", "evaluate-resolved-collection", "compare-local-state", "validate-pinned-trust", "validate-local-trust", "validate-bootstrap-context":
				excluded = append(excluded, entry.ID)
				return
			case "validate-payload":
				payload, ok := corpus.Payloads[entry.Payload]
				if !ok {
					t.Fatalf("missing invalid payload %q", entry.Payload)
				}
				if _, err := DecodeEffectivePolicyPayloadV2(payload); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("decoder accepted invalid payload: %v", err)
				}
			case "substitute-bundle":
				assertBundleSubstitutionRejected(t, vector, entry)
			case "decode-base64url":
				var value string
				mustUnmarshal(t, entry.Value, &value)
				if _, err := decodeBase64URL(value); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("base64 helper accepted invalid value: %v", err)
				}
			case "validate-signature":
				var value string
				mustUnmarshal(t, entry.Value, &value)
				if _, err := decodeP1363Signature(value); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("P1363 helper accepted invalid value: %v", err)
				}
			case "validate-public-key":
				var value string
				mustUnmarshal(t, entry.Value, &value)
				if _, err := decodeP256PublicKey(value); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("P-256 helper accepted invalid value: %v", err)
				}
			case "parse-signed-bytes":
				envelope := envelopeOf(vector.Bundle)
				bytes, err := BuildEffectivePolicySignedBytesV2(envelope)
				if err != nil {
					t.Fatal(err)
				}
				if entry.DropBytes != 0 {
					bytes = bytes[:len(bytes)-entry.DropBytes]
				}
				if entry.AppendHex != "" {
					appendix, err := hex.DecodeString(entry.AppendHex)
					if err != nil {
						t.Fatal(err)
					}
					bytes = append(bytes, appendix...)
				}
				if _, err := parseEffectivePolicySignedBytesV2(bytes); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("frame parser accepted invalid bytes: %v", err)
				}
			case "mutate-signatures":
				candidate := vector.Bundle
				switch entry.Mutation {
				case "duplicate-epoch":
					candidate.Signatures = []EffectivePolicySignatureV2{{Epoch: 3, Signature: vector.Bundle.Signatures[0].Signature}, {Epoch: 3, Signature: vector.Bundle.Signatures[0].Signature}}
				case "descending-epochs":
					candidate.Signatures = []EffectivePolicySignatureV2{{Epoch: 3, Signature: vector.Bundle.Signatures[0].Signature}, {Epoch: 2, Signature: vector.Bundle.Signatures[0].Signature}}
				case "remove-current-epoch":
					candidate.Signatures = []EffectivePolicySignatureV2{{Epoch: 2, Signature: vector.Bundle.Signatures[0].Signature}}
				default:
					t.Fatalf("unhandled signature mutation %q", entry.Mutation)
				}
				if _, err := DecodeEffectivePolicyTransportV2(mustJSON(t, candidate)); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("transport decoder accepted invalid signatures: %v", err)
				}
			case "decode-effective-policy-raw":
				input := rawInput(t, entry.Source)
				if _, err := DecodeEffectivePolicyTransportV2(input); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("transport decoder accepted invalid raw input: %v", err)
				}
			case "decode-bootstrap-raw":
				candidate := vector.Bootstrap
				mustUnmarshal(t, entry.Value, &candidate.CanonicalOrigin)
				if _, err := DecodePolicyTrustBootstrapTransportV2(mustJSON(t, candidate)); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("bootstrap decoder accepted invalid transport: %v", err)
				}
			case "substitute-bootstrap":
				candidate := vector.Bootstrap
				mustUnmarshal(t, entry.Value, &candidate.PolicyRootFingerprint)
				if _, err := DecodePolicyTrustBootstrapTransportV2(mustJSON(t, candidate)); !errors.Is(err, ErrInvalidProtocol) {
					t.Fatalf("bootstrap decoder accepted substituted fingerprint: %v", err)
				}
			case "substitute-transition":
				assertTransitionSubstitutionRejected(t, vector, entry)
			case "verify-effective-policy":
				if verified, err := VerifyEffectivePolicySignatureV2(vector.NextRootPublicKey, vector.Bundle.Signatures[0].Signature, envelopeOf(vector.Bundle)); verified {
					t.Fatalf("post-transition verifier accepted old-root-only policy: verified=%t err=%v", verified, err)
				}
			default:
				t.Fatalf("unhandled corpus operation %q", entry.Operation)
			}
			executed = append(executed, entry.ID)
		})
	}
	t.Logf("executed=%s", strings.Join(executed, ","))
	t.Logf("excluded=%s", strings.Join(excluded, ","))
}

func TestEffectivePolicyV2PublicAPILimits(t *testing.T) {
	vector := loadRepositoryVectorV2(t)

	t.Run("outer-ingress", func(t *testing.T) {
		raw := mustJSON(t, vector.Bundle)
		for _, size := range []uint64{effectivePolicyOuterIngressBytes - 1, effectivePolicyOuterIngressBytes, effectivePolicyOuterIngressBytes + 1} {
			candidate := append(append([]byte(nil), raw...), bytes.Repeat([]byte(" "), int(size)-len(raw))...)
			_, err := DecodeEffectivePolicyTransportV2(candidate)
			if (err == nil) != (size <= effectivePolicyOuterIngressBytes) {
				t.Fatalf("outer ingress %d: %v", size, err)
			}
		}
	})

	t.Run("canonical-payload-bytes", func(t *testing.T) {
		for _, size := range []uint64{effectivePolicyCanonicalPayloadBytes - 1, effectivePolicyCanonicalPayloadBytes, effectivePolicyCanonicalPayloadBytes + 1} {
			payload := payloadAtCanonicalLength(t, int(size))
			encoded, err := CanonicalizeEffectivePolicyPayloadV2(payload)
			if (err == nil) != (size <= effectivePolicyCanonicalPayloadBytes) {
				t.Fatalf("canonical payload %d: %v (formulae=%t casks=%t actual=%d)", size, err, validSection(payload.Formulae), validSection(payload.Casks), len("{\"casks\":"+canonicalSection(payload.Casks)+",\"formulae\":"+canonicalSection(payload.Formulae)+",\"schemaRevision\":"+quoteJSON(payload.SchemaRevision)+"}"))
			}
			if err == nil && len(encoded) != int(size) {
				t.Fatalf("canonical payload length: got %d want %d", len(encoded), size)
			}
		}
	})

	t.Run("signature-count", func(t *testing.T) {
		for _, count := range []int{int(effectivePolicyMaximumSignatures) - 1, int(effectivePolicyMaximumSignatures), int(effectivePolicyMaximumSignatures) + 1} {
			candidate := bundleForPayload(t, vector.Bundle, vector.Bundle.Payload)
			candidate.Signatures = make([]EffectivePolicySignatureV2, count)
			for i := range candidate.Signatures {
				candidate.Signatures[i] = EffectivePolicySignatureV2{Epoch: uint64(i), Signature: vector.Bundle.Signatures[0].Signature}
			}
			candidate.SigningKeyEpoch = uint64(count - 1)
			_, err := DecodeEffectivePolicyTransportV2(mustJSON(t, candidate))
			if (err == nil) != (count <= int(effectivePolicyMaximumSignatures)) {
				t.Fatalf("signature count %d: %v", count, err)
			}
		}
	})

	t.Run("section-entries", func(t *testing.T) {
		for _, count := range []int{int(effectivePolicyPolicySectionEntries) - 1, int(effectivePolicyPolicySectionEntries), int(effectivePolicyPolicySectionEntries) + 1} {
			payload := vector.Bundle.Payload
			payload.Formulae.Required = identities(count, 8)
			_, err := CanonicalizeEffectivePolicyPayloadV2(payload)
			if (err == nil) != (count <= int(effectivePolicyPolicySectionEntries)) {
				t.Fatalf("section entries %d: %v", count, err)
			}
		}
	})

	t.Run("identity-bytes", func(t *testing.T) {
		for _, size := range []int{int(effectivePolicyPackageIdentityUTF8Bytes) - 1, int(effectivePolicyPackageIdentityUTF8Bytes), int(effectivePolicyPackageIdentityUTF8Bytes) + 1} {
			payload := vector.Bundle.Payload
			payload.Formulae.Required = identities(1, size)
			_, err := CanonicalizeEffectivePolicyPayloadV2(payload)
			if (err == nil) != (size <= int(effectivePolicyPackageIdentityUTF8Bytes)) {
				t.Fatalf("identity bytes %d: %v", size, err)
			}
		}
	})

	t.Run("safe-integers", func(t *testing.T) {
		for _, field := range []string{"baseline", "effective", "signing", "issued", "payload-length"} {
			for _, number := range []uint64{effectivePolicyMaximumSafeInteger, effectivePolicyMaximumSafeInteger + 1} {
				envelope := envelopeOf(vector.Bundle)
				switch field {
				case "baseline":
					envelope.BaselineRevision = number
				case "effective":
					envelope.EffectiveRevision = number
				case "signing":
					envelope.SigningKeyEpoch = number
				case "issued":
					envelope.IssuedAt = number
				case "payload-length":
					envelope.CanonicalPayloadLength = number
				}
				_, err := BuildEffectivePolicySignedBytesV2(envelope)
				accepted := number <= effectivePolicyMaximumSafeInteger
				if field == "payload-length" {
					accepted = number <= effectivePolicyCanonicalPayloadBytes
				}
				if (err == nil) != accepted {
					t.Fatalf("effective envelope %s=%d: %v", field, number, err)
				}
			}
		}
		for _, field := range []string{"device-authority", "policy-key"} {
			for _, number := range []uint64{effectivePolicyMaximumSafeInteger, effectivePolicyMaximumSafeInteger + 1} {
				bootstrap := vector.Bootstrap
				if field == "device-authority" {
					bootstrap.DeviceAuthorityVersion = number
				} else {
					bootstrap.PolicyKeyEpoch = number
				}
				_, err := BuildPolicyTrustBootstrapSignedBytesV2(bootstrap)
				if (err == nil) != (number <= effectivePolicyMaximumSafeInteger) {
					t.Fatalf("bootstrap %s=%d: %v", field, number, err)
				}
			}
		}
		transition := vector.Transition
		transition.CurrentKeyEpoch = effectivePolicyMaximumSafeInteger - 1
		transition.NextKeyEpoch = effectivePolicyMaximumSafeInteger
		if _, err := BuildPolicyTrustTransitionSignedBytesV2(transition); err != nil {
			t.Fatalf("transition safe integer maximum: %v", err)
		}
		transition.NextKeyEpoch++
		if _, err := BuildPolicyTrustTransitionSignedBytesV2(transition); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("transition safe integer over maximum: %v", err)
		}
	})

	t.Run("encoded-strings-and-frames", func(t *testing.T) {
		digest := vector.Bundle.CanonicalPayloadSHA256
		signature := vector.Bundle.Signatures[0].Signature
		key := vector.RootPublicKey
		for _, test := range []struct {
			name  string
			value string
			want  int
			call  func(string) error
		}{
			{"digest", digest, int(effectivePolicyBase64url32TextBytes), func(value string) error { _, err := decodeBase64URL32(value); return err }},
			{"signature", signature, int(effectivePolicyP1363SignatureTextBytes), func(value string) error { _, err := decodeP1363Signature(value); return err }},
			{"public-key", key, int(effectivePolicyP256PublicKeyTextBytes), func(value string) error { _, err := decodeP256PublicKey(value); return err }},
		} {
			for _, delta := range []int{-1, 0, 1} {
				value := test.value
				if delta < 0 {
					value = value[:len(value)-1]
				} else if delta > 0 {
					value += "A"
				}
				err := test.call(value)
				if (err == nil) != (delta == 0) {
					t.Fatalf("%s length %d: %v", test.name, len(value), err)
				}
			}
		}
		for _, size := range []int{int(policyTrustBootstrapCanonicalOriginMaxLength) - 1, int(policyTrustBootstrapCanonicalOriginMaxLength), int(policyTrustBootstrapCanonicalOriginMaxLength) + 1} {
			bootstrap := vector.Bootstrap
			bootstrap.CanonicalOrigin = canonicalOriginOfLength(size)
			_, err := BuildPolicyTrustBootstrapSignedBytesV2(bootstrap)
			if (err == nil) != (size <= int(policyTrustBootstrapCanonicalOriginMaxLength)) {
				t.Fatalf("origin bytes %d: %v", size, err)
			}
		}
		for _, size := range []int{(1 << 16) - 2, (1 << 16) - 1, 1 << 16} {
			_, err := concatenateFrames([][]byte{bytes.Repeat([]byte("x"), size)})
			if (err == nil) != (size < 1<<16) {
				t.Fatalf("frame bytes %d: %v", size, err)
			}
		}
	})
}

func assertBundleSubstitutionRejected(t *testing.T, vector repositoryVectorV2, entry struct {
	ID          string          `json:"id"`
	Operation   string          `json:"operation"`
	Field       string          `json:"field"`
	Value       json.RawMessage `json:"value"`
	PairedField string          `json:"pairedField"`
	PairedValue json.RawMessage `json:"pairedValue"`
	Payload     string          `json:"payload"`
	Mutation    string          `json:"mutation"`
	Source      json.RawMessage `json:"source"`
	DropBytes   int             `json:"dropBytes"`
	AppendHex   string          `json:"appendHex"`
}) {
	t.Helper()
	candidate := vector.Bundle
	switch entry.Field {
	case "instanceId":
		mustUnmarshal(t, entry.Value, &candidate.InstanceID)
	case "deviceId":
		mustUnmarshal(t, entry.Value, &candidate.DeviceID)
	case "baselineRevision":
		mustUnmarshal(t, entry.Value, &candidate.BaselineRevision)
	case "effectiveRevision":
		mustUnmarshal(t, entry.Value, &candidate.EffectiveRevision)
	case "signingKeyEpoch":
		mustUnmarshal(t, entry.Value, &candidate.SigningKeyEpoch)
	case "issuedAt":
		mustUnmarshal(t, entry.Value, &candidate.IssuedAt)
	case "canonicalPayloadSha256":
		mustUnmarshal(t, entry.Value, &candidate.CanonicalPayloadSHA256)
	case "canonicalPayloadLength":
		mustUnmarshal(t, entry.Value, &candidate.CanonicalPayloadLength)
	case "payload.formulae.admission":
		mustUnmarshal(t, entry.Value, &candidate.Payload.Formulae.Admission)
	case "signatures.0.signature":
		mustUnmarshal(t, entry.Value, &candidate.Signatures[0].Signature)
	default:
		t.Fatalf("unhandled bundle field %q", entry.Field)
	}
	if entry.Field == "canonicalPayloadSha256" || entry.Field == "canonicalPayloadLength" || entry.Field == "payload.formulae.admission" {
		if _, err := DecodeEffectivePolicyTransportV2(mustJSON(t, candidate)); !errors.Is(err, ErrInvalidProtocol) {
			t.Fatalf("transport accepted payload substitution: %v", err)
		}
		return
	}
	verified, err := VerifyEffectivePolicySignatureV2(vector.RootPublicKey, candidate.Signatures[0].Signature, envelopeOf(candidate))
	if err == nil && verified {
		t.Fatal("named verifier accepted substituted bundle")
	}
}

func assertTransitionSubstitutionRejected(t *testing.T, vector repositoryVectorV2, entry struct {
	ID          string          `json:"id"`
	Operation   string          `json:"operation"`
	Field       string          `json:"field"`
	Value       json.RawMessage `json:"value"`
	PairedField string          `json:"pairedField"`
	PairedValue json.RawMessage `json:"pairedValue"`
	Payload     string          `json:"payload"`
	Mutation    string          `json:"mutation"`
	Source      json.RawMessage `json:"source"`
	DropBytes   int             `json:"dropBytes"`
	AppendHex   string          `json:"appendHex"`
}) {
	t.Helper()
	candidate := vector.Transition
	switch entry.Field {
	case "currentKeyFingerprint":
		mustUnmarshal(t, entry.Value, &candidate.CurrentKeyFingerprint)
	case "nextPolicyRootPublicKey":
		mustUnmarshal(t, entry.Value, &candidate.NextPolicyRootPublicKey)
	case "nextKeyFingerprint":
		mustUnmarshal(t, entry.Value, &candidate.NextKeyFingerprint)
	case "nextKeyEpoch":
		mustUnmarshal(t, entry.Value, &candidate.NextKeyEpoch)
	case "newKeyProof":
		mustUnmarshal(t, entry.Value, &candidate.NewKeyProof)
	default:
		t.Fatalf("unhandled transition field %q", entry.Field)
	}
	if entry.PairedField != "" {
		switch entry.PairedField {
		case "nextKeyFingerprint":
			mustUnmarshal(t, entry.PairedValue, &candidate.NextKeyFingerprint)
		default:
			t.Fatalf("unhandled paired transition field %q", entry.PairedField)
		}
	}
	decoded, err := DecodePolicyTrustTransitionTransportV2(mustJSON(t, candidate))
	if err != nil {
		return
	}
	if verified, verifyErr := VerifyPolicyTrustTransitionV2(vector.RootPublicKey, decoded); verifyErr == nil && verified {
		t.Fatal("transition verifier accepted substitution")
	}
}

func rawInput(t *testing.T, raw json.RawMessage) []byte {
	t.Helper()
	var source struct {
		Kind        string `json:"kind"`
		Text        string `json:"text"`
		Hex         string `json:"hex"`
		Depth       int    `json:"depth"`
		ScalarNodes int    `json:"scalarNodes"`
		Encoded     int    `json:"encodedBytes"`
	}
	mustUnmarshal(t, raw, &source)
	switch source.Kind {
	case "literal-utf8":
		return []byte(source.Text)
	case "hex-bytes":
		value, err := hex.DecodeString(source.Hex)
		if err != nil {
			t.Fatal(err)
		}
		return value
	case "nested-arrays":
		return []byte(strings.Repeat("[", source.Depth) + "null" + strings.Repeat("]", source.Depth))
	case "flat-null-array":
		return []byte("[" + strings.TrimSuffix(strings.Repeat("null,", source.ScalarNodes), ",") + "]")
	case "generated-spaces":
		return bytes.Repeat([]byte(" "), source.Encoded)
	default:
		t.Fatalf("unknown raw source kind %q", source.Kind)
		return nil
	}
}

func envelopeOf(bundle EffectivePolicyBundleV2) EffectivePolicySignedEnvelopeV2 {
	return EffectivePolicySignedEnvelopeV2{InstanceID: bundle.InstanceID, DeviceID: bundle.DeviceID, BaselineRevision: bundle.BaselineRevision, EffectiveRevision: bundle.EffectiveRevision, SigningKeyEpoch: bundle.SigningKeyEpoch, IssuedAt: bundle.IssuedAt, CanonicalPayloadSHA256: bundle.CanonicalPayloadSHA256, CanonicalPayloadLength: bundle.CanonicalPayloadLength}
}

func bundleForPayload(t *testing.T, original EffectivePolicyBundleV2, payload EffectivePolicyPayloadV2) EffectivePolicyBundleV2 {
	t.Helper()
	canonical, err := CanonicalizeEffectivePolicyPayloadV2(payload)
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256(canonical)
	original.Payload = payload
	original.CanonicalPayloadLength = uint64(len(canonical))
	original.CanonicalPayloadSHA256 = encodeBase64URL(digest[:])
	return original
}

func payloadAtCanonicalLength(t *testing.T, wanted int) EffectivePolicyPayloadV2 {
	t.Helper()
	// Two independent required lists provide enough room to hit every byte value
	// in the canonical payload limit without violating the per-section cap.
	const count = 4600
	base := EffectivePolicyPayloadV2{
		SchemaRevision: effectivePolicyPayloadSchemaRevisionV2,
		Formulae:       EffectivePolicySectionV2{Admission: EffectivePolicyAdmissionV2Open},
		Casks:          EffectivePolicySectionV2{Admission: EffectivePolicyAdmissionV2Open},
	}
	baseBytes, err := CanonicalizeEffectivePolicyPayloadV2(base)
	if err != nil {
		t.Fatal(err)
	}
	// Each first list member replaces [] with a quoted string, all later members
	// add a comma and quoted string.  There are two nonempty lists.
	minimum := len(baseBytes) + count*8 + count*3 - 2
	extra := wanted - minimum
	if extra < 0 || extra > count*(int(effectivePolicyPackageIdentityUTF8Bytes)-8) {
		t.Fatalf("cannot construct canonical payload with %d bytes", wanted)
	}
	lengths := make([]int, count)
	for i := range lengths {
		lengths[i] = 8
	}
	for i := range lengths {
		increase := min(extra, int(effectivePolicyPackageIdentityUTF8Bytes)-8)
		lengths[i] += increase
		extra -= increase
	}
	base.Formulae.Required = identitiesWithLengths(lengths[:int(effectivePolicyPolicySectionEntries)])
	base.Casks.Required = identitiesWithLengths(lengths[int(effectivePolicyPolicySectionEntries):])
	return base
}

func identities(count, length int) []string {
	values := make([]string, count)
	for i := range values {
		values[i] = identity(i, length)
	}
	return values
}

func identitiesWithLengths(lengths []int) []string {
	values := make([]string, len(lengths))
	for i, length := range lengths {
		values[i] = identity(i, length)
	}
	sort.Strings(values)
	return values
}

func identity(index, length int) string {
	nameLength := min(128, length-4) // one-byte org, two slashes, and a tap byte
	tapLength := length - 3 - nameLength
	name := fmt.Sprintf("%04d", index) + strings.Repeat("x", nameLength-4)
	return "a/" + strings.Repeat("b", tapLength) + "/" + name
}

func canonicalOriginOfLength(length int) string {
	// Four DNS labels keep every hostname label at or below the schema limit.
	return "https://" + strings.Repeat("a", 63) + "." + strings.Repeat("b", 63) + "." + strings.Repeat("c", 63) + "." + strings.Repeat("d", length-8-63-1-63-1-63-1)
}

func mustUnmarshal(t *testing.T, raw []byte, value any) {
	t.Helper()
	if err := json.Unmarshal(raw, value); err != nil {
		t.Fatal(err)
	}
}

func TestDecodeEffectivePolicyTransportV2RejectsMalformedTransport(t *testing.T) {
	_, err := DecodeEffectivePolicyTransportV2([]byte(`{"schemaId":"urn:brewmdm:protocol:effective-policy:v2"}`))
	if !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("got %v", err)
	}
}

func TestEffectivePolicyV2RejectsMalformedIntegerAndUUIDFramesWithoutPanicking(t *testing.T) {
	vector := validEnvelope(t)
	signed, err := BuildEffectivePolicySignedBytesV2(vector)
	if err != nil {
		t.Fatal(err)
	}
	frames, err := parseFrames(signed, effectivePolicySignedFrames)
	if err != nil {
		t.Fatal(err)
	}
	frames[4] = []byte{0}
	malformed, err := concatenateFrames(frames)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := parseEffectivePolicySignedBytesV2(malformed); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("malformed integer frame: got %v", err)
	}
	if _, err := decodeUUID("00112233-4455-6677-8899aabbccddeeff"); !errors.Is(err, ErrInvalidProtocol) {
		t.Fatalf("noncanonical UUID punctuation: got %v", err)
	}
}

func validEnvelope(t *testing.T) EffectivePolicySignedEnvelopeV2 {
	t.Helper()
	return EffectivePolicySignedEnvelopeV2{
		InstanceID:             "00112233-4455-6677-8899-aabbccddeeff",
		DeviceID:               "10213243-5465-7687-98a9-bacbdcedfe0f",
		CanonicalPayloadSHA256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
	}
}
