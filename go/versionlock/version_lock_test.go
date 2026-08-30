package versionlock

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type vectorV1 struct {
	PublicKey                 string               `json:"publicKey"`
	ManifestDigest            string               `json:"manifestDigest"`
	Manifest                  ManifestV1           `json:"manifest"`
	Receipt                   ApplicationReceiptV1 `json:"receipt"`
	SignedBytesHex            string               `json:"signedBytesHex"`
	AmpersandGeneratorVersion string               `json:"ampersandGeneratorVersion"`
	AmpersandManifestDigest   string               `json:"ampersandManifestDigest"`
}

func loadVector(t *testing.T) vectorV1 {
	t.Helper()
	raw, e := os.ReadFile("../../vectors/valid/version-lock-visibility-v1.json")
	if e != nil {
		t.Fatal(e)
	}
	var v vectorV1
	if e = json.Unmarshal(raw, &v); e != nil {
		t.Fatal(e)
	}
	return v
}
func TestSharedManifestCanonicalizationAndStrictExclusions(t *testing.T) {
	v := loadVector(t)
	raw, d, e := CanonicalManifestV1(v.Manifest)
	if e != nil || d != v.ManifestDigest {
		t.Fatalf("digest=%s err=%v", d, e)
	}
	if _, e = DecodeManifestV1(raw); e != nil {
		t.Fatal(e)
	}
	var object map[string]any
	_ = json.Unmarshal(raw, &object)
	object["artifactClosure"] = "forbidden"
	bad, _ := json.Marshal(object)
	if _, e = DecodeManifestV1(bad); e == nil {
		t.Fatal("artifact closure accepted")
	}
	if len(v.Manifest.Formulae) < 2 {
		t.Fatal("shared manifest needs at least two formulae for the ordering regression")
	}
	reordered := v.Manifest
	reordered.Formulae = append([]FormulaV1(nil), v.Manifest.Formulae...)
	reordered.Formulae[0], reordered.Formulae[1] = reordered.Formulae[1], reordered.Formulae[0]
	other, otherDigest, e := CanonicalManifestV1(reordered)
	if e != nil || otherDigest != d || !bytes.Equal(raw, other) {
		t.Fatal("ordering changed canonical bytes")
	}
}
func TestSharedReceiptFramingSignatureAndCoverage(t *testing.T) {
	v := loadVector(t)
	raw, e := BuildApplicationReceiptSignedBytesV1(v.Receipt)
	if e != nil {
		t.Fatal(e)
	}
	want, _ := hex.DecodeString(v.SignedBytesHex)
	if !bytes.Equal(raw, want) {
		t.Fatal("signed bytes differ")
	}
	receiptJSON, _ := json.Marshal(v.Receipt)
	if _, e = DecodeApplicationReceiptV1(receiptJSON); e != nil {
		t.Fatal(e)
	}
	key, _ := base64.RawURLEncoding.DecodeString(v.PublicKey)
	if e = VerifyApplicationReceiptV1(v.Receipt, key); e != nil {
		t.Fatal(e)
	}
	v.Receipt.EffectiveRevision++
	if e = VerifyApplicationReceiptV1(v.Receipt, key); e == nil {
		t.Fatal("revision substitution verified")
	}
	for name, mutate := range map[string]func(*ApplicationReceiptV1){
		"fingerprint pad bits": func(value *ApplicationReceiptV1) {
			value.DeviceKeyFingerprint = value.DeviceKeyFingerprint[:len(value.DeviceKeyFingerprint)-1] + "5"
		},
		"signature pad bits": func(value *ApplicationReceiptV1) {
			value.Signature.Value = value.Signature.Value[:len(value.Signature.Value)-1] + "x"
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := v.Receipt
			mutate(&candidate)
			raw, _ := json.Marshal(candidate)
			if _, err := DecodeApplicationReceiptV1(raw); err == nil {
				t.Fatal("accepted noncanonical base64url pad bits")
			}
		})
	}
}

func TestStrictJSONBudgetsAndIdentityGrammar(t *testing.T) {
	tooDeep := []byte(strings.Repeat("[", int(NestingDepthV1)+1) + "0" + strings.Repeat("]", int(NestingDepthV1)+1))
	if strictJSON(tooDeep, NestingDepthV1, AggregateJSONNodesV1) {
		t.Fatal("accepted JSON beyond the nesting-depth budget")
	}
	tooManyNodes := []byte("[" + strings.Repeat("0,", int(AggregateJSONNodesV1)) + "0]")
	if strictJSON(tooManyNodes, NestingDepthV1, AggregateJSONNodesV1) {
		t.Fatal("accepted JSON beyond the aggregate-node budget")
	}
	v := loadVector(t)
	v.Manifest.Formulae[0].Identity = "Bad/owner/formula"
	if _, _, err := CanonicalManifestV1(v.Manifest); err == nil {
		t.Fatal("accepted an identity outside the schema grammar")
	}
}

func TestAmpersandCanonicalBytesAndASCIIHex(t *testing.T) {
	v := loadVector(t)
	manifest := v.Manifest
	manifest.GeneratorVersion = v.AmpersandGeneratorVersion
	canonical, digest, err := CanonicalManifestV1(manifest)
	if err != nil || !bytes.Contains(canonical, []byte(" & ")) || bytes.Contains(canonical, []byte(`\u0026`)) || digest != v.AmpersandManifestDigest {
		t.Fatalf("cross-language ampersand canonicalization mismatch: digest=%s err=%v", digest, err)
	}
	manifest.BrewfileSourceDigest = strings.Repeat("١", int(DigestBytesV1*2))
	if _, _, err = CanonicalManifestV1(manifest); err == nil {
		t.Fatal("accepted Unicode digits as a lowercase ASCII digest")
	}
	manifest = v.Manifest
	manifest.Snapshot.TapCommit = strings.Repeat("١", int(TapCommitHexCharactersV1))
	if _, _, err = CanonicalManifestV1(manifest); err == nil {
		t.Fatal("accepted Unicode digits as a lowercase ASCII tap commit")
	}
}
