package deviceauthv2

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

type candidateVectorV2 struct {
	ID              string                      `json:"id"`
	Candidate       ReaderCapabilityCandidateV2 `json:"candidate"`
	RawJSON         string                      `json:"rawJson"`
	RawHex          string                      `json:"rawHex"`
	BodyDigest      string                      `json:"bodyDigest"`
	Capabilities    []string                    `json:"capabilities"`
	SetDigest       string                      `json:"setDigest"`
	SetPreimageHex  string                      `json:"setPreimageHex"`
	Envelope        SignedEnvelope              `json:"envelope"`
	SignatureFrames []string                    `json:"signatureFrames"`
	SignedBytesHex  string                      `json:"signedBytesHex"`
	Signature       string                      `json:"signature"`
	Operation       string                      `json:"operation"`
	LockedSourceID  string                      `json:"lockedSourceId"`
	Recipe          *struct {
		SourceID string `json:"sourceId"`
		Bound    string `json:"bound"`
		Delta    int    `json:"delta"`
	} `json:"recipe"`
}
type candidateCorpusV2 struct {
	PublicKey string              `json:"publicKey"`
	Cases     []candidateVectorV2 `json:"cases"`
}

func candidateCorpus2(t *testing.T, dir string) candidateCorpusV2 {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/" + dir + "/reader-capability-candidate-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var c candidateCorpusV2
	if err = json.Unmarshal(raw, &c); err != nil {
		t.Fatal(err)
	}
	return c
}
func candidateRaw2(t *testing.T, c candidateVectorV2, valid candidateCorpusV2) []byte {
	t.Helper()
	if c.Recipe != nil {
		for _, source := range valid.Cases {
			if source.ID == c.Recipe.SourceID {
				if c.Recipe.Bound != "authenticationIngressBytes" {
					t.Fatal("unknown bound")
				}
				raw := []byte(source.RawJSON)
				return append(raw, bytes.Repeat([]byte(" "), int(DeviceAuthenticationV2AuthenticationIngressBytes)+c.Recipe.Delta-len(raw))...)
			}
		}
		t.Fatal("unknown recipe source")
	}
	if c.RawHex != "" {
		b, e := hex.DecodeString(c.RawHex)
		if e != nil {
			t.Fatal(e)
		}
		return b
	}
	return []byte(c.RawJSON)
}

func TestReaderCapabilityCandidateV2SharedSignedVectors(t *testing.T) {
	corpus := candidateCorpus2(t, "valid")
	for _, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			raw := []byte(c.RawJSON)
			original := append([]byte(nil), raw...)
			v, err := DecodeReaderCapabilityCandidateV2(raw)
			if err != nil {
				t.Fatal("genuine tagged candidate rejected", err)
			}
			if v.SchemaID != ReaderCapabilityCandidateSchemaIDV2 || !reflect.DeepEqual(v, c.Candidate) {
				t.Fatal("decoded shape")
			}
			digest, err := ReaderCapabilityCandidateBodyDigestV2(raw)
			if err != nil || digest != c.BodyDigest {
				t.Fatal("exact original-byte digest", err)
			}
			setDigest, err := ReaderCapabilitySetDigestV2(v.ReaderCapabilities)
			if err != nil || setDigest != c.SetDigest {
				t.Fatal("set digest", err)
			}
			setBytes, e := hex.DecodeString(c.SetPreimageHex)
			if e != nil {
				t.Fatal(e)
			}
			setHash := sha256.Sum256(setBytes)
			if hex.EncodeToString(setHash[:]) != setDigest {
				t.Fatal("independent set preimage")
			}
			encoded, err := EncodeReaderCapabilityCandidateV2(v)
			if err != nil {
				t.Fatal(err)
			}
			round, err := DecodeReaderCapabilityCandidateV2(encoded)
			if err != nil || !reflect.DeepEqual(v, round) {
				t.Fatal("encode roundtrip", err)
			}
			if _, err = DecodeReaderCapabilityCandidateV1(raw); err == nil {
				t.Fatal("legacy decoder accepted tagged bytes")
			}
			signed, err := BuildSignedBytes(c.Envelope)
			if err != nil || hex.EncodeToString(signed) != c.SignedBytesHex {
				t.Fatal("unchanged auth-v2 preimage", err)
			}
			frames, err := parseFrames(signed)
			if err != nil || len(frames) != len(c.SignatureFrames) {
				t.Fatal("auth frames", err)
			}
			for i, f := range frames {
				if hex.EncodeToString(f) != c.SignatureFrames[i] {
					t.Fatalf("auth frame %d", i)
				}
			}
			if !bytes.Equal(frames[1], []byte{2}) {
				t.Fatal("proof protocol changed")
			}
			if c.Envelope.BodyDigest != digest || c.Envelope.DeviceID != v.DeviceID || c.Envelope.KeyID != v.KeyID {
				t.Fatal("proof/candidate coordinates")
			}
			ok, err := VerifySignature(corpus.PublicKey, c.Signature, c.Envelope)
			if err != nil || !ok {
				t.Fatal("genuine proof-v2 failed", err)
			}
			if !bytes.Equal(raw, original) {
				t.Fatal("mutated original candidate")
			}
		})
	}
}
func TestReaderCapabilityCandidateV2SharedRefusalsAndProofBinding(t *testing.T) {
	valid := candidateCorpus2(t, "valid")
	invalid := candidateCorpus2(t, "invalid")
	for _, c := range invalid.Cases {
		t.Run(c.ID, func(t *testing.T) {
			raw := candidateRaw2(t, c, valid)
			if c.Operation == "decode" {
				if _, err := DecodeReaderCapabilityCandidateV2(raw); err == nil {
					t.Fatal("invalid tagged candidate accepted")
				}
				if _, err := ReaderCapabilityCandidateBodyDigestV2(raw); err == nil {
					t.Fatal("invalid candidate hashed")
				}
				return
			}
			// Cryptographic primitive can verify a separately signed alternative, but
			// it must not match the retained pending challenge's exact original digest.
			var locked *candidateVectorV2
			for i := range valid.Cases {
				if valid.Cases[i].ID == c.LockedSourceID {
					locked = &valid.Cases[i]
				}
			}
			if locked == nil {
				t.Fatal("missing locked source")
			}
			hash := sha256.Sum256(raw)
			digest := base64.RawURLEncoding.EncodeToString(hash[:])
			if digest != c.Envelope.BodyDigest || digest == locked.BodyDigest {
				t.Fatal("substitution is not distinct bound bytes")
			}
			signed, err := BuildSignedBytes(c.Envelope)
			if err != nil || hex.EncodeToString(signed) != c.SignedBytesHex {
				t.Fatal("substituted proof preimage", err)
			}
			ok, err := VerifySignature(valid.PublicKey, c.Signature, c.Envelope)
			switch c.Operation {
			case "verify":
				if err == nil && ok {
					t.Fatal("old proof authenticated different candidate bytes")
				}
			case "locked-digest":
				if err != nil || !ok {
					t.Fatal("coherent alternative must be genuinely signed", err)
				}
			default:
				t.Fatal("unknown operation")
			}
		})
	}
}
func TestReaderCapabilityCandidateV2CanonicalEmptyAndLegacyDigest(t *testing.T) {
	corpus := candidateCorpus2(t, "valid")
	v := corpus.Cases[0].Candidate
	for _, set := range [][]string{nil, {}} {
		v.ReaderCapabilities = set
		raw, err := EncodeReaderCapabilityCandidateV2(v)
		if err != nil || bytes.Contains(raw, []byte("readerCapabilities")) {
			t.Fatal("empty set must be omitted", err)
		}
	}
	for _, set := range [][]string{nil, {UpgradeSafetyReaderCapabilityV1}} {
		old, e1 := ReaderCapabilitySetDigestV1(set)
		current, e2 := ReaderCapabilitySetDigestV2(set)
		if e1 != nil || e2 != nil || old != current {
			t.Fatal("legacy set digest changed")
		}
	}
	if _, e := ReaderCapabilitySetDigestV1([]string{VersionCeilingsEnforcementCapabilityV1}); e == nil {
		t.Fatal("old set vocabulary widened")
	}
	for _, set := range [][]string{{VersionCeilingsEnforcementCapabilityV1, UpgradeSafetyReaderCapabilityV1}, {VersionCeilingsEnforcementCapabilityV1, VersionCeilingsEnforcementCapabilityV1}, {"unknown"}} {
		v.ReaderCapabilities = set
		if _, e := EncodeReaderCapabilityCandidateV2(v); e == nil {
			t.Fatal("encoded invalid set")
		}
		if _, e := ReaderCapabilitySetDigestV2(set); e == nil {
			t.Fatal("hashed invalid set")
		}
	}
	v = corpus.Cases[0].Candidate
	v.SchemaID = ""
	if _, e := EncodeReaderCapabilityCandidateV2(v); e == nil {
		t.Fatal("producer invented schema discriminator")
	}
	registry, err := os.ReadFile("../../schema/device-authentication-limits.v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var limits map[string]uint64
	if err = json.Unmarshal(registry, &limits); err != nil {
		t.Fatal(err)
	}
	raw := []byte(corpus.Cases[3].RawJSON)
	for _, n := range []uint64{limits["authenticationIngressBytes"], limits["authenticationIngressBytes"] + 1} {
		padded := append(append([]byte(nil), raw...), bytes.Repeat([]byte(" "), int(n)-len(raw))...)
		_, e := DecodeReaderCapabilityCandidateV2(padded)
		if (e == nil) != (n == limits["authenticationIngressBytes"]) {
			t.Fatal("original ingress bound", n, e)
		}
		if e == nil {
			digest, e := ReaderCapabilityCandidateBodyDigestV2(padded)
			hash := sha256.Sum256(padded)
			if e != nil || digest != base64.RawURLEncoding.EncodeToString(hash[:]) {
				t.Fatal("padded exact-byte digest")
			}
		}
	}
	// Whitespace and member order retain the same set digest, not the body digest.
	a, b := corpus.Cases[3], corpus.Cases[4]
	if a.SetDigest != b.SetDigest || a.BodyDigest == b.BodyDigest {
		t.Fatal("fixture set/body distinction")
	}
}
