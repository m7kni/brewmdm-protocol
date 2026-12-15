package deviceauthv2

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestVersionLockReaderCandidateSharedVectors(t *testing.T) {
	rawFixture, err := os.ReadFile("../../vectors/reader-capability-candidate-v5.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			ID            string   `json:"id"`
			RawJSON       string   `json:"rawJson"`
			ReaderVersion int      `json:"readerVersion"`
			Capabilities  []string `json:"capabilities"`
			BodyDigest    string   `json:"bodyDigest"`
			SetDigest     string   `json:"setDigest"`
		} `json:"cases"`
		Envelope       SignedEnvelope `json:"envelope"`
		SignedBytesHex string         `json:"signedBytesHex"`
	}
	if err := json.Unmarshal(rawFixture, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatal("missing candidate cases", err)
	}
	earlierDigests := []func([]string) (string, error){ReaderCapabilitySetDigestV1, ReaderCapabilitySetDigestV2, ReaderCapabilitySetDigestV3, ReaderCapabilitySetDigestV4}
	for _, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			raw := []byte(c.RawJSON)
			_, v1 := DecodeReaderCapabilityCandidateV1(raw)
			_, v2 := DecodeReaderCapabilityCandidateV2(raw)
			_, v3 := DecodeReaderCapabilityCandidateV3(raw)
			_, v4 := DecodeReaderCapabilityCandidateV4(raw)
			candidate, v5 := DecodeReaderCapabilityCandidateV5(raw)
			for i, err := range []error{v1, v2, v3, v4, v5} {
				if (err == nil) != (c.ReaderVersion == i+1) {
					t.Errorf("decoder v%d returned %v, want accepted version %d", i+1, err, c.ReaderVersion)
				}
			}
			if c.ReaderVersion != 0 {
				got, err := ReaderCapabilitySetDigestV5(c.Capabilities)
				if err != nil || got != c.SetDigest {
					t.Fatalf("set digest = %q, %v; want %q", got, err, c.SetDigest)
				}
				if c.ReaderVersion < 5 {
					if prior, err := earlierDigests[c.ReaderVersion-1](c.Capabilities); err != nil || prior != got {
						t.Fatal("v5 changed the digest for an earlier set", err)
					}
				}
			}
			digest, err := ReaderCapabilityCandidateBodyDigestV5(raw)
			if c.ReaderVersion != 5 {
				if err == nil {
					t.Fatal("hashed a body not admitted by v5")
				}
				return
			}
			if v5 != nil || err != nil || digest != c.BodyDigest || !slices.Equal(candidate.ReaderCapabilities, c.Capabilities) {
				t.Fatalf("v5 candidate or digest mismatch: %v; %q, %v", v5, digest, err)
			}
			encoded, err := EncodeReaderCapabilityCandidateV5(candidate)
			if err != nil {
				t.Fatal(err)
			}
			roundTrip, err := DecodeReaderCapabilityCandidateV5(encoded)
			if err != nil || !slices.Equal(roundTrip.ReaderCapabilities, c.Capabilities) || roundTrip.DeviceID != candidate.DeviceID || roundTrip.KeyID != candidate.KeyID {
				t.Fatal("v5 candidate did not round trip", err)
			}
			if c.ID != "lock-only" {
				return
			}
			proof := corpus.Envelope
			if proof.BodyDigest != digest || proof.DeviceID != candidate.DeviceID || proof.KeyID != candidate.KeyID {
				t.Fatal("proof fixture context does not match candidate")
			}
			signed, err := BuildSignedBytes(proof)
			if err != nil || hex.EncodeToString(signed) != corpus.SignedBytesHex {
				t.Fatal("v5 body changed the v2 proof framing", err)
			}
			proof.BodyDigest, err = ReaderCapabilityCandidateBodyDigestV5(encoded)
			if err != nil || proof.BodyDigest == digest {
				t.Fatal("reserialising the same candidate did not change its proof digest", err)
			}
			padded := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), int(DeviceAuthenticationV2AuthenticationIngressBytes)-len(raw))...)
			if _, err := ReaderCapabilityCandidateBodyDigestV5(padded); err != nil {
				t.Fatal("refused exact ingress bound", err)
			}
			if _, err := ReaderCapabilityCandidateBodyDigestV5(append(padded, ' ')); err == nil {
				t.Fatal("hashed over-bound candidate")
			}
			oldCorpus := candidateCorpus2(t, "valid")
			old := oldCorpus.Cases[0]
			if ok, err := VerifySignature(oldCorpus.PublicKey, old.Signature, old.Envelope); !ok || err != nil {
				t.Fatal("older proof control did not verify", err)
			}
			old.Envelope.BodyDigest = digest
			if ok, err := VerifySignature(oldCorpus.PublicKey, old.Signature, old.Envelope); ok || err != nil {
				t.Fatal("older proof survived v5 body substitution or could not be checked", err)
			}
			for _, older := range earlierDigests {
				if _, err := older(c.Capabilities); err == nil {
					t.Fatal("old vocabulary hashed the lock claim")
				}
			}
			// An over-count set must repeat a token because the vocabulary is closed.
			candidate.ReaderCapabilities = slices.Repeat(c.Capabilities, int(DeviceAuthenticationV2MaximumReaderCapabilities)+1)
			over, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReaderCapabilityCandidateBodyDigestV5(over); err == nil {
				t.Fatal("hashed an over-count candidate")
			}
			candidate.ReaderCapabilities = nil
			if _, err := EncodeReaderCapabilityCandidateV5(candidate); err == nil {
				t.Fatal("encoded a v5 candidate without the lock capability")
			}
		})
	}
}
