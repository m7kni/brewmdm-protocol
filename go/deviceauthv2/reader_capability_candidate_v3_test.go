package deviceauthv2

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"os"
	"slices"
	"testing"
)

func TestManagedTapTrustReaderCandidateSharedVectors(t *testing.T) {
	fixture, err := os.ReadFile("../../vectors/reader-capability-candidate-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			ID            string   `json:"id"`
			RawJSON       string   `json:"rawJson"`
			ReaderVersion int      `json:"readerVersion"`
			Capabilities  []string `json:"capabilities"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(fixture, &corpus); err != nil || len(corpus.Cases) == 0 {
		t.Fatal("missing candidate cases", err)
	}
	for _, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			raw := []byte(c.RawJSON)
			legacy, legacyErr := DecodeReaderCapabilityCandidateV1(raw)
			old, oldErr := DecodeReaderCapabilityCandidateV2(raw)
			current, currentErr := DecodeReaderCapabilityCandidateV3(raw)
			digest, digestErr := ReaderCapabilityCandidateBodyDigestV3(raw)
			if (legacyErr == nil) != (c.ReaderVersion == 1) || (oldErr == nil) != (c.ReaderVersion == 2) || (currentErr == nil) != (c.ReaderVersion == 3) || (digestErr == nil) != (c.ReaderVersion == 3) {
				t.Fatalf("candidate selection: v1=%v v2=%v v3=%v digest=%v", legacyErr, oldErr, currentErr, digestErr)
			}
			if c.ReaderVersion == 1 && !slices.Equal(legacy.ReaderCapabilities, c.Capabilities) || c.ReaderVersion == 2 && !slices.Equal(old.ReaderCapabilities, c.Capabilities) {
				t.Fatal("old reader capabilities changed")
			}
			if c.ReaderVersion != 3 {
				return
			}
			if !slices.Equal(current.ReaderCapabilities, c.Capabilities) {
				t.Fatalf("capabilities = %v, want %v", current.ReaderCapabilities, c.Capabilities)
			}
			encoded, err := EncodeReaderCapabilityCandidateV3(current)
			if err != nil {
				t.Fatal(err)
			}
			roundTrip, err := DecodeReaderCapabilityCandidateV3(encoded)
			if err != nil || !slices.Equal(roundTrip.ReaderCapabilities, c.Capabilities) {
				t.Fatal("v3 candidate did not round trip", err)
			}
			original := sha256.Sum256(raw)
			if digest != base64.RawURLEncoding.EncodeToString(original[:]) {
				t.Fatal("proof digest did not bind original bytes")
			}
			var framed []byte
			for _, field := range append([]string{"brewmdm.reader-capabilities/v1"}, c.Capabilities...) {
				framed = binary.BigEndian.AppendUint16(framed, uint16(len(field))) // #nosec G115 -- fixed synthetic fields.
				framed = append(framed, field...)
			}
			want := sha256.Sum256(framed)
			if got, err := ReaderCapabilitySetDigestV3(c.Capabilities); err != nil || got != hex.EncodeToString(want[:]) {
				t.Fatal("v3 cache digest does not use the existing framing", err)
			}
			if c.ID != "tap-trust-only" {
				return
			}
			if _, err := ReaderCapabilitySetDigestV2(c.Capabilities); err == nil {
				t.Fatal("v2 digest accepted the tap trust reader")
			}
			limitsRaw, err := os.ReadFile("../../schema/device-authentication-limits.v2.json")
			if err != nil {
				t.Fatal(err)
			}
			var limits struct {
				Ingress  int `json:"authenticationIngressBytes"`
				MaxCount int `json:"maximumReaderCapabilities"`
			}
			if err := json.Unmarshal(limitsRaw, &limits); err != nil || limits.Ingress < len(raw) || limits.MaxCount < len(c.Capabilities) {
				t.Fatal("invalid ingress bound", err)
			}
			exact := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), limits.Ingress-len(raw))...)
			if _, err := ReaderCapabilityCandidateBodyDigestV3(exact); err != nil {
				t.Fatal("rejected exact ingress bound", err)
			}
			if _, err := ReaderCapabilityCandidateBodyDigestV3(append(exact, ' ')); err == nil {
				t.Fatal("hashed over-bound candidate")
			}
			// The closed vocabulary is smaller than the capacity. An over-count
			// candidate necessarily also repeats a token; it must not be deduplicated.
			current.ReaderCapabilities = make([]string, limits.MaxCount+1)
			for i := range current.ReaderCapabilities {
				current.ReaderCapabilities[i] = c.Capabilities[0]
			}
			overCount, err := json.Marshal(current)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := ReaderCapabilityCandidateBodyDigestV3(overCount); err == nil {
				t.Fatal("hashed over-count candidate")
			}
			if _, err := ReaderCapabilitySetDigestV3(current.ReaderCapabilities); err == nil {
				t.Fatal("hashed over-count set")
			}
			oldCorpus := candidateCorpus2(t, "valid")
			oldProof := oldCorpus.Cases[0]
			if ok, err := VerifySignature(oldCorpus.PublicKey, oldProof.Signature, oldProof.Envelope); !ok || err != nil {
				t.Fatal("missing valid old proof control", err)
			}
			oldProof.Envelope.BodyDigest = digest
			if ok, err := VerifySignature(oldCorpus.PublicKey, oldProof.Signature, oldProof.Envelope); ok || err != nil {
				t.Fatal("old proof verified after candidate substitution or was malformed", err)
			}
		})
	}
}
