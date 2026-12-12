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

func TestManagedScriptsReaderCandidateSharedVectors(t *testing.T) {
	fixture, err := os.ReadFile("../../vectors/reader-capability-candidate-v4.json")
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
			v2, v2Err := DecodeReaderCapabilityCandidateV2(raw)
			v3, v3Err := DecodeReaderCapabilityCandidateV3(raw)
			current, currentErr := DecodeReaderCapabilityCandidateV4(raw)
			digest, digestErr := ReaderCapabilityCandidateBodyDigestV4(raw)
			if (legacyErr == nil) != (c.ReaderVersion == 1) || (v2Err == nil) != (c.ReaderVersion == 2) || (v3Err == nil) != (c.ReaderVersion == 3) ||
				(currentErr == nil) != (c.ReaderVersion == 4) || (digestErr == nil) != (c.ReaderVersion == 4) {
				t.Fatalf("candidate selection: v1=%v v2=%v v3=%v v4=%v digest=%v", legacyErr, v2Err, v3Err, currentErr, digestErr)
			}
			if c.ReaderVersion == 1 && !slices.Equal(legacy.ReaderCapabilities, c.Capabilities) ||
				c.ReaderVersion == 2 && !slices.Equal(v2.ReaderCapabilities, c.Capabilities) ||
				c.ReaderVersion == 3 && !slices.Equal(v3.ReaderCapabilities, c.Capabilities) {
				t.Fatal("earlier reader capabilities changed")
			}
			if c.ReaderVersion != 4 {
				return
			}
			if !slices.Equal(current.ReaderCapabilities, c.Capabilities) {
				t.Fatalf("capabilities = %v, want %v", current.ReaderCapabilities, c.Capabilities)
			}
			encoded, err := EncodeReaderCapabilityCandidateV4(current)
			if err != nil {
				t.Fatal(err)
			}
			roundTrip, err := DecodeReaderCapabilityCandidateV4(encoded)
			if err != nil || !slices.Equal(roundTrip.ReaderCapabilities, c.Capabilities) {
				t.Fatal("v4 candidate did not round trip", err)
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
			if got, err := ReaderCapabilitySetDigestV4(c.Capabilities); err != nil || got != hex.EncodeToString(want[:]) {
				t.Fatal("v4 cache digest does not use the existing framing", err)
			}
			if c.ID != "scripts-only" {
				return
			}
			if _, err := ReaderCapabilitySetDigestV2(c.Capabilities); err == nil {
				t.Fatal("v2 digest accepted the managed scripts reader")
			}
			if _, err := ReaderCapabilitySetDigestV3(c.Capabilities); err == nil {
				t.Fatal("v3 digest accepted the managed scripts reader")
			}
			if _, err := ReaderCapabilitySetDigestV1(c.Capabilities); err == nil {
				t.Fatal("v1 digest accepted the managed scripts reader")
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
			if _, err := ReaderCapabilityCandidateBodyDigestV4(exact); err != nil {
				t.Fatal("rejected exact ingress bound", err)
			}
			if _, err := ReaderCapabilityCandidateBodyDigestV4(append(exact, ' ')); err == nil {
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
			if _, err := ReaderCapabilityCandidateBodyDigestV4(overCount); err == nil {
				t.Fatal("hashed over-count candidate")
			}
			if _, err := ReaderCapabilitySetDigestV4(current.ReaderCapabilities); err == nil {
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

// Encoding is checked against the same closed vocabulary as decoding, so no
// earlier candidate can be made to carry the new token on the way out either.
func TestEarlierCandidatesRefuseManagedScriptsReaderOnEncode(t *testing.T) {
	const deviceID, keyID = "10213243-5465-7687-98a9-bacbdcedfe0f", "ffeeddcc-bbaa-9988-7766-554433221100"
	set := []string{ManagedScriptsReaderCapabilityV2}
	if _, err := EncodeReaderCapabilityCandidateV1(ReaderCapabilityCandidateV1{DeviceID: deviceID, KeyID: keyID, ReaderCapabilities: set}); err == nil {
		t.Fatal("v1 encoded the managed scripts reader")
	}
	if _, err := EncodeReaderCapabilityCandidateV2(ReaderCapabilityCandidateV2{SchemaID: ReaderCapabilityCandidateSchemaIDV2, DeviceID: deviceID, KeyID: keyID, ReaderCapabilities: set}); err == nil {
		t.Fatal("v2 encoded the managed scripts reader")
	}
	if _, err := EncodeReaderCapabilityCandidateV3(ReaderCapabilityCandidateV3{SchemaID: ReaderCapabilityCandidateSchemaIDV3, DeviceID: deviceID, KeyID: keyID, ReaderCapabilities: set}); err == nil {
		t.Fatal("v3 encoded the managed scripts reader")
	}
	if _, err := EncodeReaderCapabilityCandidateV4(ReaderCapabilityCandidateV4{SchemaID: ReaderCapabilityCandidateSchemaIDV3, DeviceID: deviceID, KeyID: keyID, ReaderCapabilities: set}); err == nil {
		t.Fatal("v4 encoded a v3 tag")
	}
	if _, err := EncodeReaderCapabilityCandidateV4(ReaderCapabilityCandidateV4{SchemaID: ReaderCapabilityCandidateSchemaIDV4, DeviceID: deviceID, KeyID: keyID, ReaderCapabilities: set}); err != nil {
		t.Fatal("v4 refused the managed scripts reader", err)
	}
}
