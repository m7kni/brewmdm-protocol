package protocol

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"os"
	"testing"
)

func TestEffectivePolicyV3SignedLockPresence(t *testing.T) {
	fixture, err := os.ReadFile("../../vectors/effective-policy-v3-lock-presence.json")
	if err != nil {
		t.Fatal(err)
	}
	var corpus struct {
		Cases []struct {
			ID               string          `json:"id"`
			Bundle           json.RawMessage `json:"bundle"`
			CanonicalPayload string          `json:"canonicalPayload"`
			SignedBytesHex   string          `json:"signedBytesHex"`
		} `json:"cases"`
	}
	if err := json.Unmarshal(fixture, &corpus); err != nil || len(corpus.Cases) != 2 {
		t.Fatal("expected assigned and omitted controls", err)
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pub, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range corpus.Cases {
		t.Run(c.ID, func(t *testing.T) {
			capabilities := []string{VisibilityCapabilityV1}
			bundle, err := DecodeEffectivePolicyTransportV3(c.Bundle, capabilities)
			if err != nil || (bundle.Payload.VersionLockAssignment != nil) != (c.ID == "assigned") || bundle.Payload.AllowedTaps == nil {
				t.Fatal("lost signed assignment presence or inherited empty term", err)
			}
			canonical, err := CanonicalizeEffectivePolicyPayloadV3(bundle.Payload)
			if err != nil || !bytes.Equal(canonical, []byte(c.CanonicalPayload)) {
				t.Fatal("canonical payload mismatch", err)
			}
			preimage, err := BuildEffectivePolicySignedBytesV3(bundle, capabilities)
			if err != nil || hex.EncodeToString(preimage) != c.SignedBytesHex {
				t.Fatal("signed payload preimage mismatch", err)
			}
			digest := sha256.Sum256(preimage)
			r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
			if err != nil {
				t.Fatal(err)
			}
			n := key.Params().N
			if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
				s.Sub(n, s)
			}
			p1363 := make([]byte, effectivePolicySignatureBytes)
			r.FillBytes(p1363[:len(p1363)/2])
			s.FillBytes(p1363[len(p1363)/2:])
			signature := encodeBase64URL(p1363)
			// Replace only the stand-in signature. Marshaling the typed bundle
			// would drop explicit empty inherited arrays because of omitempty.
			raw := bytes.Replace(c.Bundle, []byte(bundle.Signatures[0].Signature), []byte(signature), 1)
			decoded, err := DecodeEffectivePolicyTransportV3(raw, capabilities)
			if err != nil {
				t.Fatal(err)
			}
			if ok, err := VerifyEffectivePolicySignatureV3(encodeBase64URL(pub), signature, decoded, capabilities); !ok || err != nil {
				t.Fatal("signed control failed verification", err)
			}

			decoded.EffectiveRevision++
			if c.ID == "assigned" {
				if _, err := DecodeEffectivePolicyTransportV3(raw, nil); err == nil {
					t.Fatal("lock accepted without the capability")
				}
				if _, err := BuildEffectivePolicySignedBytesV3(decoded, capabilities); err == nil {
					t.Fatal("assignment accepted under a different effective revision")
				}
				return
			}
			if ok, err := VerifyEffectivePolicySignatureV3(encodeBase64URL(pub), signature, decoded, capabilities); ok || err != nil {
				t.Fatal("omission signature survived revision substitution or could not be checked", err)
			}
			for _, key := range []string{"versionLockAssignment", "VersionLockAssignment"} {
				null := bytes.Replace(raw, []byte(`"payload": {`), []byte(`"payload": {"`+key+`": null,`), 1)
				if bytes.Equal(null, raw) {
					t.Fatal("fixture did not insert null")
				}
				if _, err := DecodeEffectivePolicyTransportV3(null, capabilities); err == nil {
					t.Fatalf("explicit null %s was accepted as signed omission", key)
				}
			}
		})
	}
}
