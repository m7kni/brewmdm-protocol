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
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestForwardedLocalHomebrewWritesV9(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/forwarded-local-homebrew-writes-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		InstanceID, DeviceID                                           string
		BaselineRevision, EffectiveRevision, SigningKeyEpoch, IssuedAt uint64
		CandidateRaw, CandidateBodyDigest, CapabilitySetDigest         string
		InvalidPolicyMembers                                           []string
		InvalidCandidateSets                                           [][]string
		Policy                                                         []struct {
			ID, CanonicalPayload, CanonicalPayloadSha256, SignedBytesHex string
		}
	}
	if err := json.Unmarshal(raw, &fixture); err != nil || len(fixture.Policy) != 2 {
		t.Fatal("expected absent and deny controls", err)
	}
	capability := deviceauthv2.LocalHomebrewWritesReaderCapabilityV1
	caps := []string{capability, deviceauthv2.UpgradeSafetyReaderCapabilityV1}
	t.Run("tagged candidate", func(t *testing.T) {
		raw := []byte(fixture.CandidateRaw)
		candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV6(raw)
		if err != nil {
			t.Fatal(err)
		}
		encoded, err := deviceauthv2.EncodeReaderCapabilityCandidateV6(candidate)
		if err != nil {
			t.Fatal(err)
		}
		if roundTrip, err := deviceauthv2.DecodeReaderCapabilityCandidateV6(encoded); err != nil || strings.Join(roundTrip.ReaderCapabilities, ",") != strings.Join(caps, ",") {
			t.Fatal("candidate lost the advertised set", err)
		}
		if d, err := deviceauthv2.ReaderCapabilityCandidateBodyDigestV6(raw); err != nil || d != fixture.CandidateBodyDigest {
			t.Fatal("body digest did not commit to original bytes", d, err)
		}
		if d, err := deviceauthv2.ReaderCapabilitySetDigestV6(candidate.ReaderCapabilities); err != nil || d != fixture.CapabilitySetDigest {
			t.Fatal("set digest framing changed", d, err)
		}
		for _, earlier := range []struct {
			tag     string
			accepts func([]byte) bool
		}{
			{deviceauthv2.ReaderCapabilityCandidateSchemaIDV2, func(b []byte) bool { _, e := deviceauthv2.DecodeReaderCapabilityCandidateV2(b); return e == nil }},
			{deviceauthv2.ReaderCapabilityCandidateSchemaIDV3, func(b []byte) bool { _, e := deviceauthv2.DecodeReaderCapabilityCandidateV3(b); return e == nil }},
			{deviceauthv2.ReaderCapabilityCandidateSchemaIDV4, func(b []byte) bool { _, e := deviceauthv2.DecodeReaderCapabilityCandidateV4(b); return e == nil }},
			{deviceauthv2.ReaderCapabilityCandidateSchemaIDV5, func(b []byte) bool { _, e := deviceauthv2.DecodeReaderCapabilityCandidateV5(b); return e == nil }},
		} {
			if earlier.accepts(raw) || earlier.accepts(bytes.ReplaceAll(raw, []byte(candidate.SchemaID), []byte(earlier.tag))) {
				t.Fatal("older candidate accepted the claim", earlier.tag)
			}
		}
		for _, set := range fixture.InvalidCandidateSets {
			candidate.ReaderCapabilities = set
			malformed, err := json.Marshal(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := deviceauthv2.DecodeReaderCapabilityCandidateV6(malformed); err == nil {
				t.Fatal("accepted invalid candidate", set)
			}
		}
	})

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	publicKey, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	for _, vector := range fixture.Policy {
		t.Run(vector.ID, func(t *testing.T) {
			bundle := EffectivePolicyBundleV9{
				SchemaID: EffectivePolicySchemaIDV9, ProtocolVersion: EffectivePolicyProtocolVersionV9,
				InstanceID: fixture.InstanceID, DeviceID: fixture.DeviceID, BaselineRevision: fixture.BaselineRevision,
				EffectiveRevision: fixture.EffectiveRevision, SigningKeyEpoch: fixture.SigningKeyEpoch, IssuedAt: fixture.IssuedAt,
				CanonicalPayloadSHA256: vector.CanonicalPayloadSha256, CanonicalPayloadLength: uint64(len(vector.CanonicalPayload)),
			}
			if err := json.Unmarshal([]byte(vector.CanonicalPayload), &bundle.Payload); err != nil {
				t.Fatal(err)
			}
			canonical, err := CanonicalizeEffectivePolicyPayloadV9(bundle.Payload)
			if err != nil || string(canonical) != vector.CanonicalPayload {
				t.Fatal("canonical payload did not match fixture", err)
			}
			preimage, err := BuildEffectivePolicySignedBytesV9(bundle, caps)
			if err != nil || hex.EncodeToString(preimage) != vector.SignedBytesHex {
				t.Fatal("wrong v9 preimage", err)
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
			bundle.Signatures = []EffectivePolicySignatureV2{{Epoch: bundle.SigningKeyEpoch, Signature: signature}}
			wire, err := EncodeEffectivePolicyTransportV9(bundle, caps)
			if err != nil {
				t.Fatal(err)
			}
			decoded, err := DecodeEffectivePolicyTransportV9(wire, caps)
			if err != nil || (decoded.Payload.LocalHomebrewWrites != nil) != (vector.ID == "deny") || decoded.Payload.AllowedTaps == nil {
				t.Fatal("lost signed presence or inherited empty term", err)
			}
			if ok, err := VerifyEffectivePolicySignatureV9(encodeBase64URL(publicKey), signature, decoded, caps); !ok || err != nil {
				t.Fatal("fixture signature rejected", err)
			}
			if _, err := DecodeEffectivePolicyTransportV9(wire, caps[1:]); err == nil {
				t.Fatal("accepted v9 without the reader token")
			}
			if _, err := DecodeEffectivePolicyTransportV2(wire); err == nil {
				t.Fatal("v2 accepted a v9 envelope")
			}
			for _, member := range fixture.InvalidPolicyMembers {
				changed := bytes.Replace(wire, canonical, []byte(`{`+member+`,`+strings.TrimPrefix(strings.Replace(vector.CanonicalPayload, `,"localHomebrewWrites":"deny"`, "", 1), "{")), 1)
				if bytes.Equal(wire, changed) {
					t.Fatal("negative did not change original wire bytes")
				}
				if _, err := DecodeEffectivePolicyTransportV9(changed, caps); err == nil {
					t.Fatal("accepted malformed original payload member", member)
				}
			}
			other := fixture.Policy[0]
			if vector.ID == "absent" {
				other = fixture.Policy[1]
			}
			if _, err := DecodeEffectivePolicyTransportV9(bytes.Replace(wire, canonical, []byte(other.CanonicalPayload), 1), caps); err == nil {
				t.Fatal("transport accepted an altered payload commitment")
			}
			if err := json.Unmarshal([]byte(other.CanonicalPayload), &decoded.Payload); err != nil {
				t.Fatal(err)
			}
			if other.ID == "absent" {
				decoded.Payload.LocalHomebrewWrites = nil // Unmarshal does not clear an omitted model member.
			}
			decoded.CanonicalPayloadSHA256 = other.CanonicalPayloadSha256
			decoded.CanonicalPayloadLength = uint64(len(other.CanonicalPayload))
			if ok, err := VerifyEffectivePolicySignatureV9(encodeBase64URL(publicKey), signature, decoded, caps); ok || err != nil {
				t.Fatal("changed deny/absence survived signature verification, or was not checked", err)
			}
			wrongDevice := bundle
			wrongDevice.DeviceID = bundle.InstanceID
			if ok, err := VerifyEffectivePolicySignatureV9(encodeBase64URL(publicKey), signature, wrongDevice, caps); ok || err != nil {
				t.Fatal("signature did not bind the device", err)
			}

			safety := bundle
			safety.Payload.UpgradeSafety = &EffectivePolicyBundleV2UpgradeSafety{
				QuietHours: EffectivePolicyBundleV2UpgradeSafetyQuietHours{TimeZone: "Etc/UTC"},
			}
			canonical, err = CanonicalizeEffectivePolicyPayloadV9(safety.Payload)
			if err != nil {
				t.Fatal(err)
			}
			commitment := sha256.Sum256(canonical)
			safety.CanonicalPayloadSHA256 = encodeBase64URL(commitment[:])
			safety.CanonicalPayloadLength = uint64(len(canonical))
			safetyWire, err := EncodeEffectivePolicyTransportV9(safety, caps)
			if err != nil {
				t.Fatal(err)
			}
			if result, err := DecodeEffectivePolicyTransportV9(safetyWire, caps); err != nil || result.Payload.UpgradeSafety == nil {
				t.Fatal("authorised projection dropped upgrade safety", err)
			}
			if _, err := DecodeEffectivePolicyTransportV9(safetyWire, caps[:1]); err == nil {
				t.Fatal("new reader token alone authorised upgrade safety")
			}
		})
	}
}
