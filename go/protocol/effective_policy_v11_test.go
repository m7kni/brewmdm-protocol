package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestScriptReaderV11OriginalBytes(t *testing.T) {
	var fixture struct {
		Candidate                                       deviceauthv2.ReaderCapabilityCandidateV9
		Unsigned                                        EffectivePolicyBundleV11
		CanonicalPayload, SignedBytesHex                string
		CandidateRaw, BodyDigest, SetDigest             string
		MaximumLifetimeSeconds, MaximumConcurrentStarts uint64
		Invalid                                         []struct {
			Entry int
			Key   string
			Value json.RawMessage
		}
	}
	readTapAndLockVector(t, "effective-policy-v11.json", &fixture)
	claim, err := deviceauthv2.EncodeReaderCapabilityCandidateV9(fixture.Candidate)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := deviceauthv2.DecodeReaderCapabilityCandidateV9(claim)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := deviceauthv2.DecodeReaderCapabilityCandidateV8(claim); err == nil {
		t.Fatal("old reader accepted v9")
	}
	if _, err := deviceauthv2.ReaderCapabilityCandidateBodyDigestV9(bytes.Replace(claim, []byte(`"keyId":`), []byte(`"keyId":null,"keyId":`), 1)); err == nil {
		t.Fatal("duplicate candidate member")
	}
	caps := candidate.ReaderCapabilities
	if digest, err := deviceauthv2.ReaderCapabilityCandidateBodyDigestV9([]byte(fixture.CandidateRaw)); err != nil || digest != fixture.BodyDigest {
		t.Fatal("original candidate digest", err)
	}
	if digest, err := deviceauthv2.ReaderCapabilitySetDigestV9(caps); err != nil || digest != fixture.SetDigest {
		t.Fatal("reader set digest", err)
	}
	if fixture.MaximumLifetimeSeconds != ManagedScriptMaximumLifetimeSecondsV3 || fixture.MaximumConcurrentStarts != ManagedScriptMaximumConcurrentStartsV3 {
		t.Fatal("manifest bounds differ")
	}
	value := fixture.Unsigned
	canonical, err := CanonicalizeEffectivePolicyPayloadV11(value.Payload)
	if err != nil || string(canonical) != fixture.CanonicalPayload {
		t.Fatal("canonical mismatch", err)
	}
	if _, err := DecodeCanonicalEffectivePolicyPayloadV11(canonical); err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeCanonicalEffectivePolicyPayloadV11(append([]byte(" "), canonical...)); err == nil {
		t.Fatal("noncanonical payload")
	}
	signed, err := BuildEffectivePolicySignedBytesV11(value, caps)
	if err != nil || hex.EncodeToString(signed) != fixture.SignedBytesHex {
		t.Fatal("frame mismatch", err)
	}
	key, public := readerTestKey(t)
	value.Signatures = []EffectivePolicySignatureV2{readerTestSignature(t, key, value.SigningKeyEpoch, signed)}
	raw, err := EncodeEffectivePolicyTransportV11(value, caps)
	if err != nil {
		t.Fatal(err)
	}
	trust := ActiveEffectivePolicyTrust{value.InstanceID, candidate.DeviceID, value.SigningKeyEpoch, public}
	got, identity, err := AuthenticateEffectivePolicyV11(raw, caps, trust, value.IssuedAt)
	if err != nil || identity != readerTestIdentity(value.EffectiveRevision, signed, value.Signatures[0]) || got.Payload.ManagedScripts[0].ScriptRevision != 7 {
		t.Fatal("verified head", err)
	}
	for _, now := range []uint64{value.IssuedAt - 1, value.Payload.ManagedScripts[0].ExpiresAt} {
		if _, _, err := AuthenticateEffectivePolicyV11(raw, caps, trust, now); err == nil {
			t.Fatal("outside window")
		}
	}
	request := got.Payload.ManagedScripts[0]
	assignment := request
	assignment.Trigger, assignment.ScriptID = "assignment", request.SourceID
	if err := ValidateManagedScriptsV3([]ManagedScriptV3{request, assignment}); err != nil {
		t.Fatal(err)
	}
	assignment.Body = strings.Replace(assignment.Body, "é", "e\u0301", 1)
	if ValidateManagedScriptsV3([]ManagedScriptV3{request, assignment}) == nil {
		t.Fatal("conflicting immutable source bytes")
	}
	wrong := trust
	wrong.DeviceID = candidate.KeyID
	if _, _, err := AuthenticateEffectivePolicyV11(raw, caps, wrong, value.IssuedAt); err == nil {
		t.Fatal("wrong target")
	}
	if _, err := DecodeEffectivePolicyTransportV11(raw, caps[1:]); err == nil {
		t.Fatal("incomplete set")
	}
	if _, err := DecodeEffectivePolicyTransportV9(raw, caps); err == nil {
		t.Fatal("old decoder")
	}
	if _, err := DecodeEffectivePolicyTransportV11(bytes.Replace(raw, []byte("café"), []byte(`caf\ud800`), 1), caps); err == nil {
		t.Fatal("unpaired surrogate")
	}
	for _, replacement := range []string{`"unknown":0,"body":`, `"body":"other","body":`, `"Body":`} {
		if _, err := DecodeEffectivePolicyTransportV11(bytes.Replace(raw, []byte(`"body":`), []byte(replacement), 1), caps); err == nil {
			t.Fatal(replacement)
		}
	}
	// Rebind each invalid shape's digest to ensure rejection is not just a stale commitment.
	for _, row := range fixture.Invalid {
		var p map[string]any
		if err := json.Unmarshal(canonical, &p); err != nil {
			t.Fatal(err)
		}
		scripts := p["managedScripts"].([]any)
		entry := scripts[row.Entry].(map[string]any)
		if row.Value == nil {
			delete(entry, row.Key)
		} else {
			entry[row.Key] = row.Value
		}
		body, err := json.Marshal(p)
		if err != nil {
			t.Fatal(err)
		}
		var envelope map[string]any
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(body)
		envelope["payload"] = p
		envelope["canonicalPayloadSha256"] = encodeBase64URL(digest[:])
		envelope["canonicalPayloadLength"] = len(body)
		invalid, err := json.Marshal(envelope)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeEffectivePolicyTransportV11(invalid, caps); err == nil {
			t.Fatal("accepted", row.Key)
		}
	}
	// A changed but well-formed source with a new digest cannot retain the old signature.
	entry := &value.Payload.ManagedScripts[0]
	entry.Body = strings.Replace(entry.Body, "é", "e\u0301", 1)
	rebind := func() {
		t.Helper()
		body, err := CanonicalizeEffectivePolicyPayloadV11(value.Payload)
		if err != nil {
			t.Fatal(err)
		}
		digest := sha256.Sum256(body)
		value.CanonicalPayloadSHA256 = encodeBase64URL(digest[:])
		value.CanonicalPayloadLength = uint64(len(body))
	}
	rebind()
	changed, err := EncodeEffectivePolicyTransportV11(value, caps)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := AuthenticateEffectivePolicyV11(changed, caps, trust, value.IssuedAt); err == nil {
		t.Fatal("changed bytes authenticated")
	}
	entry.ExpiresAt = value.IssuedAt + ManagedScriptMaximumLifetimeSecondsV3
	rebind()
	if _, err := BuildEffectivePolicySignedBytesV11(value, caps); err != nil {
		t.Fatal(err)
	}
	entry.ExpiresAt++
	rebind()
	if _, err := BuildEffectivePolicySignedBytesV11(value, caps); err == nil {
		t.Fatal("lifetime overflow")
	}
	entry.Body = strings.Repeat("é", int(ManagedScriptV1AdminBodyUTF8Bytes/2)+1)
	if _, err := CanonicalizeEffectivePolicyPayloadV11(value.Payload); err == nil {
		t.Fatal("byte overflow")
	}
}
