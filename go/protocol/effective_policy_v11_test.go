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
	var controls struct {
		Assignment                                            VersionLockAssignmentV1
		ValidOffsetIssuedAt, ReplacementBody, MalformedEscape string
		LeapIssuedAt, LeapWithdrawalSignedBytesHex            string
		InvalidIssuedAt                                       []string
	}
	readTapAndLockVector(t, "managed-script-v3-withdrawal.json", &controls)
	// A tolerant parser substitutes U+FFFD for an unpaired surrogate. Sign that
	// exact scalar first so neither the digest nor the signature can mask a bad parser.
	head := value
	head.EffectiveRevision = controls.Assignment.EffectiveRevision
	head.Payload.VersionLockAssignment = &controls.Assignment
	head.Payload.ManagedScripts = []ManagedScriptV3{assignment}
	head.Payload.ManagedScripts[0].ScriptRevision++
	head.Payload.ManagedScripts[0].Body = controls.ReplacementBody
	checkHead := func() []byte {
		t.Helper()
		body, err := CanonicalizeEffectivePolicyPayloadV11(head.Payload)
		if err != nil {
			t.Fatal(err)
		}
		head.CanonicalPayloadSHA256, head.CanonicalPayloadLength = readerTestCommitment(body)
		head.Signatures = nil
		frame, err := BuildEffectivePolicySignedBytesV11(head, caps)
		if err != nil {
			t.Fatal(err)
		}
		if controls.Assignment.IssuedAt == controls.LeapIssuedAt && hex.EncodeToString(frame) != controls.LeapWithdrawalSignedBytesHex {
			t.Fatal("leap day withdrawal frame mismatch")
		}
		head.Signatures = []EffectivePolicySignatureV2{readerTestSignature(t, key, head.SigningKeyEpoch, frame)}
		wire, err := EncodeEffectivePolicyTransportV11(head, caps)
		if err != nil {
			t.Fatal(err)
		}
		verified, id, err := AuthenticateEffectivePolicyV11(wire, caps, trust, head.IssuedAt)
		if err != nil || id != readerTestIdentity(head.EffectiveRevision, frame, head.Signatures[0]) ||
			verified.Payload.VersionLockAssignment == nil || *verified.Payload.VersionLockAssignment != controls.Assignment ||
			(verified.Payload.ManagedScripts == nil) != (head.Payload.ManagedScripts == nil) {
			t.Fatal("signed assignment or withdrawal", err)
		}
		stale := trust
		stale.SigningKeyEpoch++
		if _, _, err := AuthenticateEffectivePolicyV11(wire, caps, stale, head.IssuedAt); err == nil {
			t.Fatal("wrong pinned epoch")
		}
		reordered := append([]string(nil), caps...)
		reordered[0], reordered[1] = reordered[1], reordered[0]
		for _, set := range [][]string{caps[1:], reordered, append(append([]string(nil), caps...), deviceauthv2.ManagedScriptsReaderCapabilityV2)} {
			if _, _, err := AuthenticateEffectivePolicyV11(wire, set, trust, head.IssuedAt); err == nil {
				t.Fatal("wrong reader set")
			}
		}
		return wire
	}
	populated := checkHead()
	if _, _, err := AuthenticateEffectivePolicyV11(populated, caps, trust, request.ExpiresAt-1); err != nil {
		t.Fatal(err)
	}
	malformed := bytes.Replace(populated, []byte("\ufffd"), []byte(controls.MalformedEscape), 1)
	var permissive EffectivePolicyBundleV11
	if err := json.Unmarshal(malformed, &permissive); err != nil || bytes.Equal(populated, malformed) {
		t.Fatal("invalid surrogate control", err)
	}
	if restored, err := EncodeEffectivePolicyTransportV11(permissive, caps); err != nil || !bytes.Equal(restored, populated) {
		t.Fatal("lossy decode must recover the signed control", err)
	}
	if _, _, err := AuthenticateEffectivePolicyV11(malformed, caps, trust, head.IssuedAt); err == nil {
		t.Fatal("unpaired surrogate")
	}
	head.EffectiveRevision++
	controls.Assignment.EffectiveRevision = head.EffectiveRevision
	head.Payload.ManagedScripts = nil
	checkHead()
	controls.Assignment.IssuedAt = controls.ValidOffsetIssuedAt
	checkHead()
	controls.Assignment.IssuedAt = controls.LeapIssuedAt
	checkHead()
	leapPayload, err := CanonicalizeEffectivePolicyPayloadV11(head.Payload)
	if err != nil {
		t.Fatal(err)
	}
	for _, timestamp := range controls.InvalidIssuedAt {
		controls.Assignment.IssuedAt = timestamp
		if _, err := CanonicalizeEffectivePolicyPayloadV11(head.Payload); err == nil {
			t.Errorf("accepted invalid v11 assignment timestamp %q", timestamp)
		}
		changed := bytes.Replace(leapPayload, []byte(controls.LeapIssuedAt), []byte(timestamp), 1)
		if _, err := DecodeCanonicalEffectivePolicyPayloadV11(changed); err == nil {
			t.Errorf("accepted invalid canonical timestamp %q", timestamp)
		}
		head.CanonicalPayloadSHA256, head.CanonicalPayloadLength = readerTestCommitment(changed)
		rebound, err := json.Marshal(head)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := DecodeEffectivePolicyTransportV11(rebound, caps); err == nil {
			t.Errorf("accepted rebound timestamp %q", timestamp)
		}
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
