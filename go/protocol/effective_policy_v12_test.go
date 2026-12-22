package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"reflect"
	"slices"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestCombinedPolicyV12(t *testing.T) {
	var fixture struct {
		ReaderCapabilities []string
		Cases              []struct {
			ID, CanonicalPayload, SignedBytesHex string
			Unsigned                             EffectivePolicyBundleV12
		}
		Invalid []struct {
			ID     string
			Set    map[string]any
			Remove []string
		}
	}
	readTapAndLockVector(t, "effective-policy-v12.json", &fixture)
	caps := fixture.ReaderCapabilities
	if len(fixture.Cases) != 4 || len(fixture.Invalid) == 0 || !deviceauthv2.ValidCombinedReaderSetV10(caps) {
		t.Fatal("missing combined policy controls")
	}
	key, public := readerTestKey(t)
	for _, item := range fixture.Cases {
		t.Run(item.ID, func(t *testing.T) {
			value := item.Unsigned
			canonical, err := CanonicalizeEffectivePolicyPayloadV12(value.Payload)
			if err != nil || string(canonical) != item.CanonicalPayload {
				t.Fatal("canonical payload disagreed with vector", err)
			}
			if _, err := DecodeCanonicalEffectivePolicyPayloadV12(canonical); err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeCanonicalEffectivePolicyPayloadV12(append([]byte(" "), canonical...)); err == nil {
				t.Fatal("noncanonical payload")
			}
			signed, err := BuildEffectivePolicySignedBytesV12(value, caps)
			if err != nil || hex.EncodeToString(signed) != item.SignedBytesHex {
				t.Fatal("signed frame disagreed with vector", err)
			}
			value.Signatures = []EffectivePolicySignatureV2{readerTestSignature(t, key, value.SigningKeyEpoch, signed)}
			raw, err := EncodeEffectivePolicyTransportV12(value, caps)
			if err != nil {
				t.Fatal(err)
			}
			trust := ActiveEffectivePolicyTrust{value.InstanceID, value.DeviceID, value.SigningKeyEpoch, public}
			got, standing, err := AuthenticateEffectivePolicyV12(raw, caps, trust, value.IssuedAt)
			if err != nil || !reflect.DeepEqual(got, value) || got.Payload.TapTrust == nil ||
				standing.Identity() != readerTestIdentity(value.EffectiveRevision, signed, value.Signatures[0]) {
				t.Fatal("verified policy changed", err)
			}
			if _, _, err := AuthenticateEffectivePolicyV12(raw, caps, trust, value.IssuedAt-1); err == nil {
				t.Fatal("accepted before issue")
			}
			// A script's expiry ends acceptance, but not evidence about the lasting terms.
			if scripts := value.Payload.ManagedScripts; len(scripts) != 0 {
				if _, _, err := AuthenticateEffectivePolicyV12(raw, caps, trust, scripts[0].ExpiresAt-1); err != nil {
					t.Fatal("refused inside the script window", err)
				}
				if bundle, proof, err := AuthenticateEffectivePolicyV12(raw, caps, trust, scripts[0].ExpiresAt); err == nil ||
					bundle.Payload.ManagedScripts != nil || proof.Identity() != (PolicyIdentityV1{}) {
					t.Fatal("expired script admitted")
				}
			}
			later, err := AuthenticateStandingPolicyV12(raw, caps, trust)
			if err != nil || !reflect.DeepEqual(later, standing) {
				t.Fatal("standing terms differ", err)
			}
			checkCombinedRefusals(t, raw, value, caps, trust, signed)
			checkCombinedReports(t, value, standing)
			checkCombinedReceipts(t, value, standing)
		})
	}
	first := fixture.Cases[0]
	envelope := first.Unsigned
	envelope.Signatures = []EffectivePolicySignatureV2{readerTestSignature(t, key, envelope.SigningKeyEpoch, []byte("shape only"))}
	wire, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	rebound := func(set map[string]any, remove []string) []byte {
		t.Helper()
		var payload, object map[string]any
		if err := json.Unmarshal([]byte(first.CanonicalPayload), &payload); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(wire, &object); err != nil {
			t.Fatal(err)
		}
		for member, value := range set {
			payload[member] = value
		}
		for _, member := range remove {
			delete(payload, member)
		}
		body, err := json.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		object["payload"] = payload
		object["canonicalPayloadSha256"], object["canonicalPayloadLength"] = readerTestCommitment(body)
		raw, err := json.Marshal(object)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	// The unchanged control proves that no row below is refused for a stale commitment.
	if _, err := DecodeEffectivePolicyTransportV12(rebound(nil, nil), caps); err != nil {
		t.Fatal("rebound control", err)
	}
	for _, row := range fixture.Invalid {
		if _, err := DecodeEffectivePolicyTransportV12(rebound(row.Set, row.Remove), caps); err == nil {
			t.Errorf("accepted %s", row.ID)
		}
	}
}

func checkCombinedRefusals(t *testing.T, raw []byte, value EffectivePolicyBundleV12, caps []string, trust ActiveEffectivePolicyTrust, signed []byte) {
	t.Helper()
	reordered := slices.Clone(caps)
	reordered[0], reordered[1] = reordered[1], reordered[0]
	older := slices.Clone(caps)
	older[slices.Index(older, deviceauthv2.ManagedTapTrustReaderCapabilityV3)] = deviceauthv2.ManagedTapTrustReaderCapabilityV2
	sets := [][]string{nil, reordered, older, append(slices.Clone(caps), "version-locking-visibility/v2")}
	for index := range caps {
		sets = append(sets, slices.Delete(slices.Clone(caps), index, index+1))
	}
	for _, set := range sets {
		if _, _, err := AuthenticateEffectivePolicyV12(raw, set, trust, value.IssuedAt); err == nil {
			t.Fatal("accepted reader set", set)
		}
		if _, err := AuthenticateStandingPolicyV12(raw, set, trust); err == nil {
			t.Fatal("standing terms accepted reader set", set)
		}
	}
	wrongDevice, wrongEpoch, wrongKey := trust, trust, trust
	wrongDevice.DeviceID = trust.InstanceID
	wrongEpoch.SigningKeyEpoch++
	_, wrongKey.PublicKey = readerTestKey(t)
	for _, wrong := range []ActiveEffectivePolicyTrust{wrongDevice, wrongEpoch, wrongKey} {
		if standing, err := AuthenticateStandingPolicyV12(raw, caps, wrong); err == nil || standing.RepairRows() != nil {
			t.Fatal("standing terms accepted the wrong trust")
		}
		if _, _, err := AuthenticateEffectivePolicyV12(raw, caps, wrong, value.IssuedAt); err == nil {
			t.Fatal("accepted the wrong trust")
		}
	}
	otherKey, _ := readerTestKey(t)
	extra := []EffectivePolicySignatureV2{readerTestSignature(t, otherKey, value.SigningKeyEpoch-1, signed), value.Signatures[0]}
	if _, err := AuthenticateStandingPolicyV12(replaceReaderTestSignatures(t, raw, value.Signatures, extra), caps, trust); err == nil {
		t.Fatal("accepted a second signature")
	}
	if _, err := DecodeEffectivePolicyTransportV11(raw, caps); err == nil {
		t.Fatal("v11 decoder accepted v12")
	}
	if _, err := DecodeEffectivePolicyTransportV10(raw, caps); err == nil {
		t.Fatal("v10 decoder accepted v12")
	}
	if _, err := DecodePrivateTapPolicyTransportV8(raw, caps); err == nil {
		t.Fatal("v8 decoder accepted v12")
	}
	for _, replacement := range []string{`"tapTrust":[],"tapTrust":`, `"unknown":0,"tapTrust":`, `"TapTrust":`, `"tapTrus\u0074":`} {
		changed := bytes.Replace(raw, []byte(`"tapTrust":`), []byte(replacement), 1)
		if bytes.Equal(changed, raw) {
			t.Fatal("member not found")
		}
		if _, err := DecodeEffectivePolicyTransportV12(changed, caps); err == nil {
			t.Fatal("accepted", replacement)
		}
	}
	if scripts := value.Payload.ManagedScripts; len(scripts) != 0 {
		for offset, accept := range map[uint64]bool{0: false, ManagedScriptMaximumLifetimeSecondsV3: true, ManagedScriptMaximumLifetimeSecondsV3 + 1: false} {
			changed := value
			changed.Payload.ManagedScripts = slices.Clone(scripts)
			changed.Payload.ManagedScripts[0].ExpiresAt = value.IssuedAt + offset
			body, err := CanonicalizeEffectivePolicyPayloadV12(changed.Payload)
			if err != nil {
				t.Fatal(err)
			}
			changed.CanonicalPayloadSHA256, changed.CanonicalPayloadLength = readerTestCommitment(body)
			if _, err := BuildEffectivePolicySignedBytesV12(changed, caps); (err == nil) != accept {
				t.Fatal("script lifetime", offset, err)
			}
		}
	}
}

func checkCombinedReports(t *testing.T, value EffectivePolicyBundleV12, standing AuthenticatedStandingPolicyV12) {
	t.Helper()
	envelopeDigest, err := decodeBase64URL32(standing.Identity().AuthenticatedEnvelopeDigest)
	if err != nil {
		t.Fatal(err)
	}
	rows := make([]TapTrustRepairRowV2, 0, len(value.Payload.TapTrust))
	for _, entry := range value.Payload.TapTrust {
		sum := sha256.Sum256(slices.Concat([]byte("brewmdm.tap-trust-repair.v2"), []byte{0}, envelopeDigest, []byte(entry.Identity)))
		rows = append(rows, TapTrustRepairRowV2{RepairKey: encodeBase64URL(sum[:]), Remote: entry.Remote})
	}
	if got := standing.RepairRows(); got == nil || !slices.Equal(got, rows) {
		t.Fatal("repair rows are not in signed order", got)
	}
	// The observation is later than any script can live, so evidence outlasts script expiry.
	report := TapTrustApplicationReportV2{
		SchemaID: TapTrustApplicationReportV2SchemaID, ProtocolVersion: TapTrustApplicationReportV2ProtocolVersion,
		InstanceID: value.InstanceID, DeviceID: value.DeviceID, PolicyIdentity: standing.Identity(),
		ObservedAt: value.IssuedAt + ManagedScriptMaximumLifetimeSecondsV3 + 1, State: TapTrustApplicationReportV2StateVerified, AppliedTaps: rows,
	}
	bind := func(report TapTrustApplicationReportV2, issued AuthenticatedStandingPolicyV12, receivedAt uint64) error {
		t.Helper()
		raw, err := EncodeTapTrustApplicationReportV2(report)
		if err != nil {
			t.Fatal("report must be valid before it is bound", err)
		}
		_, err = VerifyTapTrustApplicationReportBindingV12(raw, issued, receivedAt)
		return err
	}
	unavailable := report
	unavailable.State, unavailable.AppliedTaps = TapTrustApplicationReportV2StateUnavailable, nil
	for _, accepted := range []TapTrustApplicationReportV2{report, unavailable, withTapReportRows(report, []TapTrustRepairRowV2{})} {
		if err := bind(accepted, standing, report.ObservedAt); err != nil {
			t.Fatal("honest report refused", err)
		}
	}
	early, otherDevice, otherRevision, otherDigest := report, report, report, report
	early.ObservedAt = value.IssuedAt - 1
	otherDevice.DeviceID = value.InstanceID
	otherRevision.PolicyIdentity.EffectiveRevision++
	otherDigest.PolicyIdentity.AuthenticatedEnvelopeDigest = value.CanonicalPayloadSHA256
	unknown := withTapReportRows(report, []TapTrustRepairRowV2{{RepairKey: value.CanonicalPayloadSHA256, Remote: "https://git.example/example/tools.git"}})
	refused := map[string]TapTrustApplicationReportV2{
		"time": early, "device": otherDevice, "revision": otherRevision, "digest": otherDigest, "row": unknown,
	}
	if len(rows) > 1 {
		if err := bind(withTapReportRows(report, rows[1:]), standing, report.ObservedAt); err != nil {
			t.Fatal("ordered subset refused", err)
		}
		reversed := slices.Clone(rows)
		slices.Reverse(reversed)
		refused["order"] = withTapReportRows(report, reversed)
		refused["remote"] = withTapReportRows(report, []TapTrustRepairRowV2{{RepairKey: rows[0].RepairKey, Remote: rows[1].Remote}})
	}
	for name, changed := range refused {
		if bind(changed, standing, report.ObservedAt) == nil {
			t.Errorf("bound a report with the wrong %s", name)
		}
	}
	if bind(report, standing, report.ObservedAt-1) == nil {
		t.Fatal("bound a future observation")
	}
	if bind(report, AuthenticatedStandingPolicyV12{}, report.ObservedAt) == nil {
		t.Fatal("bound to an unauthenticated policy")
	}
}

func checkCombinedReceipts(t *testing.T, value EffectivePolicyBundleV12, standing AuthenticatedStandingPolicyV12) {
	t.Helper()
	assignment := value.Payload.VersionLockAssignment
	if assignment == nil {
		if VerifyVersionLockAssignmentReceiptBindingV12(standing, value.InstanceID, value.DeviceID, value.EffectiveRevision, "", "") == nil {
			t.Fatal("unassigned state bound a receipt")
		}
		return
	}
	bind := func(device string, revision uint64, digest string) error {
		return VerifyVersionLockAssignmentReceiptBindingV12(standing, value.InstanceID, device, revision, digest, assignment.SnapshotID)
	}
	if err := bind(value.DeviceID, value.EffectiveRevision, assignment.ManifestDigest); err != nil {
		t.Fatal("exact assignment refused", err)
	}
	if bind(value.InstanceID, value.EffectiveRevision, assignment.ManifestDigest) == nil ||
		bind(value.DeviceID, value.EffectiveRevision+1, assignment.ManifestDigest) == nil ||
		bind(value.DeviceID, value.EffectiveRevision, "other") == nil {
		t.Fatal("changed assignment bound a receipt")
	}
}
