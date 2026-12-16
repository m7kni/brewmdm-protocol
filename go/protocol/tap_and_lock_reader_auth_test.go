package protocol

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math/big"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

func TestSharedAuthenticatedReaderTransports(t *testing.T) {
	for _, version := range []int{8, 10} {
		var corpus struct {
			InstanceID, DeviceID, PublicKey string
			SigningKeyEpoch                 uint64
			ReaderCapabilities              []string
			Cases                           []struct {
				ID, Transport, CanonicalPayload, SignedBytesHex, ExtraOlderTransport, AlteredOlderTransport string
				PolicyIdentity                                                                              PolicyIdentityV1
			}
		}
		readTapAndLockVector(t, fmt.Sprintf("effective-policy-v%d.json", version), &corpus)
		if len(corpus.Cases) == 0 {
			t.Fatal("no signed fixture controls")
		}
		trust := ActiveEffectivePolicyTrust{corpus.InstanceID, corpus.DeviceID, corpus.SigningKeyEpoch, corpus.PublicKey}
		caps := corpus.ReaderCapabilities
		for _, fixture := range corpus.Cases {
			t.Run(fixture.ID, func(t *testing.T) {
				var canonical, signed []byte
				var err error
				switch version {
				case 8:
					value, proof, verifyErr := AuthenticatePrivateTapPolicyV8([]byte(fixture.Transport), caps, trust)
					if verifyErr != nil || proof.Identity() != fixture.PolicyIdentity {
						t.Fatalf("shared T identity: %v %v", proof.Identity(), verifyErr)
					}
					canonical, err = CanonicalizeEffectivePolicyPayloadV8(value.Payload)
					if err != nil {
						t.Fatal(err)
					}
					signed, err = BuildPrivateTapPolicySignedBytesV8(value, caps)
					for _, raw := range []string{fixture.ExtraOlderTransport, fixture.AlteredOlderTransport} {
						if _, refused, rejectErr := AuthenticatePrivateTapPolicyV8([]byte(raw), caps, trust); rejectErr == nil || refused.RepairRows() != nil {
							t.Fatal("T accepted an additional signature")
						}
					}
					if fixture.ID == "populated" {
						assertSharedAuthenticatedReports(t, proof)
					}
				case 10:
					value, proof, verifyErr := AuthenticateEffectivePolicyV10([]byte(fixture.Transport), caps, trust)
					if verifyErr != nil || proof.Identity() != fixture.PolicyIdentity {
						t.Fatalf("shared P identity: %v %v", proof.Identity(), verifyErr)
					}
					canonical, err = CanonicalizeEffectivePolicyPayloadV10(value.Payload)
					if err != nil {
						t.Fatal(err)
					}
					signed, err = BuildEffectivePolicySignedBytesV10(value, caps)
					for _, raw := range []string{fixture.ExtraOlderTransport, fixture.AlteredOlderTransport} {
						if _, refused, rejectErr := AuthenticateEffectivePolicyV10([]byte(raw), caps, trust); rejectErr == nil || refused.Identity() != (PolicyIdentityV1{}) {
							t.Fatal("P accepted an additional signature")
						}
					}
				}
				if err != nil || string(canonical) != fixture.CanonicalPayload || hex.EncodeToString(signed) != fixture.SignedBytesHex {
					t.Fatal("canonical bytes or signed frame disagreed with shared fixture", err)
				}
			})
		}
	}
}

func assertSharedAuthenticatedReports(t *testing.T, proof AuthenticatedTapTrustPolicyV8) {
	t.Helper()
	var corpus struct {
		Authenticated struct {
			IssuedCase   string
			ReceivedAt   uint64
			ExpectedRows []TapTrustRepairRowV2
			Cases        []struct {
				ID, Transport string
				Accept        bool
			}
		}
	}
	readTapAndLockVector(t, "tap-trust-application-report-v2.json", &corpus)
	fixture := corpus.Authenticated
	if fixture.IssuedCase != "populated" || len(fixture.Cases) == 0 || !slices.Equal(proof.RepairRows(), fixture.ExpectedRows) {
		t.Fatal("missing report controls or incompatible repair rows")
	}
	for _, item := range fixture.Cases {
		value, err := VerifyTapTrustApplicationReportBindingV2([]byte(item.Transport), proof, fixture.ReceivedAt)
		if (err == nil) != item.Accept {
			t.Fatalf("report %s: %v", item.ID, err)
		}
		if item.Accept {
			encoded, err := EncodeTapTrustApplicationReportV2(value)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := VerifyTapTrustApplicationReportBindingV2(encoded, proof, fixture.ReceivedAt); err != nil {
				t.Fatal(err)
			}
		}
	}
}

func TestAuthenticatedGroupProjectionV10(t *testing.T) {
	var fixture struct {
		InstanceID, DeviceID              string
		BaselineRevision, SigningKeyEpoch uint64
		IssuedAt                          uint64
		Cases                             []struct {
			ID, CanonicalPayload, CanonicalPayloadSha256, SignedBytesHex string
			EffectiveRevision, CanonicalPayloadLength                    uint64
		}
	}
	readTapAndLockVector(t, "effective-policy-v10.json", &fixture)
	if len(fixture.Cases) != 6 {
		t.Fatal("missing projection controls")
	}
	caps := []string{"local-homebrew-writes-reader/v1", "upgrade-safety-reader/v1", "version-locking-projection-reader/v1", "version-locking-visibility/v1"}
	otherTier := []string{"managed-scripts-reader/v2", "managed-tap-trust-reader/v2"}
	key, publicKey := readerTestKey(t)
	trust := ActiveEffectivePolicyTrust{fixture.InstanceID, fixture.DeviceID, fixture.SigningKeyEpoch, publicKey}
	for _, item := range fixture.Cases {
		t.Run(item.ID, func(t *testing.T) {
			value := EffectivePolicyBundleV10{
				SchemaID: EffectivePolicySchemaIDV10, ProtocolVersion: EffectivePolicyProtocolVersionV10,
				InstanceID: fixture.InstanceID, DeviceID: fixture.DeviceID, BaselineRevision: fixture.BaselineRevision,
				EffectiveRevision: item.EffectiveRevision, SigningKeyEpoch: fixture.SigningKeyEpoch, IssuedAt: fixture.IssuedAt,
				CanonicalPayloadSHA256: item.CanonicalPayloadSha256, CanonicalPayloadLength: item.CanonicalPayloadLength,
			}
			if err := json.Unmarshal([]byte(item.CanonicalPayload), &value.Payload); err != nil {
				t.Fatal(err)
			}
			canonical, err := CanonicalizeEffectivePolicyPayloadV10(value.Payload)
			if err != nil || string(canonical) != item.CanonicalPayload {
				t.Fatal("canonical payload disagreed with vector", err)
			}
			signed, err := BuildEffectivePolicySignedBytesV10(value, caps)
			if err != nil || hex.EncodeToString(signed) != item.SignedBytesHex {
				t.Fatal("signed frame disagreed with vector", err)
			}
			value.Signatures = []EffectivePolicySignatureV2{readerTestSignature(t, key, value.SigningKeyEpoch, signed)}
			wire, err := EncodeEffectivePolicyTransportV10(value, caps)
			if err != nil {
				t.Fatal(err)
			}
			parsed, verified, err := AuthenticateEffectivePolicyV10(wire, caps, trust)
			wantIdentity := readerTestIdentity(value.EffectiveRevision, signed, value.Signatures[0])
			if err != nil || verified.Identity() != wantIdentity || parsed.Payload.AllowedTaps == nil ||
				(parsed.Payload.LocalHomebrewWrites != nil) != strings.HasSuffix(item.ID, "-deny") {
				t.Fatal("lost identity, inherited empty array or deny", err)
			}
			if _, _, err := AuthenticateEffectivePolicyV10(wire, otherTier, trust); err == nil {
				t.Fatal("non-projection reader got a v10 policy")
			}
			if _, err := DecodeEffectivePolicyTransportV9(wire, caps); err == nil {
				t.Fatal("sealed v9 decoder accepted v10")
			}
			assignment := value.Payload.VersionLockAssignment
			if assignment == nil {
				if VerifyVersionLockAssignmentReceiptBindingV10(verified, value.InstanceID, value.DeviceID, value.EffectiveRevision, "", "") == nil {
					t.Fatal("unassigned state minted a receipt target")
				}
				return
			}
			if err := VerifyVersionLockAssignmentReceiptBindingV10(verified, value.InstanceID, value.DeviceID, assignment.EffectiveRevision, assignment.ManifestDigest, assignment.SnapshotID); err != nil {
				t.Fatal("exact assigned tuple failed to bind", err)
			}
			if VerifyVersionLockAssignmentReceiptBindingV10(verified, value.InstanceID, value.DeviceID, assignment.EffectiveRevision+1, assignment.ManifestDigest, assignment.SnapshotID) == nil ||
				VerifyVersionLockAssignmentReceiptBindingV10(verified, value.InstanceID, value.DeviceID, assignment.EffectiveRevision, strings.Repeat("a", len(assignment.ManifestDigest)), assignment.SnapshotID) == nil {
				t.Fatal("a changed assignment receipt bound")
			}
			if item.ID != "assigned" {
				return
			}
			olderKey, _ := readerTestKey(t)
			older := readerTestSignature(t, olderKey, value.SigningKeyEpoch-1, signed)
			changedOlder := readerTestSignature(t, olderKey, older.Epoch, []byte("not the issued frame"))
			for _, candidate := range []EffectivePolicySignatureV2{older, changedOlder} {
				bad := value
				bad.Signatures = []EffectivePolicySignatureV2{candidate, value.Signatures[0]}
				if _, err := EncodeEffectivePolicyTransportV10(bad, caps); err == nil {
					t.Fatal("v10 encoder accepted an additional older signature")
				}
				mutated := replaceReaderTestSignatures(t, wire, value.Signatures, bad.Signatures)
				if _, proof, err := AuthenticateEffectivePolicyV10(mutated, caps, trust); err == nil || proof.Identity() != (PolicyIdentityV1{}) {
					t.Fatal("v10 returned identity for a multi-signature envelope")
				}
			}
			bad := value
			bad.IssuedAt++
			if _, err := BuildEffectivePolicySignedBytesV10(bad, caps); err == nil {
				t.Fatal("assignment issuance second not bound to the envelope")
			}
			bad = value
			bad.EffectiveRevision++
			if _, err := BuildEffectivePolicySignedBytesV10(bad, caps); err == nil {
				t.Fatal("assignment revision not bound to the envelope")
			}
		})
	}
	// A local-write-capable ordinary set remains distinct from the new P set.
	if deviceauthv2.ValidGroupProjectionReaderSetV8(slices.Delete(slices.Clone(caps), 2, 3)) {
		t.Fatal("ordinary reader set admitted as group projection")
	}
}

func TestAuthenticatedPrivateTapPolicyV8(t *testing.T) {
	caps := []string{"managed-scripts-reader/v2", "managed-tap-trust-reader/v2"}
	var fixture struct{ Policy EffectivePolicyBundleV8 }
	readTapAndLockVector(t, "valid/managed-tap-trust-v1.json", &fixture)
	value := fixture.Policy
	key, publicKey := readerTestKey(t)
	olderKey, wrongPublicKey := readerTestKey(t)
	trust := ActiveEffectivePolicyTrust{value.InstanceID, value.DeviceID, value.SigningKeyEpoch, publicKey}
	value.Signatures = nil
	canonical, err := CanonicalizeEffectivePolicyPayloadV8(value.Payload)
	if err != nil {
		t.Fatal(err)
	}
	value.CanonicalPayloadSHA256, value.CanonicalPayloadLength = readerTestCommitment(canonical)
	signed, err := BuildPrivateTapPolicySignedBytesV8(value, caps)
	if err != nil || !bytes.Equal(signed, privateTapExpectedFrame(t, value)) {
		t.Fatal("incorrect v8 signed bytes", err)
	}
	active := readerTestSignature(t, key, value.SigningKeyEpoch, signed)
	older := readerTestSignature(t, olderKey, active.Epoch-1, signed)
	changedOlder := readerTestSignature(t, olderKey, older.Epoch, []byte("not the issued frame"))
	value.Signatures = []EffectivePolicySignatureV2{active}
	wire, err := EncodePrivateTapPolicyTransportV8(value, caps)
	if err != nil {
		t.Fatal(err)
	}
	_, proof, err := AuthenticatePrivateTapPolicyV8(wire, caps, trust)
	identity := readerTestIdentity(value.EffectiveRevision, signed, active)
	if err != nil || proof.Identity() != identity {
		t.Fatal("private tap identity did not authenticate", err)
	}
	if _, same, err := AuthenticatePrivateTapPolicyV8(append([]byte(" \n"), wire...), caps, trust); err != nil || same.Identity() != identity {
		t.Fatal("transport whitespace changed policy identity", err)
	}
	for _, candidate := range []EffectivePolicySignatureV2{older, changedOlder} {
		bad := value
		bad.Signatures = []EffectivePolicySignatureV2{candidate, active}
		if _, err := EncodePrivateTapPolicyTransportV8(bad, caps); err == nil {
			t.Fatal("private tap encoder accepted an additional older signature")
		}
		mutated := replaceReaderTestSignatures(t, wire, value.Signatures, bad.Signatures)
		if _, got, err := AuthenticatePrivateTapPolicyV8(mutated, caps, trust); err == nil || got.RepairRows() != nil || got.Identity() != (PolicyIdentityV1{}) {
			t.Fatal("private tap ingress derived identity or repair keys from multiple signatures")
		}
	}
	badSignature := readerTestSignature(t, key, active.Epoch, []byte("not the issued frame"))
	for _, bad := range []struct {
		name  string
		wire  []byte
		trust ActiveEffectivePolicyTrust
		caps  []string
	}{
		{"wrong key", wire, ActiveEffectivePolicyTrust{value.InstanceID, value.DeviceID, value.SigningKeyEpoch, wrongPublicKey}, caps},
		{"wrong epoch", wire, ActiveEffectivePolicyTrust{value.InstanceID, value.DeviceID, value.SigningKeyEpoch + 1, publicKey}, caps},
		{"wrong binding", wire, ActiveEffectivePolicyTrust{value.InstanceID, value.InstanceID, value.SigningKeyEpoch, publicKey}, caps},
		{"missing script reader", wire, trust, caps[1:]},
		{"wrong signature", replaceReaderTestSignatures(t, wire, value.Signatures, []EffectivePolicySignatureV2{badSignature}), trust, caps},
		{"noncanonical revision", bytes.Replace(wire, []byte(`"effectiveRevision":9`), []byte(`"effectiveRevision":9e0`), 1), trust, caps},
		{"escaped inherited member", bytes.Replace(wire, []byte(`"allowedTaps"`), []byte(`"allowed\u0054aps"`), 1), trust, caps},
		{"provenance only", bytes.Replace(wire, []byte(`["delivered-brewfile"]`), []byte(`["allowed-policy"]`), 1), trust, caps},
	} {
		t.Run(bad.name, func(t *testing.T) {
			if _, rejected, err := AuthenticatePrivateTapPolicyV8(bad.wire, bad.caps, bad.trust); err == nil || rejected.Identity() != (PolicyIdentityV1{}) || rejected.RepairRows() != nil {
				t.Fatal("unexpected authenticated private tap evidence")
			}
		})
	}
	if _, collision, err := authenticatePrivateTapPolicyV8(wire, caps, trust, func([]byte) [sha256.Size]byte { return [sha256.Size]byte{} }); err == nil || collision.RepairRows() != nil || collision.Identity() != (PolicyIdentityV1{}) {
		t.Fatal("collision anywhere in authenticated intent must refuse evidence")
	}
	t.Run("paired reports", func(t *testing.T) { testPairedTapReports(t, value, proof) })
	t.Run("signed empty trust", func(t *testing.T) {
		value.Payload.TapTrust = nil
		if _, err := CanonicalizeEffectivePolicyPayloadV8(value.Payload); err == nil {
			t.Fatal("missing trust was treated as withdrawal")
		}
		value.Payload.TapTrust = []TapTrustEntryV1{}
		value.Signatures = nil
		payload, err := CanonicalizeEffectivePolicyPayloadV8(value.Payload)
		if err != nil || !bytes.Contains(payload, []byte(`"tapTrust":[]`)) {
			t.Fatal("lost explicit empty trust", err)
		}
		value.CanonicalPayloadSHA256, value.CanonicalPayloadLength = readerTestCommitment(payload)
		preimage, err := BuildPrivateTapPolicySignedBytesV8(value, caps)
		if err != nil {
			t.Fatal(err)
		}
		value.Signatures = []EffectivePolicySignatureV2{readerTestSignature(t, key, value.SigningKeyEpoch, preimage)}
		raw, err := EncodePrivateTapPolicyTransportV8(value, caps)
		if err != nil {
			t.Fatal(err)
		}
		if _, empty, err := AuthenticatePrivateTapPolicyV8(raw, caps, trust); err != nil || empty.RepairRows() == nil || len(empty.RepairRows()) != 0 {
			t.Fatal("signed empty trust did not authenticate as empty", err)
		}
	})
}

func testPairedTapReports(t *testing.T, value EffectivePolicyBundleV8, proof AuthenticatedTapTrustPolicyV8) {
	t.Helper()
	digest, err := base64.RawURLEncoding.DecodeString(proof.Identity().AuthenticatedEnvelopeDigest)
	if err != nil {
		t.Fatal(err)
	}
	var rows []TapTrustRepairRowV2
	for _, entry := range value.Payload.TapTrust {
		preimage := bytes.Join([][]byte{[]byte("brewmdm.tap-trust-repair.v2"), {0}, digest, []byte(entry.Identity)}, nil)
		key := sha256.Sum256(preimage)
		rows = append(rows, TapTrustRepairRowV2{base64.RawURLEncoding.EncodeToString(key[:]), entry.Remote})
	}
	if len(rows) != 2 || !slices.Equal(rows, proof.RepairRows()) {
		t.Fatal("wrong private rows")
	}
	var fixture struct{ Report json.RawMessage }
	readTapAndLockVector(t, "tap-trust-application-report-v2.json", &fixture)
	shape, err := DecodeTapTrustApplicationReportV2(fixture.Report)
	if err != nil {
		t.Fatal("shared report shape did not parse", err)
	}
	derived, err := deriveTapTrustRepairRowsV2(shape.PolicyIdentity, value.Payload.TapTrust, sha256.Sum256)
	if err != nil || !slices.Equal(derived, shape.AppliedTaps) {
		t.Fatal("repair derivation disagreed with shared vector", err)
	}
	if _, err := VerifyTapTrustApplicationReportBindingV2(fixture.Report, proof, shape.ObservedAt); err == nil {
		t.Fatal("shape-only shared report was treated as verified evidence")
	}
	base := TapTrustApplicationReportV2{
		SchemaID: TapTrustApplicationReportV2SchemaID, ProtocolVersion: 2, InstanceID: value.InstanceID,
		DeviceID: value.DeviceID, PolicyIdentity: proof.Identity(), ObservedAt: value.IssuedAt + 1,
		State: TapTrustApplicationReportV2StateVerified, AppliedTaps: rows,
	}
	for _, typed := range []TapTrustApplicationReportV2{
		base,
		withTapReportRows(base, rows[1:]),
		withTapReportRows(base, []TapTrustRepairRowV2{}),
		{SchemaID: base.SchemaID, ProtocolVersion: 2, InstanceID: base.InstanceID, DeviceID: base.DeviceID,
			PolicyIdentity: base.PolicyIdentity, ObservedAt: base.ObservedAt, State: TapTrustApplicationReportV2StateUnavailable},
	} {
		raw, err := EncodeTapTrustApplicationReportV2(typed)
		if err != nil {
			t.Fatal(err)
		}
		paired, err := VerifyTapTrustApplicationReportBindingV2(raw, proof, base.ObservedAt)
		if err != nil || !slices.Equal(paired.AppliedTaps, typed.AppliedTaps) || (paired.AppliedTaps == nil) != (typed.AppliedTaps == nil) {
			t.Fatal("valid observation not preserved", err)
		}
	}
	foreign := base
	foreign.PolicyIdentity.EffectiveRevision++
	wrongRemote := rows[0]
	wrongRemote.Remote = rows[1].Remote
	for _, typed := range []TapTrustApplicationReportV2{foreign, withTapReportRows(base, []TapTrustRepairRowV2{rows[1], rows[0]}), withTapReportRows(base, []TapTrustRepairRowV2{wrongRemote})} {
		raw, err := EncodeTapTrustApplicationReportV2(typed)
		if err != nil {
			t.Fatal("matching negatives must still parse", err)
		}
		if _, err := VerifyTapTrustApplicationReportBindingV2(raw, proof, base.ObservedAt); err == nil {
			t.Fatal("ineligible observation matched signed policy")
		}
	}
	raw, err := EncodeTapTrustApplicationReportV2(base)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := VerifyTapTrustApplicationReportBindingV2(raw, proof, base.ObservedAt-1); err == nil {
		t.Fatal("future observation bound")
	}
	if _, err := VerifyTapTrustApplicationReportBindingV2(raw, AuthenticatedTapTrustPolicyV8{}, base.ObservedAt); err == nil {
		t.Fatal("unauthenticated policy accepted report")
	}
	for name, bad := range map[string][]byte{
		"repeat":           bytes.ReplaceAll(raw, []byte(rows[1].RepairKey), []byte(rows[0].RepairKey)),
		"literal identity": bytes.ReplaceAll(raw, []byte(`"repairKey"`), []byte(`"identity"`)),
		"v1":               bytes.ReplaceAll(raw, []byte(TapTrustApplicationReportV2SchemaID), []byte(TapTrustApplicationReportV1SchemaID)),
	} {
		if _, err := VerifyTapTrustApplicationReportBindingV2(bad, proof, base.ObservedAt); err == nil {
			t.Errorf("matched %s report", name)
		}
	}
}

func withTapReportRows(value TapTrustApplicationReportV2, rows []TapTrustRepairRowV2) TapTrustApplicationReportV2 {
	value.AppliedTaps = rows
	return value
}

func readTapAndLockVector(t *testing.T, name string, value any) {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, value); err != nil {
		t.Fatal(err)
	}
}

func readerTestKey(t *testing.T) (*ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := key.PublicKey.Bytes()
	if err != nil {
		t.Fatal(err)
	}
	return key, base64.RawURLEncoding.EncodeToString(raw)
}

func readerTestSignature(t *testing.T, key *ecdsa.PrivateKey, epoch uint64, signed []byte) EffectivePolicySignatureV2 {
	t.Helper()
	digest := sha256.Sum256(signed)
	r, s, err := ecdsa.Sign(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatal(err)
	}
	n := key.Params().N
	if s.Cmp(new(big.Int).Rsh(new(big.Int).Set(n), 1)) > 0 {
		s.Sub(n, s)
	}
	var signature [64]byte
	r.FillBytes(signature[:32])
	s.FillBytes(signature[32:])
	return EffectivePolicySignatureV2{Epoch: epoch, Signature: base64.RawURLEncoding.EncodeToString(signature[:])}
}

func readerTestIdentity(revision uint64, signed []byte, signature EffectivePolicySignatureV2) PolicyIdentityV1 {
	preimage := append(bytes.Clone(signed), fmt.Sprintf(`[{"epoch":%d,"signature":%q}]`, signature.Epoch, signature.Signature)...)
	digest, _ := readerTestCommitment(preimage)
	return PolicyIdentityV1{EffectiveRevision: revision, AuthenticatedEnvelopeDigest: digest}
}

func readerTestCommitment(raw []byte) (string, uint64) {
	digest := sha256.Sum256(raw)
	return base64.RawURLEncoding.EncodeToString(digest[:]), uint64(len(raw))
}

func replaceReaderTestSignatures(t *testing.T, raw []byte, before, after []EffectivePolicySignatureV2) []byte {
	t.Helper()
	good, err := json.Marshal(before)
	if err != nil || !bytes.Contains(raw, good) {
		t.Fatal("original signatures not on wire", err)
	}
	bad, err := json.Marshal(after)
	if err != nil {
		t.Fatal(err)
	}
	return bytes.Replace(raw, good, bad, 1)
}

func privateTapExpectedFrame(t *testing.T, value EffectivePolicyBundleV8) []byte {
	t.Helper()
	frames := [][]byte{[]byte("brewmdm.effective-policy"), {0x08}}
	for _, uuid := range []string{value.InstanceID, value.DeviceID} {
		raw, err := hex.DecodeString(strings.ReplaceAll(uuid, "-", ""))
		if err != nil {
			t.Fatal(err)
		}
		frames = append(frames, raw)
	}
	for _, field := range []uint64{value.BaselineRevision, value.EffectiveRevision, value.SigningKeyEpoch, value.IssuedAt} {
		frames = append(frames, binary.BigEndian.AppendUint64(nil, field))
	}
	digest, err := base64.RawURLEncoding.DecodeString(value.CanonicalPayloadSHA256)
	if err != nil {
		t.Fatal(err)
	}
	frames = append(frames, digest, binary.BigEndian.AppendUint64(nil, value.CanonicalPayloadLength))
	var signed []byte
	for _, frame := range frames {
		signed = append(binary.BigEndian.AppendUint16(signed, uint16(len(frame))), frame...)
	}
	return signed
}
