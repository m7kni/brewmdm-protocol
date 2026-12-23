package enrollmentcommitment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
)

type receiptEditV2 struct{ From, To string }

type receiptCaseV2 struct {
	Name, Challenge, ClaimID, DeviceName, Receipt, Issued, NotReissued string
	Placement                                                          *string
}

type receiptVectorsV2 struct {
	SchemaID                                               string
	Cases                                                  []receiptCaseV2
	ReceiptRefusals, CompletionRefusals, ReceiptMismatches []receiptEditV2
}

func readReceiptVectorsV2(t *testing.T) receiptVectorsV2 {
	t.Helper()
	var vectors receiptVectorsV2
	readJSONVector(t, "device-enrollment-receipt-v2.json", &vectors)
	if len(vectors.Cases) != 2 || len(vectors.ReceiptRefusals) == 0 || len(vectors.CompletionRefusals) == 0 || len(vectors.ReceiptMismatches) == 0 {
		t.Fatal("receipt vectors are incomplete")
	}
	return vectors
}

func readJSONVector(t *testing.T, name string, into any) {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/valid/" + name)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, into); err != nil {
		t.Fatal(err)
	}
}

func (c receiptCaseV2) held(t *testing.T) HeldClaimV2 {
	t.Helper()
	challenge, err := DecodeChallengeTransportV2([]byte(c.Challenge))
	if err != nil {
		t.Fatal(err)
	}
	return HeldClaimV2{ClaimID: c.ClaimID, DeviceName: c.DeviceName, Placement: c.Placement, Commitment: challenge.SignedEnvelopeV2}
}

func TestCompletionReceiptV2Vectors(t *testing.T) {
	vectors := readReceiptVectorsV2(t)
	if vectors.SchemaID != DeviceEnrollmentReceiptV2SchemaID {
		t.Fatalf("schema ID = %s", vectors.SchemaID)
	}
	for index, item := range vectors.Cases {
		t.Run(item.Name, func(t *testing.T) {
			receipt, err := DecodeReceiptV2([]byte(item.Receipt))
			if err != nil {
				t.Fatal(err)
			}
			if encoded, err := json.Marshal(receipt); err != nil || string(encoded) != item.Receipt {
				t.Fatalf("receipt changed: %s (%v)", encoded, err)
			}
			for state, raw := range map[string]string{CredentialStateIssuedV2: item.Issued, CredentialStateNotReissuedV2: item.NotReissued} {
				completion, err := DecodeCompletionV2([]byte(raw))
				if err != nil {
					t.Fatalf("%s refused: %v", state, err)
				}
				if completion.CredentialState != state || !reflect.DeepEqual(completion.Receipt, receipt) || (completion.Session != nil) != (state == CredentialStateIssuedV2) {
					t.Fatalf("%s decoded as %+v", state, completion)
				}
				if encoded, err := json.Marshal(completion); err != nil || string(encoded) != raw {
					t.Fatalf("%s changed: %s (%v)", state, encoded, err)
				}
			}
			if _, err := DecodeCompletionV2([]byte(item.Receipt)); err == nil {
				t.Error("a bare receipt passed as a completion")
			}
			if _, err := DecodeReceiptV2([]byte(item.NotReissued)); err == nil {
				t.Error("a completion passed as a bare receipt")
			}
			if err := RequireReceiptMatchesClaimV2(item.held(t), receipt); err != nil {
				t.Fatalf("matching receipt refused: %v", err)
			}
			// Both receipts are valid, so only the claim can tell them apart.
			if err := RequireReceiptMatchesClaimV2(vectors.Cases[1-index].held(t), receipt); err == nil {
				t.Error("matched a receipt from the other platform")
			}
		})
	}
}

func TestCompletionReceiptV2Refusals(t *testing.T) {
	vectors := readReceiptVectorsV2(t)
	linux := vectors.Cases[1]
	for _, edit := range vectors.ReceiptRefusals {
		if _, err := DecodeReceiptV2([]byte(strings.Replace(linux.Receipt, edit.From, edit.To, 1))); err == nil {
			t.Errorf("receipt accepted %s -> %s", edit.From, edit.To)
		}
		if _, err := DecodeCompletionV2([]byte(strings.Replace(linux.NotReissued, edit.From, edit.To, 1))); err == nil {
			t.Errorf("completion accepted %s -> %s", edit.From, edit.To)
		}
	}
	for _, edit := range vectors.CompletionRefusals {
		if _, err := DecodeCompletionV2([]byte(strings.Replace(linux.Issued, edit.From, edit.To, 1))); err == nil {
			t.Errorf("completion accepted %s -> %s", edit.From, edit.To)
		}
	}
	for _, edit := range vectors.ReceiptMismatches {
		receipt, err := DecodeReceiptV2([]byte(strings.Replace(linux.Receipt, edit.From, edit.To, 1)))
		if err != nil {
			t.Errorf("%s -> %s must be a valid receipt for another claim: %v", edit.From, edit.To, err)
			continue
		}
		if err := RequireReceiptMatchesClaimV2(linux.held(t), receipt); err == nil {
			t.Errorf("matched %s -> %s", edit.From, edit.To)
		}
	}
	raw := []byte(linux.Issued)
	padded := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), 8192-len(raw))...)
	if _, err := DecodeCompletionV2(padded); err != nil {
		t.Errorf("refused a completion at the ingress limit: %v", err)
	}
	for name, invalid := range map[string][]byte{
		"over the ingress limit": append(padded, ' '),
		"a byte order mark":      append([]byte{0xef, 0xbb, 0xbf}, raw...),
		"a trailing value":       append(bytes.Clone(raw), "{}"...),
		"an empty object":        []byte("{}"),
		"an array":               []byte("[]"),
	} {
		if _, err := DecodeCompletionV2(invalid); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
}

type bindingVectorsV5 struct {
	SchemaID, PublicKey, OtherPublicKey string
	Cases                               []struct {
		Name, SignedBytesHex, SignedBytesSha256, Signature string
		Binding                                            BindingV5
	}
	RecordRefusals []struct{ Name, Record string }
}

func TestLocalBindingV5Vectors(t *testing.T) {
	var vectors bindingVectorsV5
	readJSONVector(t, "device-enrollment-binding-v5.json", &vectors)
	receipts := readReceiptVectorsV2(t)
	if vectors.SchemaID != DeviceEnrollmentBindingV5SchemaID || len(vectors.Cases) != len(receipts.Cases) {
		t.Fatal("binding vectors are incomplete")
	}
	for index, item := range vectors.Cases {
		t.Run(item.Name, func(t *testing.T) {
			held := receipts.Cases[index].held(t)
			receipt, err := DecodeReceiptV2([]byte(receipts.Cases[index].Receipt))
			if err != nil {
				t.Fatal(err)
			}
			binding, err := NewBindingV5(item.Binding.Origin, item.Binding.ApprovalSource, vectors.PublicKey, held, receipt)
			if err != nil || !reflect.DeepEqual(binding, item.Binding) {
				t.Fatalf("binding = %+v, %v", binding, err)
			}
			held.ClaimID = "00000000-0000-0000-0000-000000000001"
			if _, err := NewBindingV5(item.Binding.Origin, item.Binding.ApprovalSource, vectors.PublicKey, held, receipt); err == nil {
				t.Error("bound a receipt from another claim")
			}

			signed, err := BuildBindingSignedBytesV5(binding)
			if err != nil || hex.EncodeToString(signed) != item.SignedBytesHex {
				t.Fatalf("signed bytes differ: %x (%v)", signed, err)
			}
			if digest := sha256.Sum256(signed); hex.EncodeToString(digest[:]) != item.SignedBytesSha256 {
				t.Fatal("signed digest differs")
			}
			record, err := EncodeBindingRecordV5(binding, vectors.PublicKey, item.Signature)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := EncodeBindingRecordV5(binding, vectors.OtherPublicKey, item.Signature); err == nil {
				t.Error("encoded a record for another key")
			}
			if _, err := EncodeBindingRecordV5(binding, vectors.PublicKey, vectors.Cases[1-index].Signature); err == nil {
				t.Error("encoded a record with the signature of another binding")
			}

			own := BindingContextV5{Origin: binding.Origin, Platform: binding.Platform, DeviceIdentityCustody: binding.DeviceIdentityCustody}
			if opened, err := OpenBindingRecordV5(record, vectors.PublicKey, own); err != nil || !reflect.DeepEqual(opened, binding) {
				t.Fatalf("opened = %+v, %v", opened, err)
			}
			if _, err := OpenBindingRecordV5(record, vectors.OtherPublicKey, own); err == nil {
				t.Error("opened with a different device key")
			}
			other := vectors.Cases[1-index].Binding
			for name, context := range map[string]BindingContextV5{
				"origin":   {other.Origin, own.Platform, own.DeviceIdentityCustody},
				"platform": {own.Origin, other.Platform, own.DeviceIdentityCustody},
				"custody":  {own.Origin, own.Platform, other.DeviceIdentityCustody},
				"nothing":  {},
			} {
				if _, err := OpenBindingRecordV5(record, vectors.PublicKey, context); err == nil {
					t.Errorf("opened with another %s", name)
				}
			}
		})
	}
	linux := vectors.Cases[1].Binding
	own := BindingContextV5{Origin: linux.Origin, Platform: linux.Platform, DeviceIdentityCustody: linux.DeviceIdentityCustody}
	for _, item := range vectors.RecordRefusals {
		record, err := hex.DecodeString(item.Record)
		if err != nil {
			t.Fatal(err)
		}
		// Offer each fault its own origin and platform, so that the context cannot hide it.
		contexts := []BindingContextV5{own}
		if frames, err := parseBoundedFrames(record[:max(0, len(record)-64)], DeviceEnrollmentBindingV5SignedFrames); err == nil && len(frames) == DeviceEnrollmentBindingV5SignedFrames {
			contexts = append(contexts, BindingContextV5{string(frames[2]), string(frames[10]), string(frames[11])})
		}
		for _, context := range contexts {
			if _, err := OpenBindingRecordV5(record, vectors.PublicKey, context); err == nil {
				t.Errorf("opened a record with %s", item.Name)
			}
		}
	}
}

func TestLocalBindingV5AppliesItsLimitsFile(t *testing.T) {
	raw, err := os.ReadFile("../../schema/device-enrollment-binding-limits.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var limits struct{ SignedFrames, RecordBytes int }
	if err := json.Unmarshal(raw, &limits); err != nil {
		t.Fatal(err)
	}
	if limits.SignedFrames != DeviceEnrollmentBindingV5SignedFrames || limits.RecordBytes != DeviceEnrollmentBindingV5RecordBytes {
		t.Fatalf("generated limits differ from %+v", limits)
	}
	// The longest admissible record must fit the bound a client reads with.
	var vectors bindingVectorsV5
	readJSONVector(t, "device-enrollment-binding-v5.json", &vectors)
	longest := vectors.Cases[1].Binding
	label := strings.Repeat("a", 60)
	longest.Origin = "https://" + strings.Join([]string{label, label, label, strings.Repeat("a", 57)}, ".") + ":8443"
	epoch := uint64(DeviceEnrollmentCommitmentV1MaximumSafeInteger)
	longest.ExpectedPolicyKeyEpoch = &epoch
	signed, err := BuildBindingSignedBytesV5(longest)
	if err != nil || len(longest.Origin) != 253 {
		t.Fatalf("longest binding with a %d byte origin refused: %v", len(longest.Origin), err)
	}
	if size := len(signed) + int(DeviceEnrollmentCommitmentV1SignatureBytes); size > limits.RecordBytes {
		t.Fatalf("longest record is %d bytes", size)
	}
}
