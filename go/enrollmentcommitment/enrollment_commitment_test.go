package enrollmentcommitment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

type vectorFile struct {
	PublicKey string `json:"publicKey"`
	Cases     []struct {
		Envelope          SignedEnvelope `json:"envelope"`
		FramedHex         string         `json:"framedHex"`
		SignedBytesSHA256 string         `json:"signedBytesSha256"`
		Signature         string         `json:"signature"`
	} `json:"cases"`
}

func readVector(t *testing.T) vectorFile {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "device-enrollment-commitment-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var value vectorFile
	if json.Unmarshal(raw, &value) != nil {
		t.Fatal("decode vector")
	}
	return value
}

func TestRepositoryVectorsAndGenuineSignatures(t *testing.T) {
	value := readVector(t)
	for _, item := range value.Cases {
		bytesValue, err := BuildSignedBytes(item.Envelope)
		if err != nil {
			t.Fatal(err)
		}
		want, err := hex.DecodeString(item.FramedHex)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(bytesValue, want) {
			t.Fatal("framed bytes differ")
		}
		digest := sha256.Sum256(bytesValue)
		if hex.EncodeToString(digest[:]) != item.SignedBytesSHA256 {
			t.Fatal("digest differs")
		}
		parsed, err := ParseSignedBytes(bytesValue)
		if err != nil || !reflect.DeepEqual(parsed, item.Envelope) {
			t.Fatalf("parse=%#v err=%v", parsed, err)
		}
		verified, err := VerifySignature(value.PublicKey, item.Signature, item.Envelope)
		if err != nil || !verified {
			t.Fatalf("verified=%t err=%v", verified, err)
		}
	}
}

func TestSignedFrameSubstitutionsFailVerification(t *testing.T) {
	value := readVector(t)
	item := value.Cases[0]
	epoch := *item.Envelope.ExpectedPolicyKeyEpoch + 1
	substitutions := []func(*SignedEnvelope){func(v *SignedEnvelope) { v.InstanceID = "10112233-4455-6677-8899-aabbccddeeff" }, func(v *SignedEnvelope) { v.Challenge = "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" }, func(v *SignedEnvelope) { v.ChallengeID = "21223344-5566-7788-99aa-bbccddeeff00" }, func(v *SignedEnvelope) { v.DeviceID = "32334455-6677-8899-aabb-ccddeeff0011" }, func(v *SignedEnvelope) { v.KeyID = "43445566-7788-99aa-bbcc-ddeeff001122" }, func(v *SignedEnvelope) { v.DeviceAuthorityVersion++ }, func(v *SignedEnvelope) { v.ExpectedPolicyKeyEpoch = &epoch }, func(v *SignedEnvelope) { v.ExpectedPolicyKeyEpoch = nil }, func(v *SignedEnvelope) { v.IssuedAt++ }, func(v *SignedEnvelope) { v.ExpiresAt++ }, func(v *SignedEnvelope) { v.BodyDigest = "MCEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8" }}
	for index, substitute := range substitutions {
		changed := item.Envelope
		substitute(&changed)
		verified, _ := VerifySignature(value.PublicKey, item.Signature, changed)
		if verified {
			t.Fatalf("substitution %d verified", index)
		}
	}
}

func TestStrictSubmissionRejectsDuplicateAndInvalidNull(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "invalid", "device-enrollment-commitment-duplicate-key.raw"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := DecodeSubmissionTransport(raw); err == nil {
		t.Fatal("accepted duplicate key")
	}
	value := readVector(t)
	item := value.Cases[1]
	submission := Submission{MessageType: "enrollment-commitment-submission", ProtocolVersion: 1, Challenge: item.Envelope.Challenge, ChallengeID: item.Envelope.ChallengeID, DeviceID: item.Envelope.DeviceID, KeyID: item.Envelope.KeyID, DeviceAuthorityVersion: item.Envelope.DeviceAuthorityVersion, ExpectedPolicyKeyEpoch: nil, BodyDigest: item.Envelope.BodyDigest, Signature: item.Signature}
	encoded, err := json.Marshal(submission)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeSubmissionTransport(encoded)
	if err != nil || !reflect.DeepEqual(decoded, submission) {
		t.Fatalf("decode=%#v err=%v", decoded, err)
	}
	zero := uint64(0)
	submission.ExpectedPolicyKeyEpoch = &zero
	encoded, _ = json.Marshal(submission)
	if _, err := DecodeSubmissionTransport(encoded); err == nil {
		t.Fatal("accepted zero epoch")
	}
}
