package enrollmentcommitment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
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
	substitutions := []func(*SignedEnvelope){func(v *SignedEnvelope) { v.InstanceID = "10112233-4455-6677-8899-aabbccddeeff" }, func(v *SignedEnvelope) { v.Challenge = "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" }, func(v *SignedEnvelope) { v.ChallengeID = "21223344-5566-7788-99aa-bbccddeeff00" }, func(v *SignedEnvelope) { v.DeviceID = "32334455-6677-8899-aabb-ccddeeff0011" }, func(v *SignedEnvelope) { v.KeyID = "43445566-7788-99aa-bbcc-ddeeff001122" }, func(v *SignedEnvelope) { v.DeviceAuthorityVersion++ }, func(v *SignedEnvelope) { v.ExpectedPolicyKeyEpoch = &epoch }, func(v *SignedEnvelope) { v.ExpectedPolicyKeyEpoch = nil }, func(v *SignedEnvelope) { v.Platform = "linux"; v.HomebrewPrefix = "/home/linuxbrew/.linuxbrew" }, func(v *SignedEnvelope) { v.IssuedAt++ }, func(v *SignedEnvelope) { v.ExpiresAt++ }, func(v *SignedEnvelope) { v.BodyDigest = "MCEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8" }}
	for index, substitute := range substitutions {
		changed := item.Envelope
		substitute(&changed)
		verified, err := VerifySignature(value.PublicKey, item.Signature, changed)
		if err != nil || verified {
			t.Fatalf("substitution %d verified=%t err=%v", index, verified, err)
		}
	}
	linuxItem := value.Cases[1]
	changed := linuxItem.Envelope
	changed.HomebrewPrefix = "/home/linuxbrew/alternative"
	verified, err := VerifySignature(value.PublicKey, linuxItem.Signature, changed)
	if err != nil || verified {
		t.Fatalf("valid Linux prefix substitution verified=%t err=%v", verified, err)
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
	submission := Submission{MessageType: "enrollment-commitment-submission", ProtocolVersion: 1, Challenge: item.Envelope.Challenge, ChallengeID: item.Envelope.ChallengeID, DeviceID: item.Envelope.DeviceID, KeyID: item.Envelope.KeyID, DeviceAuthorityVersion: item.Envelope.DeviceAuthorityVersion, ExpectedPolicyKeyEpoch: nil, Platform: item.Envelope.Platform, HomebrewPrefix: item.Envelope.HomebrewPrefix, BodyDigest: item.Envelope.BodyDigest, Signature: item.Signature}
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
	for name, mutate := range map[string]func(*Submission){
		"unknown platform": func(value *Submission) { value.Platform = "other" },
		"relative prefix":  func(value *Submission) { value.HomebrewPrefix = "opt/homebrew" },
	} {
		invalid := submission
		invalid.ExpectedPolicyKeyEpoch = nil
		mutate(&invalid)
		encoded, _ = json.Marshal(invalid)
		if _, err := DecodeSubmissionTransport(encoded); err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
}

func TestPlatformPrefixProposalVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", "valid", "device-enrollment-platform-prefix-proposal-v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Valid   []PlatformPrefixProposal `json:"valid"`
		Invalid []json.RawMessage        `json:"invalid"`
	}
	if json.Unmarshal(raw, &vectors) != nil {
		t.Fatal("decode proposal vectors")
	}
	for _, value := range vectors.Valid {
		encoded, _ := json.Marshal(value)
		decoded, err := DecodePlatformPrefixProposal(encoded)
		if err != nil || !reflect.DeepEqual(decoded, value) {
			t.Fatalf("decode=%#v err=%v", decoded, err)
		}
	}
	for _, value := range vectors.Invalid {
		if decoded, err := DecodePlatformPrefixProposal(value); err == nil {
			t.Fatalf("accepted invalid proposal %#v", decoded)
		}
	}
	overBound, _ := json.Marshal(PlatformPrefixProposal{Platform: "linux", HomebrewPrefix: "/home/" + strings.Repeat("é", 510)})
	if _, err := DecodePlatformPrefixProposal(overBound); err == nil {
		t.Fatal("accepted UTF-8 byte-over-bound prefix")
	}
}
