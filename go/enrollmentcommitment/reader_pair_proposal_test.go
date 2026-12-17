package enrollmentcommitment

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

type pairedProposalVector struct {
	Expected         ReaderPairProposal
	PairedEnvelope   SignedEnvelope
	Paired, Ordinary struct {
		Raw, BodyDigest, SignedBytesSHA256 string
	}
	CustodyV2Raw      string
	InvalidUTF8Prefix []byte
	Refusals          []struct{ Name, From, To string }
}

func readPairedProposalVector(t *testing.T) pairedProposalVector {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/valid/device-enrollment-reader-pair-proposal-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector pairedProposalVector
	if err := json.Unmarshal(raw, &vector); err != nil {
		t.Fatal(err)
	}
	return vector
}

func TestReaderPairProposalSharedSignatures(t *testing.T) {
	v := readPairedProposalVector(t)
	raw, err := os.ReadFile("../../vectors/valid/device-enrollment-reader-pair-signatures-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var public struct {
		PublicKey, OrdinarySignature, PairedSignature string
	}
	if err := json.Unmarshal(raw, &public); err != nil {
		t.Fatal(err)
	}
	paired := v.PairedEnvelope
	ordinary := paired
	ordinary.BodyDigest = v.Ordinary.BodyDigest
	if paired.BodyDigest == ordinary.BodyDigest {
		t.Fatal("expected distinct fixture digests")
	}
	for _, item := range []struct {
		name, signature string
		envelope        SignedEnvelope
		want            bool
	}{
		{"ordinary", public.OrdinarySignature, ordinary, true},
		{"paired", public.PairedSignature, paired, true},
		{"ordinary signature over paired digest", public.OrdinarySignature, paired, false},
		{"paired signature over ordinary digest", public.PairedSignature, ordinary, false},
	} {
		t.Run(item.name, func(t *testing.T) {
			got, err := VerifySignature(public.PublicKey, item.signature, item.envelope)
			if err != nil || got != item.want {
				t.Fatalf("verified=%t, want %t; error=%v", got, item.want, err)
			}
		})
	}
}

func TestPairedProposalTranscript(t *testing.T) {
	v := readPairedProposalVector(t)
	paired := []byte(v.Paired.Raw)
	got, err := DecodePairedProposal(paired)
	if err != nil || got != v.Expected {
		t.Fatalf("paired proposal = %#v, %v", got, err)
	}
	encoded, err := EncodePairedProposal(v.Expected)
	if err != nil || !bytes.Equal(encoded, paired) {
		t.Fatalf("paired bytes differ: %q, %v", encoded, err)
	}
	digest, err := PairedProposalDigest(paired)
	if err != nil || digest != v.PairedEnvelope.BodyDigest {
		t.Fatalf("paired digest = %q, %v", digest, err)
	}
	if err := MatchPairedCommitment(paired, v.PairedEnvelope, v.Expected); err != nil {
		t.Fatalf("exact paired transcript refused: %v", err)
	}
	assertFrame := func(envelope SignedEnvelope, want string) {
		t.Helper()
		raw, err := json.Marshal(Challenge{MessageType: "enrollment-commitment-challenge", SignedEnvelope: envelope})
		if err != nil {
			t.Fatal(err)
		}
		decoded, err := DecodeChallengeTransport(raw)
		if err != nil {
			t.Fatal(err)
		}
		frames, err := BuildSignedBytes(decoded.SignedEnvelope)
		if err != nil {
			t.Fatal(err)
		}
		hash := sha256.Sum256(frames)
		if got := hex.EncodeToString(hash[:]); got != want {
			t.Fatalf("framed SHA-256 = %s, want %s", got, want)
		}
	}
	assertFrame(v.PairedEnvelope, v.Paired.SignedBytesSHA256)

	ordinary := []byte(v.Ordinary.Raw)
	if got, err := DecodePlatformPrefixProposal(ordinary); err != nil || got != (PlatformPrefixProposal{Platform: "macos", HomebrewPrefix: "/opt/homebrew"}) {
		t.Fatalf("ordinary proposal = %#v, %v", got, err)
	}
	if _, err := DecodePlatformPrefixProposalV2([]byte(v.CustodyV2Raw)); err != nil {
		t.Fatalf("custody v2 proposal refused: %v", err)
	}
	if _, err := DecodePlatformPrefixProposal(paired); err == nil {
		t.Fatal("ordinary decoder admitted paired bytes")
	}
	if _, err := DecodePlatformPrefixProposalV2(paired); err == nil {
		t.Fatal("custody decoder admitted paired bytes")
	}
	ordinaryEnvelope := v.PairedEnvelope
	ordinaryHash := sha256.Sum256(ordinary)
	ordinaryEnvelope.BodyDigest = base64.RawURLEncoding.EncodeToString(ordinaryHash[:])
	if ordinaryEnvelope.BodyDigest != v.Ordinary.BodyDigest {
		t.Fatal("ordinary raw digest differs")
	}
	assertFrame(ordinaryEnvelope, v.Ordinary.SignedBytesSHA256)
	if MatchPairedCommitment(ordinary, ordinaryEnvelope, v.Expected) == nil {
		t.Fatal("ordinary transcript matched despite a separate paired context")
	}
}

func TestPairedProposalRejectsNoncanonicalBytes(t *testing.T) {
	v := readPairedProposalVector(t)
	refuse := func(t *testing.T, raw []byte) {
		t.Helper()
		if _, err := DecodePairedProposal(raw); err == nil {
			t.Error("decoded unexpected bytes")
		}
		if _, err := PairedProposalDigest(raw); err == nil {
			t.Error("hashed unexpected bytes")
		}
		envelope := v.PairedEnvelope
		hash := sha256.Sum256(raw)
		envelope.BodyDigest = base64.RawURLEncoding.EncodeToString(hash[:])
		if MatchPairedCommitment(raw, envelope, v.Expected) == nil {
			t.Error("matched unexpected bytes with their exact digest")
		}
	}
	for _, item := range v.Refusals {
		t.Run(item.Name, func(t *testing.T) {
			if strings.Count(v.Paired.Raw, item.From) != 1 || item.From == item.To {
				t.Fatal("fixture must change exactly one span")
			}
			refuse(t, []byte(strings.Replace(v.Paired.Raw, item.From, item.To, 1)))
		})
	}
	t.Run("invalid UTF-8", func(t *testing.T) { refuse(t, append(v.InvalidUTF8Prefix, []byte(v.Paired.Raw)...)) })
	t.Run("ordinary v1", func(t *testing.T) { refuse(t, []byte(v.Ordinary.Raw)) })
	t.Run("custody v2", func(t *testing.T) { refuse(t, []byte(v.CustodyV2Raw)) })
}

func TestPairedCommitmentRequiresHeldContext(t *testing.T) {
	v := readPairedProposalVector(t)
	raw := []byte(v.Paired.Raw)
	other := "00112233-4455-6677-8899-aabbccddeefe"
	for name, change := range map[string]func(*ReaderPairProposal){
		"generation": func(x *ReaderPairProposal) { x.AuthenticationGeneration = other },
		"claim":      func(x *ReaderPairProposal) { x.ClaimID = other },
		"device":     func(x *ReaderPairProposal) { x.DeviceID = other },
		"enrolment":  func(x *ReaderPairProposal) { x.EnrolmentID = other },
		"instance":   func(x *ReaderPairProposal) { x.InstanceID = other },
		"key":        func(x *ReaderPairProposal) { x.KeyID = other },
	} {
		got := v.Expected
		change(&got)
		if MatchPairedCommitment(raw, v.PairedEnvelope, got) == nil {
			t.Errorf("matched different held %s", name)
		}
	}
	if MatchPairedCommitment(raw, v.PairedEnvelope, ReaderPairProposal{}) == nil {
		t.Error("matched absent held context")
	}
	for _, bad := range []string{"", "00000000-0000-0000-0000-000000000000", strings.ToUpper(other), other + "\n"} {
		value := v.Expected
		value.ClaimID = bad
		if _, err := EncodePairedProposal(value); err == nil {
			t.Errorf("encoded invalid claim UUID %q", bad)
		}
	}
	for name, change := range map[string]func(*SignedEnvelope){
		"version":       func(x *SignedEnvelope) { x.ProtocolVersion = 2 },
		"instance":      func(x *SignedEnvelope) { x.InstanceID = other },
		"device":        func(x *SignedEnvelope) { x.DeviceID = other },
		"key":           func(x *SignedEnvelope) { x.KeyID = other },
		"prefix":        func(x *SignedEnvelope) { x.HomebrewPrefix = "/opt/other" },
		"Linux":         func(x *SignedEnvelope) { x.Platform, x.HomebrewPrefix = "linux", "/home/linuxbrew/.linuxbrew" },
		"legacy digest": func(x *SignedEnvelope) { x.BodyDigest = v.Ordinary.BodyDigest },
		"absent epoch":  func(x *SignedEnvelope) { x.ExpectedPolicyKeyEpoch = nil },
	} {
		envelope := v.PairedEnvelope
		change(&envelope)
		if MatchPairedCommitment(raw, envelope, v.Expected) == nil {
			t.Errorf("matched altered envelope: %s", name)
		}
	}
}
