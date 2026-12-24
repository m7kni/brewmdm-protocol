package deviceauthv2

import (
	"bytes"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestReaderCapabilityCandidatesV7V8(t *testing.T) {
	t.Run("private taps", func(t *testing.T) {
		checkReaderCandidateFixtures(t, "v7", DecodeReaderCapabilityCandidateV7, EncodeReaderCapabilityCandidateV7,
			ReaderCapabilityCandidateBodyDigestV7, ReaderCapabilitySetDigestV7, ValidPrivateTapReaderSetV7)
	})
	t.Run("group projection", func(t *testing.T) {
		checkReaderCandidateFixtures(t, "v8", DecodeReaderCapabilityCandidateV8, EncodeReaderCapabilityCandidateV8,
			ReaderCapabilityCandidateBodyDigestV8, ReaderCapabilitySetDigestV8, ValidGroupProjectionReaderSetV8)
	})
}

func TestReaderCapabilityCandidateV10(t *testing.T) {
	checkReaderCandidateFixtures(t, "v10", DecodeReaderCapabilityCandidateV10, EncodeReaderCapabilityCandidateV10,
		ReaderCapabilityCandidateBodyDigestV10, ReaderCapabilitySetDigestV10, ValidCombinedReaderSetV10)
}

func TestReaderCapabilityCandidateV11(t *testing.T) {
	terms := []string{
		"linux-formula-operations-reader/v1",
		"upgrade-safety-reader/v1",
		"version-ceilings-enforcement/v1",
		"version-locking-visibility/v1",
	}
	claim := LinuxFormulaReaderCapabilitiesV11()
	if !reflect.DeepEqual(claim, terms) || !ValidLinuxFormulaReaderSetV11(terms) {
		t.Fatal("the executor must be able to check safety, ceilings and locks")
	}
	claim[0] = "changed"
	if !ValidLinuxFormulaReaderSetV11(terms) {
		t.Fatal("a caller changed the shared reader set")
	}
	for i, term := range terms {
		partial := append(append([]string{}, terms[:i]...), terms[i+1:]...)
		if ValidLinuxFormulaReaderSetV11(partial) {
			t.Errorf("accepted a candidate without %s", term)
		}
	}

	checkReaderCandidateFixtures(t, "v11", DecodeReaderCapabilityCandidateV11, EncodeReaderCapabilityCandidateV11,
		ReaderCapabilityCandidateBodyDigestV11, ReaderCapabilitySetDigestV11, ValidLinuxFormulaReaderSetV11)
}

func checkReaderCandidateFixtures[T ReaderCapabilityCandidateV7 | ReaderCapabilityCandidateV8 | ReaderCapabilityCandidateV10 | ReaderCapabilityCandidateV11](t *testing.T, version string,
	decode func([]byte) (T, error), encode func(T) ([]byte, error), bodyDigest func([]byte) (string, error),
	setDigest func([]string) (string, error), admitSet func([]string) bool,
) {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/reader-capability-candidate-" + version + ".json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture struct {
		Cases []struct{ ID, RawJSON, Result, BodyDigest, SetDigest string }
	}
	if err := json.Unmarshal(raw, &fixture); err != nil || len(fixture.Cases) == 0 {
		t.Fatal("missing candidate vectors", err)
	}
	for _, item := range fixture.Cases {
		t.Run(item.ID, func(t *testing.T) {
			raw := []byte(item.RawJSON)
			candidate, err := decode(raw)
			switch item.Result {
			case "accept", "reject-session":
				if err != nil {
					t.Fatal("valid wire claim was refused", err)
				}
				if admitSet(ReaderCapabilityCandidateV2(candidate).ReaderCapabilities) != (item.Result == "accept") {
					t.Fatal("unexpected session set decision")
				}
			case "reject-schema", "reject-codec":
				if err == nil {
					t.Fatal("invalid wire claim was accepted")
				}
				if got, err := bodyDigest(raw); err == nil || got != "" {
					t.Fatal("invalid claim produced a body digest")
				}
				return
			default:
				t.Fatal("unknown vector result", item.Result)
			}
			encoded, err := encode(candidate)
			if err != nil {
				t.Fatal(err)
			}
			if decoded, err := decode(encoded); err != nil || !reflect.DeepEqual(decoded, candidate) {
				t.Fatal("encode/decode changed the claim", err)
			}
			if item.Result == "accept" {
				if got, err := bodyDigest(raw); err != nil || got != item.BodyDigest {
					t.Fatal("wrong original body digest", got, err)
				}
				if got, err := setDigest(ReaderCapabilityCandidateV2(candidate).ReaderCapabilities); err != nil || got != item.SetDigest {
					t.Fatal("wrong ordered set digest", got, err)
				}
			}
			if _, err := DecodeReaderCapabilityCandidateV6(raw); err == nil {
				t.Fatal("sealed v6 candidate reader accepted a new tag")
			}
			capabilities := ReaderCapabilityCandidateV2(candidate).ReaderCapabilities
			if got, err := ReaderCapabilitySetDigestV6(capabilities); err == nil || got != "" {
				t.Fatal("sealed v6 digest accepted a new reader set")
			}
			if item.ID == "complete" {
				wrongTierDigest := ReaderCapabilitySetDigestV8
				if version == "v8" {
					wrongTierDigest = ReaderCapabilitySetDigestV7
				}
				if got, err := wrongTierDigest(capabilities); err == nil || got != "" {
					t.Fatal("digest accepted the other reader tier's set")
				}
				if version != "v7" {
					if got, err := setDigest(capabilities[1:]); err == nil || got != "" {
						t.Fatal("digest accepted an incomplete reader set")
					}
				}
				for name, invalid := range map[string][]byte{
					"escaped member":   bytes.Replace(raw, []byte(`"deviceId"`), []byte(`"device\u0049d"`), 1),
					"duplicate member": append([]byte(`{"deviceId":"ffeeddcc-bbaa-9988-7766-554433221100",`), raw[1:]...),
					"trailing object":  append(bytes.Clone(raw), []byte(`{}`)...),
					"malformed text":   append(bytes.Clone(raw), 0xff),
				} {
					if _, err := decode(invalid); err == nil {
						t.Errorf("accepted %s", name)
					}
				}
			}
		})
	}
}
