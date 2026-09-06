package deviceauthv2

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestReaderCapabilityCandidatesConformToSharedCorpus(t *testing.T) {
	var valid struct {
		ReaderCapabilityCandidates []struct {
			ID           string         `json:"id"`
			Candidate    map[string]any `json:"candidate"`
			Capabilities []string       `json:"capabilities"`
			Digest       string         `json:"digest"`
		} `json:"readerCapabilityCandidates"`
	}
	readReaderCapabilityCorpus(t, "valid", &valid)
	for _, vector := range valid.ReaderCapabilityCandidates {
		t.Run(vector.ID, func(t *testing.T) {
			raw, err := json.Marshal(vector.Candidate)
			if err != nil {
				t.Fatal(err)
			}
			candidate, err := DecodeReaderCapabilityCandidateV1(raw)
			if err != nil {
				t.Fatal(err)
			}
			if got, want := candidate.ReaderCapabilities, vector.Capabilities; !sameStrings(got, want) {
				t.Fatalf("capabilities = %q, want %q", got, want)
			}
			digest, err := ReaderCapabilitySetDigestV1(candidate.ReaderCapabilities)
			if err != nil || digest != vector.Digest {
				t.Fatalf("digest = %q, %v; want %q", digest, err, vector.Digest)
			}
		})
	}
}

func TestReaderCapabilityCandidatesRefuseSharedInvalidCorpus(t *testing.T) {
	var invalid struct {
		ReaderCapabilityCandidates []struct {
			ID        string         `json:"id"`
			Candidate map[string]any `json:"candidate"`
			Raw       string         `json:"raw"`
		} `json:"readerCapabilityCandidates"`
	}
	readReaderCapabilityCorpus(t, "invalid", &invalid)
	for _, vector := range invalid.ReaderCapabilityCandidates {
		t.Run(vector.ID, func(t *testing.T) {
			raw := []byte(vector.Raw)
			if vector.Raw == "" {
				var err error
				raw, err = json.Marshal(vector.Candidate)
				if err != nil {
					t.Fatal(err)
				}
			}
			_, err := DecodeReaderCapabilityCandidateV1(raw)
			if err == nil {
				t.Fatal("accepted invalid reader capability candidate")
			}
		})
	}
}

func TestEncodeReaderCapabilityCandidateUsesCanonicalIncapableState(t *testing.T) {
	base := ReaderCapabilityCandidateV1{
		DeviceID: "00112233-4455-6677-8899-aabbccddeeff",
		KeyID:    "11223344-5566-7788-99aa-bbccddeeff00",
	}
	want := []byte(`{"deviceId":"00112233-4455-6677-8899-aabbccddeeff","keyId":"11223344-5566-7788-99aa-bbccddeeff00"}`)
	for _, capabilities := range [][]string{nil, {}} {
		base.ReaderCapabilities = capabilities
		got, err := EncodeReaderCapabilityCandidateV1(base)
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Fatalf("encoded candidate = %s, want %s", got, want)
		}
	}
}

func readReaderCapabilityCorpus(t *testing.T, kind string, target any) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "vectors", kind, "device-authentication-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, target); err != nil {
		t.Fatal(err)
	}
}

func sameStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for i := range left {
		if left[i] != right[i] {
			return false
		}
	}
	return true
}
