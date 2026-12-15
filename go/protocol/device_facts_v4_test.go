package protocol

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

const macOSFactsV4Vector = "device-facts-macos-v4.json"

type deviceFactsV4Corpus struct {
	CanonicalSHA256   string `json:"canonicalSha256"`
	CanonicalLFSHA256 string `json:"canonicalLfSha256"`
	Cases             []struct {
		ID      string                `json:"id"`
		Accept  bool                  `json:"accept"`
		Changes []deviceFactsV3Change `json:"changes"`
	} `json:"cases"`
	RawCases []struct {
		ID      string `json:"id"`
		Find    string `json:"find"`
		Replace string `json:"replace"`
	} `json:"rawCases"`
}

func factsV4Corpus(t *testing.T) deviceFactsV4Corpus {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("..", "..", "vectors", "device-facts-v4-cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var corpus deviceFactsV4Corpus
	if err := json.Unmarshal(data, &corpus); err != nil || len(corpus.Cases) == 0 || len(corpus.RawCases) == 0 {
		t.Fatalf("missing or invalid V4 vector data: %v", err)
	}
	return corpus
}

func factsV4Object(t *testing.T, data []byte) map[string]any {
	t.Helper()
	var value map[string]any
	if err := json.Unmarshal(data, &value); err != nil {
		t.Fatal(err)
	}
	return value
}

func TestDeviceFactsV4CanonicalAndClosed(t *testing.T) {
	raw := inventoryVector(t, macOSFactsV4Vector)
	corpus := factsV4Corpus(t)
	for _, testCase := range corpus.Cases {
		t.Run(testCase.ID, func(t *testing.T) {
			want := factsV4Object(t, raw)
			for _, change := range testCase.Changes {
				target := want
				for _, key := range change.Path[:len(change.Path)-1] {
					target = target[key].(map[string]any)
				}
				key := change.Path[len(change.Path)-1]
				if change.Remove {
					if _, ok := target[key]; !ok {
						t.Fatal("no member to remove", key)
					}
					delete(target, key)
				} else {
					target[key] = change.Value
				}
			}
			input, err := json.Marshal(want)
			if err != nil {
				t.Fatal(err)
			}
			facts, err := DecodeDeviceFactsV4(input)
			if !testCase.Accept {
				if err == nil {
					t.Fatal("accepted invalid V4 facts")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			encoded, err := json.Marshal(facts)
			if err != nil {
				t.Fatal(err)
			}
			if got := factsV4Object(t, encoded); !reflect.DeepEqual(want, got) {
				t.Fatalf("round trip changed members: %s", encoded)
			}
			var again DeviceFactsV4
			if err := json.Unmarshal(encoded, &again); err != nil || !reflect.DeepEqual(facts, again) {
				t.Fatalf("cannot read encoded V4: %v", err)
			}
			if len(testCase.Changes) == 0 {
				canonical := assertDeviceFactsDigest(t, encoded, corpus.CanonicalSHA256)
				withLF := sha256.Sum256(append(canonical, '\n'))
				if hex.EncodeToString(withLF[:]) != corpus.CanonicalLFSHA256 {
					t.Fatalf("canonical bytes with LF: unexpected digest %x", withLF)
				}
			}
		})
	}
}

func TestDeviceFactsV4OriginalBytesAndRevisionIsolation(t *testing.T) {
	raw := inventoryVector(t, macOSFactsV4Vector)
	if _, err := DecodeDeviceFactsV4(raw); err != nil {
		t.Fatal(err)
	}
	for _, edit := range factsV4Corpus(t).RawCases {
		candidate := bytes.Replace(raw, []byte(edit.Find), []byte(edit.Replace), 1)
		if bytes.Equal(raw, candidate) {
			t.Fatal(edit.ID, "did not change the original bytes")
		}
		if _, err := DecodeDeviceFactsV4(candidate); err == nil {
			t.Error(edit.ID, "was accepted")
		}
	}
	for _, candidate := range [][]byte{
		append([]byte{0xef, 0xbb, 0xbf}, raw...), append(bytes.Clone(raw), []byte("{}")...),
		bytes.Replace(raw, []byte("VirtualMac2,1"), []byte{0xff}, 1),
	} {
		if _, err := DecodeDeviceFactsV4(candidate); err == nil {
			t.Error("accepted malformed original bytes")
		}
	}
	if _, err := DecodeDeviceFactsV1(raw); err == nil {
		t.Error("V1 accepted V4")
	}
	if _, err := DecodeDeviceFactsV2(raw); err == nil {
		t.Error("V2 accepted V4")
	}
	for _, candidate := range [][]byte{raw, bytes.Replace(raw, []byte("brewmdm.device-facts/v4"), []byte("brewmdm.device-facts/v3"), 1)} {
		if _, err := DecodeDeviceFactsV3(candidate); err == nil {
			t.Error("V3 accepted the V4 shape")
		}
	}
	for _, name := range []string{"device-facts-v1.json", "device-facts-extended-v1.json", "device-facts-prefix-observations-v2.json", "device-facts-macos-v3.json", "device-facts-linux-v3.json"} {
		candidate := inventoryVector(t, name)
		if _, err := DecodeDeviceFactsV4(candidate); err == nil {
			t.Error("V4 accepted", name)
		}
		if strings.HasSuffix(name, "-v3.json") {
			if _, err := DecodeDeviceFactsV3(candidate); err != nil {
				t.Error("V3 legacy control refused:", name, err)
			}
		}
	}
}

func TestDeviceFactsV4AppliesAuthoritativeLimits(t *testing.T) {
	raw := inventoryVector(t, macOSFactsV4Vector)
	source, err := os.ReadFile(filepath.Join("..", "..", "schema", "device-facts-v4-limits.v1.json"))
	if err != nil {
		t.Fatal(err)
	}
	var limits map[string]int
	if err := json.Unmarshal(source, &limits); err != nil {
		t.Fatal(err)
	}
	bound := limits["commandLineToolsVersionUtf8Bytes"]
	if bound < 1 {
		t.Fatal("missing version bound")
	}
	for _, length := range []int{bound, bound + 1} {
		version := strings.Repeat("9", length)
		input := bytes.Replace(raw, []byte("27.0.0.0.1.1000000000"), []byte(version), 1)
		if bytes.Equal(input, raw) {
			t.Fatal("no bound substitution")
		}
		facts, err := DecodeDeviceFactsV4(input)
		if length == bound && (err != nil || facts.CommandLineTools.Version == nil || *facts.CommandLineTools.Version != version) {
			t.Fatal("version at bound not preserved", err)
		}
		if length > bound && err == nil {
			t.Fatal("accepted over-bound version")
		}
	}
	atLimit := append(bytes.Clone(raw), bytes.Repeat([]byte(" "), int(DeviceFactsV1OuterIngressBytes)-len(raw))...)
	if _, err := DecodeDeviceFactsV4(atLimit); err != nil {
		t.Fatal("body at bound", err)
	}
	if _, err := DecodeDeviceFactsV4(append(atLimit, ' ')); err == nil {
		t.Fatal("accepted over-bound body")
	}
	facts, err := DecodeDeviceFactsV4(raw)
	if err != nil {
		t.Fatal(err)
	}
	facts.CommandLineTools.Path = nil
	if _, err := json.Marshal(facts); err == nil {
		t.Fatal("encoded installed without the fixed path")
	}
}
