package protocol

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestBrewConfigurationVectorsV2(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/brew-configuration-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct{ Valid, Invalid, RawInvalid map[string]string }
	if err = json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]*bool{"true-at-capacity": new(true), "false": new(false), "absent": nil} {
		t.Run(name, func(t *testing.T) {
			raw := []byte(cases.Valid[name])
			got, err := DecodeBrewConfigurationV2(raw)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeBrewConfigurationV1(raw); err == nil {
				t.Fatal("v1 accepted v2 discriminator")
			}
			var configured *bool
			for _, s := range got.Settings {
				if s.Name == "HOMEBREW_VERIFY_ATTESTATIONS" {
					value := s.Value.(bool)
					configured = &value
				}
			}
			if !reflect.DeepEqual(configured, want) {
				t.Fatal("configured setting was not preserved")
			}
			encoded, err := EncodeBrewConfigurationV2(got)
			if err != nil {
				t.Fatal(err)
			}
			if roundTrip, err := DecodeBrewConfigurationV2(encoded); err != nil || !reflect.DeepEqual(roundTrip, got) {
				t.Fatalf("round trip: %#v, %v", roundTrip, err)
			}
			if name == "true-at-capacity" {
				if uint64(len(got.Settings)) != BrewConfigurationV2MaximumSettingRecords {
					t.Fatal("fixture did not exercise the setting count limit")
				}
				over := bytes.Replace(raw, []byte("]}"), []byte(`,{"name":"HOMEBREW_VERIFY_ATTESTATIONS","value":false}]}`), 1)
				if _, err := DecodeBrewConfigurationV2(over); err == nil {
					t.Fatal("accepted capacity plus one")
				}
				padded := append(append([]byte(nil), raw...), bytes.Repeat([]byte{' '}, int(BrewConfigurationV2OuterIngressBytes)-len(raw))...)
				if _, err := DecodeBrewConfigurationV2(padded); err != nil {
					t.Fatalf("rejected exact byte capacity: %v", err)
				}
				if _, err := DecodeBrewConfigurationV2(append(padded, ' ')); err == nil {
					t.Fatal("accepted byte capacity plus one")
				}
			}
		})
	}
	for _, invalid := range []map[string]string{cases.Invalid, cases.RawInvalid} {
		for name, raw := range invalid {
			t.Run(name, func(t *testing.T) {
				if _, err := DecodeBrewConfigurationV2([]byte(raw)); err == nil {
					t.Fatal("v2 accepted refusal vector")
				}
			})
		}
	}
	disguised, exists := cases.Invalid["v1-with-opt-in"]
	if !exists {
		t.Fatal("missing v1-with-opt-in vector")
	}
	if _, err = DecodeBrewConfigurationV1([]byte(disguised)); err == nil {
		t.Fatal("v1 accepted v2 setting under v1 discriminator")
	}
	legacy, err := os.ReadFile("../../vectors/valid/brew-configuration-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = DecodeBrewConfigurationV2(legacy); err == nil {
		t.Fatal("v2 accepted a valid v1 document")
	}
}

func TestBrewConfigurationVectorsV3(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/brew-configuration-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var cases struct{ Valid, Invalid, StrictInvalid map[string]string }
	if err := json.Unmarshal(raw, &cases); err != nil {
		t.Fatal(err)
	}
	for name, raw := range cases.Valid {
		t.Run(name, func(t *testing.T) {
			data := []byte(raw)
			got, err := DecodeBrewConfigurationV3(data)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := DecodeBrewConfigurationV2(data); err == nil {
				t.Fatal("v2 accepted a v3 document")
			}
			encoded, err := EncodeBrewConfigurationV3(got)
			if err != nil {
				t.Fatal(err)
			}
			if roundTrip, err := DecodeBrewConfigurationV3(encoded); err != nil || !reflect.DeepEqual(roundTrip, got) {
				t.Fatalf("v3 round trip: %v", err)
			}
			// Check every supplied member, including explicit empty vs absent and
			// the lexical IP and DNS spellings; re-decoding alone could lose both.
			var source, written map[string]any
			if json.Unmarshal(data, &source) != nil || json.Unmarshal(encoded, &written) != nil || !reflect.DeepEqual(source, written) {
				t.Fatal("encoder did not preserve the document's field values")
			}
			if name == "all-at-capacity" {
				padded := append(append([]byte(nil), data...), bytes.Repeat([]byte{' '}, int(BrewConfigurationV3OuterIngressBytes)-len(data))...)
				if _, err := DecodeBrewConfigurationV3(padded); err != nil {
					t.Fatalf("v3 refused the inherited byte boundary: %v", err)
				}
				if _, err := DecodeBrewConfigurationV3(append(padded, ' ')); err == nil {
					t.Fatal("v3 accepted byte boundary plus one")
				}
			}
		})
	}
	for _, failures := range []map[string]string{cases.Invalid, cases.StrictInvalid} {
		for name, raw := range failures {
			t.Run(name, func(t *testing.T) {
				if _, err := DecodeBrewConfigurationV3([]byte(raw)); err == nil {
					t.Fatal("v3 accepted a refusal vector")
				}
			})
		}
	}
	typed, err := DecodeBrewConfigurationV3([]byte(cases.Valid["empty-bypass"]))
	if err != nil {
		t.Fatal(err)
	}
	typed.Proxy.HTTPSProxy = new("https://@proxy.example:443")
	if _, err := EncodeBrewConfigurationV3(typed); err == nil {
		t.Fatal("v3 encoder accepted empty userinfo in a typed proxy URL")
	}
}

func TestBrewConfigurationVectorsV1(t *testing.T) {
	for _, name := range []string{"brew-configuration-v1.json", "brew-configuration-empty-v1.json"} {
		raw, _ := os.ReadFile(filepath.Join("../../vectors/valid", name))
		if _, err := DecodeBrewConfigurationV1(raw); err != nil {
			t.Fatal(name, err)
		}
	}
	for _, name := range []string{"brew-configuration-duplicate-name-v1.json", "brew-configuration-bool-for-integer-v1.json", "brew-configuration-out-of-bound-v1.json", "brew-configuration-unknown-name-v1.json", "brew-configuration-too-many-v1.json"} {
		raw, _ := os.ReadFile(filepath.Join("../../vectors/invalid", name))
		if _, err := DecodeBrewConfigurationV1(raw); err == nil {
			t.Fatal("accepted", name)
		}
	}
}
