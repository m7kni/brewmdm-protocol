package deviceauthv2

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestPreauthorisedClaimInitiationV3Vectors(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/valid/device-enrollment-preauthorized-initiation-v3.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		SchemaID, Domain string
		Coordinates      PreauthorisedClaimCoordinatesV3
		Cases            []struct{ Name, Raw, BodyDigest, V2Raw, V2BodyDigest string }
		Refusals         []struct{ From, To string }
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.SchemaID != PreauthorisedClaimInitiationV3SchemaID || vectors.Domain != PreauthorisedClaimProofProjectionDomain ||
		len(vectors.Cases) != 3 || len(vectors.Refusals) == 0 {
		t.Fatal("vectors are incomplete")
	}
	for _, item := range vectors.Cases {
		t.Run(item.Name, func(t *testing.T) {
			initiation, err := DecodePreauthorisedClaimInitiationV3([]byte(item.Raw))
			if err != nil {
				t.Fatal(err)
			}
			digest, err := PreauthorisedClaimProofDigestV3(initiation, vectors.Coordinates)
			if err != nil || digest != item.BodyDigest {
				t.Fatalf("digest = %s, %v", digest, err)
			}
			if digest == item.V2BodyDigest {
				t.Error("the digest does not cover the platform and custody")
			}
			// The two revisions never read each other, and v2 never takes a platform.
			if _, err := DecodeDeviceEnrollmentTransportV2([]byte(item.Raw)); err == nil {
				t.Error("v2 accepted a v3 claim")
			}
			if _, err := DecodeDeviceEnrollmentTransportV2([]byte(item.V2Raw)); err != nil {
				t.Errorf("v2 claim refused: %v", err)
			}
			if _, err := DecodePreauthorisedClaimInitiationV3([]byte(item.V2Raw)); err == nil {
				t.Error("v3 accepted a claim without a platform")
			}
			withPlatform := strings.Replace(item.V2Raw, "{", `{"platform":"macos",`, 1)
			if _, err := DecodeDeviceEnrollmentTransportV2([]byte(withPlatform)); err == nil {
				t.Error("v2 accepted a platform")
			}

			for name, change := range map[string]func(*PreauthorisedClaimInitiationV3, *PreauthorisedClaimCoordinatesV3){
				"no platform": func(i *PreauthorisedClaimInitiationV3, _ *PreauthorisedClaimCoordinatesV3) { i.Platform = "" },
				"half a presenter": func(i *PreauthorisedClaimInitiationV3, _ *PreauthorisedClaimCoordinatesV3) {
					i.HardwareUUID, i.SerialNumber = nil, &i.PublicKey
				},
				"invalid name": func(i *PreauthorisedClaimInitiationV3, _ *PreauthorisedClaimCoordinatesV3) {
					i.ProposedDeviceName = "\xff"
				},
				"no claim": func(_ *PreauthorisedClaimInitiationV3, c *PreauthorisedClaimCoordinatesV3) { c.ClaimID = "" },
			} {
				changed, coordinates := initiation, vectors.Coordinates
				change(&changed, &coordinates)
				if _, err := PreauthorisedClaimProofDigestV3(changed, coordinates); err == nil {
					t.Errorf("digest accepted %s", name)
				}
			}
		})
	}
	linux := vectors.Cases[2].Raw
	for _, edit := range vectors.Refusals {
		if strings.Count(linux, edit.From) != 1 {
			t.Fatalf("%s must match once", edit.From)
		}
		if _, err := DecodePreauthorisedClaimInitiationV3([]byte(strings.Replace(linux, edit.From, edit.To, 1))); err == nil {
			t.Errorf("accepted %s -> %s", edit.From, edit.To)
		}
	}
}
