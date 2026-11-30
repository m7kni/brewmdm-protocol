package enrollmentcommitment

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"testing"
)

func TestCommitmentV2Vectors(t *testing.T) {
	var vectors struct {
		PublicKey string `json:"publicKey"`
		Cases     []struct {
			Name      string           `json:"name"`
			Envelope  SignedEnvelopeV2 `json:"envelope"`
			FramedHex string           `json:"framedHex"`
			Digest    string           `json:"signedBytesSha256"`
			Signature string           `json:"signature"`
		} `json:"cases"`
	}
	raw, err := os.ReadFile("../../vectors/valid/device-enrollment-commitment-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	legacy := readVector(t)
	for index, item := range vectors.Cases {
		t.Run(item.Name, func(t *testing.T) {
			preimage, err := BuildSignedBytesV2(item.Envelope)
			if err != nil || hex.EncodeToString(preimage) != item.FramedHex {
				t.Fatalf("v2 preimage differs: %v", err)
			}
			digest := sha256.Sum256(preimage)
			if hex.EncodeToString(digest[:]) != item.Digest {
				t.Fatal("v2 digest differs")
			}
			if parsed, err := ParseSignedBytesV2(preimage); err != nil || !reflect.DeepEqual(parsed, item.Envelope) {
				t.Fatalf("v2 parse = %#v, %v", parsed, err)
			}
			if verified, err := VerifySignatureV2(vectors.PublicKey, item.Signature, item.Envelope); err != nil || !verified {
				t.Fatalf("v2 signature = %t, %v", verified, err)
			}
			if verified, err := VerifySignatureV2(legacy.PublicKey, legacy.Cases[index].Signature, item.Envelope); err != nil || verified {
				t.Fatalf("v1 signature on v2 = %t, %v", verified, err)
			}
			oldBytes, err := hex.DecodeString(legacy.Cases[index].FramedHex)
			if err != nil {
				t.Fatal(err)
			}
			for _, invalid := range [][]byte{oldBytes, append(bytes.Clone(preimage), 0, 0)} {
				if _, err := ParseSignedBytesV2(invalid); err == nil {
					t.Fatal("v2 accepted the wrong frame count")
				}
			}
			if _, err := ParseSignedBytes(preimage); err == nil {
				t.Fatal("v1 accepted a v2 preimage")
			}

			crossed := vectors.Cases[1-index].Envelope.DeviceIdentityCustody
			changed := item.Envelope
			changed.DeviceIdentityCustody = crossed
			if _, err := BuildSignedBytesV2(changed); err == nil {
				t.Error("builder accepted the crossed pair")
			}
			custodyFrame := func(value string) []byte { return append([]byte{0, byte(len(value))}, value...) }
			changedBytes := bytes.Replace(preimage, custodyFrame(item.Envelope.DeviceIdentityCustody), custodyFrame(crossed), 1)
			if bytes.Equal(preimage, changedBytes) {
				t.Fatal("custody frame was not replaced")
			}
			if _, err := ParseSignedBytesV2(changedBytes); err == nil {
				t.Error("parser accepted crossed custody")
			}

			enc, err := json.Marshal(ChallengeV2{MessageType: "enrollment-commitment-challenge", SignedEnvelopeV2: item.Envelope})
			if err != nil {
				t.Fatal(err)
			}
			var challenge map[string]any
			if err := json.Unmarshal(enc, &challenge); err != nil {
				t.Fatal(err)
			}
			checkCommitmentV2Transport(t, challenge, crossed, func(raw []byte) error { _, err := DecodeChallengeTransportV2(raw); return err })
			challenge["messageType"] = "enrollment-commitment-submission"
			challenge["signature"] = item.Signature
			for _, key := range []string{"instanceId", "proofKind", "method", "registeredRoute", "issuedAt", "expiresAt"} {
				delete(challenge, key)
			}
			checkCommitmentV2Transport(t, challenge, crossed, func(raw []byte) error { _, err := DecodeSubmissionTransportV2(raw); return err })
		})
	}
}

func checkCommitmentV2Transport(t *testing.T, value map[string]any, crossed string, decode func([]byte) error) {
	t.Helper()
	enc, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := decode(enc); err != nil {
		t.Fatalf("valid transport refused: %v", err)
	}
	custody := value["deviceIdentityCustody"]
	for _, bad := range []any{crossed, "state-file-signer-service/v1", "unknown", "", nil} {
		value["deviceIdentityCustody"] = bad
		enc, _ := json.Marshal(value)
		if err := decode(enc); err == nil {
			t.Errorf("accepted custody %v", bad)
		}
	}
	delete(value, "deviceIdentityCustody")
	enc, _ = json.Marshal(value)
	if err := decode(enc); err == nil {
		t.Error("accepted missing custody")
	}
	value["deviceIdentityCustody"] = custody
	for key, bad := range map[string]any{"platform": "unknown", "protocolVersion": 1, "homebrewPrefix": "/home/linuxbrew/alternate"} {
		original := value[key]
		value[key] = bad
		enc, _ := json.Marshal(value)
		if err := decode(enc); err == nil {
			t.Errorf("accepted %s=%v", key, bad)
		}
		value[key] = original
	}
}

func TestCommitmentV2AppliesItsLimitsFile(t *testing.T) {
	raw, err := os.ReadFile("../../schema/device-enrollment-commitment-v2-limits.v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var limits struct {
		SignedFrames                   int `json:"signedFrames"`
		DeviceIdentityCustodyUtf8Bytes int `json:"deviceIdentityCustodyUtf8Bytes"`
	}
	if err := json.Unmarshal(raw, &limits); err != nil {
		t.Fatal(err)
	}
	if limits.SignedFrames != DeviceEnrollmentCommitmentV2SignedFrames ||
		limits.DeviceIdentityCustodyUtf8Bytes != DeviceEnrollmentCommitmentV2DeviceIdentityCustodyUtf8Bytes {
		t.Fatalf("generated limits differ from %+v", limits)
	}
	if uint64(limits.SignedFrames) != DeviceEnrollmentCommitmentV1SignedFrames+1 {
		t.Fatal("v2 adds exactly the custody frame")
	}
}
