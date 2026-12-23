package signerpurpose

import (
	"encoding/hex"
	"encoding/json"
	"os"
	"testing"
)

type request struct{ Name, Purpose, PublicKey, SignedBytesHex string }

func (r request) bytes(t *testing.T) []byte {
	t.Helper()
	raw, err := hex.DecodeString(r.SignedBytesHex)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestLinuxSignerPurposesV1(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/valid/linux-signer-purposes-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		SchemaID       string
		Valid, Refused []request
		Unlisted       []string
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if vectors.SchemaID != SchemaIDV1 || len(vectors.Valid) != len(framings) || len(vectors.Refused) == 0 || len(vectors.Unlisted) == 0 {
		t.Fatal("vectors are incomplete")
	}
	for _, item := range vectors.Valid {
		signed := item.bytes(t)
		if admitted, err := RequireAdmissibleV1(item.Purpose, signed, item.PublicKey); err != nil || string(admitted) != item.Purpose {
			t.Errorf("%s refused: %v", item.Purpose, err)
		}
		// Bytes for one purpose are never signed under another name.
		for _, other := range vectors.Valid {
			if other.Purpose == item.Purpose {
				continue
			}
			if _, err := RequireAdmissibleV1(other.Purpose, signed, item.PublicKey); err == nil {
				t.Errorf("%s admitted bytes for %s", other.Purpose, item.Purpose)
			}
		}
		for _, purpose := range vectors.Unlisted {
			if _, err := RequireAdmissibleV1(purpose, signed, item.PublicKey); err == nil {
				t.Errorf("admitted unlisted purpose %q", purpose)
			}
		}
	}
	for _, item := range vectors.Refused {
		if _, err := RequireAdmissibleV1(item.Purpose, item.bytes(t), item.PublicKey); err == nil {
			t.Errorf("%s admitted %s", item.Purpose, item.Name)
		}
	}
}
