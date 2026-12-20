package enrollmentcommitment

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestDecodeReaderSelection(t *testing.T) {
	data, err := os.ReadFile("../../vectors/valid/device-enrollment-reader-selection-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Raw      string
		Refusals []struct{ From, To string }
	}
	if err := json.Unmarshal(data, &vector); err != nil {
		t.Fatal(err)
	}
	raw := []byte(vector.Raw)
	value, err := DecodeReaderSelection(raw)
	if err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(value)
	if err != nil || !bytes.Equal(encoded, raw) {
		t.Fatalf("selection changed: %s (%v)", encoded, err)
	}
	if _, err := DecodeChallengeTransport(raw); err == nil {
		t.Fatal("selection accepted as a challenge")
	}
	if _, err := DecodePairedProposal(raw); err == nil {
		t.Fatal("selection accepted as a proposal")
	}
	refuse := func(input []byte, name string) {
		t.Helper()
		if _, err := DecodeReaderSelection(input); err == nil {
			t.Errorf("accepted %s", name)
		}
	}
	for _, r := range vector.Refusals {
		refuse([]byte(strings.Replace(vector.Raw, r.From, r.To, 1)), r.From+" -> "+r.To)
	}
	refuse([]byte("{}"), "absence as selection")
	refuse(append([]byte{0xff}, raw...), "invalid UTF-8")
	for _, seconds := range []string{"0", "253402300799"} {
		if _, err := DecodeReaderSelection([]byte(strings.Replace(vector.Raw, "1900000000", seconds, 1))); err != nil {
			t.Errorf("rejected Unix second %s: %v", seconds, err)
		}
	}
	padded := append(raw, bytes.Repeat([]byte(" "), 8192-len(raw))...)
	if _, err := DecodeReaderSelection(padded); err != nil {
		t.Fatal("refused exact ingress limit", err)
	}
	refuse(append(padded, ' '), "over ingress limit")
}
