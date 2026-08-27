package upgradesafety

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"
)

func TestCanonicalStringPreservesLiteralUnicodeEscapeText(t *testing.T) {
	tests := []struct {
		name  string
		value string
		want  string
	}{
		{name: "actual encoder escapes", value: "<>&\u2028\u2029", want: "\"<>&\u2028\u2029\""},
		{name: "literal escape text", value: `\u003c|\u003e|\u0026|\u2028|\u2029`, want: `"\\u003c|\\u003e|\\u0026|\\u2028|\\u2029"`},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var out bytes.Buffer
			if err := canonical(&out, test.value); err != nil {
				t.Fatal(err)
			}
			if out.String() != test.want {
				t.Fatalf("canonical string = %q, want %q", out.String(), test.want)
			}
			var roundTrip string
			if err := json.Unmarshal(out.Bytes(), &roundTrip); err != nil || roundTrip != test.value {
				t.Fatalf("canonical string did not round-trip: value=%q err=%v", roundTrip, err)
			}
		})
	}
}

func TestVectorsAndTransitions(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/valid/upgrade-safety-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vector struct {
		Status                 json.RawMessage `json:"status"`
		Receipt                json.RawMessage `json:"receipt"`
		StatusPreimage         string          `json:"statusPreimage"`
		ReceiptPreimage        string          `json:"receiptPreimage"`
		EscapingStatus         json.RawMessage `json:"escapingStatus"`
		EscapingStatusPreimage string          `json:"escapingStatusPreimage"`
	}
	if json.Unmarshal(raw, &vector) != nil {
		t.Fatal("vector")
	}
	status, err := DecodeStatusV1(vector.Status)
	if err != nil {
		t.Fatal(err)
	}
	receipt, err := DecodeReceiptV1(vector.Receipt)
	if err != nil {
		t.Fatal(err)
	}
	sp, _, _ := StatusDigestV1(status)
	rp, _, _ := ReceiptDigestV1(receipt)
	if string(sp) != vector.StatusPreimage || string(rp) != vector.ReceiptPreimage {
		t.Fatal("digest preimage drift")
	}
	escapingStatus, err := DecodeStatusV1(vector.EscapingStatus)
	if err != nil {
		t.Fatal(err)
	}
	escapingPreimage, _, err := StatusDigestV1(escapingStatus)
	if err != nil || string(escapingPreimage) != vector.EscapingStatusPreimage {
		t.Fatal("escaping digest preimage drift")
	}
	if !ValidTransitionV1(StateV1Ready, StateV1Started) || ValidTransitionV1(StateV1Evaluating, StateV1Started) {
		t.Fatal("transition table drift")
	}
}
func TestStrictRefusals(t *testing.T) {
	raw, _ := os.ReadFile("../../vectors/valid/upgrade-safety-v1.json")
	var vector map[string]json.RawMessage
	_ = json.Unmarshal(raw, &vector)
	var status map[string]any
	_ = json.Unmarshal(vector["status"], &status)
	status["state"] = "applied"
	candidate, _ := json.Marshal(status)
	if _, err := DecodeStatusV1(candidate); err == nil {
		t.Fatal("accepted unknown state")
	}
	duplicate := []byte(`{"schemaId":"urn:brewmdm:protocol:upgrade-safety-receipt:v1","schemaId":"urn:brewmdm:protocol:upgrade-safety-receipt:v1"}`)
	if _, err := DecodeReceiptV1(duplicate); err == nil {
		t.Fatal("accepted duplicate")
	}
}

func TestNotificationGraceRequiresItsAnchor(t *testing.T) {
	raw, _ := os.ReadFile("../../vectors/valid/upgrade-safety-v1.json")
	var vector struct {
		Status json.RawMessage `json:"status"`
	}
	_ = json.Unmarshal(raw, &vector)
	var status StatusV1
	_ = json.Unmarshal(vector.Status, &status)
	status.Sequence = 1
	status.PreviousStatusDigest = &status.StatusDigest
	status.State = StateV1NotificationGrace
	status.ObservedBlockingProcesses = &[]ObservedBlockingProcessV1{{Kind: "bundle-identifier", Value: "com.example.app"}}
	count := uint64(1)
	status.ObservedBlockingProcessCount = &count
	next := status.ObservedAt + 900
	status.NextEvaluationAt = &next
	status.NotificationGraceStartedAt = nil
	_, status.StatusDigest, _ = StatusDigestV1(status)
	if ValidStatusV1(status) {
		t.Fatal("accepted notification grace without its immutable start")
	}
}

func TestJSONPreflightEnforcesDepthAndNodeLimits(t *testing.T) {
	tooDeep := []byte(strings.Repeat("[", int(NestingDepth)+1) + "null" + strings.Repeat("]", int(NestingDepth)+1))
	if validJSONStructure(tooDeep) {
		t.Fatal("accepted JSON over the nesting-depth limit")
	}
	items := make([]string, int(AggregateJsonNodes))
	for index := range items {
		items[index] = "null"
	}
	if validJSONStructure([]byte("[" + strings.Join(items, ",") + "]")) {
		t.Fatal("accepted JSON over the aggregate-node limit")
	}
}
