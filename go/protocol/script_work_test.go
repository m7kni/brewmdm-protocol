package protocol

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"reflect"
	"regexp"
	"strings"
	"testing"
)

type scriptWorkText struct {
	Limit, Unit, Prefix string
	Plus                int
}

type scriptWorkCount struct {
	Limit string
	Index int
	Plus  int
}

type scriptWorkVectors struct {
	Trust   ScriptWorkTrustV1
	Valid   map[string]json.RawMessage
	Members []struct {
		ID         string
		Seed       string
		Path       []any
		Value      json.RawMessage
		Text       *scriptWorkText
		Number     *scriptWorkCount
		Copies     *scriptWorkCount
		Parameters *scriptWorkCount
		Waiting    *scriptWorkCount
		Zeros      *scriptWorkCount
		Accept     bool
	}
	Raw []struct{ ID, Seed, Raw string }
	// Sized records are valid ones, padded with spaces to an exact length.
	Sized []struct {
		ID, Seed, Limit string
		Plus            int
		Accept          bool
	}
	// Envelopes carry the payload as text so that a reader can see what was signed.
	Envelopes []struct {
		ID      string
		Refusal *string
		// PayloadSHA256 is given for each accepted document.
		PayloadSHA256 string
		// PublicKey replaces the trusted key for this case.
		PublicKey string
		Now       uint64
		Payload   string
		Signature string
		Fill      *struct {
			Marker, Unit, Limit string
			Count, Plus         int
		}
		Pad  *scriptWorkCount
		Edit *struct{ Find, Replace string }
	}
}

func readScriptWorkVectors(t *testing.T) (scriptWorkVectors, map[string]int) {
	t.Helper()
	var vectors scriptWorkVectors
	limits := map[string]int{}
	for path, target := range map[string]any{"../../vectors/script-work-v1.json": &vectors, "../../schema/script-work-limits.v1.json": &limits} {
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(raw, target); err != nil {
			t.Fatal(err)
		}
	}
	return vectors, limits
}

func decodeScriptWorkSeed(seed string, raw []byte) (any, error) {
	switch seed {
	case "scriptWorkPayload":
		return DecodeScriptWorkPayloadV1(raw)
	case "scriptWorkStatus", "scriptWorkStatusWithoutKey":
		return DecodeScriptWorkStatusV1(raw)
	case "policyRoot":
		return DecodePolicyRootV1(raw)
	}
	return DecodeScriptWorkRunV1(raw)
}

func scriptWorkVectorID(index int) string {
	return fmt.Sprintf("90000000-0000-4000-8000-%012d", index+1)
}

func setScriptWorkMember(t *testing.T, node any, path []any, value json.RawMessage) any {
	t.Helper()
	if len(path) == 0 {
		return value
	}
	switch key := path[0].(type) {
	case string:
		object := node.(map[string]any)
		if len(path) == 1 && value == nil {
			delete(object, key)
		} else {
			object[key] = setScriptWorkMember(t, object[key], path[1:], value)
		}
		return object
	case float64:
		array := node.([]any)
		array[int(key)] = setScriptWorkMember(t, array[int(key)], path[1:], value)
		return array
	}
	t.Fatal("unknown path member")
	return nil
}

func TestScriptWorkVectors(t *testing.T) {
	vectors, limits := readScriptWorkVectors(t)
	parse := func(raw []byte) (node any) {
		decoder := json.NewDecoder(strings.NewReader(string(raw)))
		decoder.UseNumber()
		if err := decoder.Decode(&node); err != nil {
			t.Fatal(err)
		}
		return node
	}
	encode := func(value any) json.RawMessage {
		raw, err := json.Marshal(value)
		if err != nil {
			t.Fatal(err)
		}
		return raw
	}
	for seed, raw := range vectors.Valid {
		if _, err := decodeScriptWorkSeed(seed, raw); err != nil {
			t.Fatalf("valid %s: %v", seed, err)
		}
	}
	for _, test := range vectors.Members {
		t.Run(test.ID, func(t *testing.T) {
			value := test.Value
			switch {
			case test.Text != nil:
				value = encode(test.Text.Prefix + strings.Repeat(test.Text.Unit, limits[test.Text.Limit]+test.Text.Plus-len(test.Text.Prefix)))
			case test.Number != nil:
				value = encode(limits[test.Number.Limit] + test.Number.Plus)
			case test.Copies != nil:
				var rows []any
				for i := range limits[test.Copies.Limit] + test.Copies.Plus {
					row := parse(vectors.Valid[test.Seed]).(map[string]any)["entries"].([]any)[test.Copies.Index].(map[string]any)
					if row["entryId"] == row["scriptId"] {
						row["scriptId"] = scriptWorkVectorID(i)
					}
					row["entryId"] = scriptWorkVectorID(i)
					rows = append(rows, row)
				}
				value = encode(rows)
			case test.Parameters != nil:
				var rows []any
				for i := range limits[test.Parameters.Limit] + test.Parameters.Plus {
					rows = append(rows, map[string]any{"name": fmt.Sprintf("PARAM_%d", i), "value": ""})
				}
				value = encode(rows)
			case test.Waiting != nil:
				var rows []any
				for i := range limits[test.Waiting.Limit] + test.Waiting.Plus {
					rows = append(rows, map[string]any{"entryId": scriptWorkVectorID(i), "reason": "clock-behind"})
				}
				value = encode(rows)
			case test.Zeros != nil:
				value = encode(make([]int, limits[test.Zeros.Limit]+test.Zeros.Plus))
			}
			raw := encode(setScriptWorkMember(t, parse(vectors.Valid[test.Seed]), test.Path, value))
			if _, err := decodeScriptWorkSeed(test.Seed, raw); (err == nil) != test.Accept {
				t.Fatalf("accepted = %t, want %t", err == nil, test.Accept)
			}
		})
	}
	for _, test := range vectors.Raw {
		t.Run(test.ID, func(t *testing.T) {
			if _, err := decodeScriptWorkSeed(test.Seed, []byte(test.Raw)); err == nil {
				t.Fatal("accepted")
			}
		})
	}
	for _, test := range vectors.Sized {
		t.Run(test.ID, func(t *testing.T) {
			raw := encode(vectors.Valid[test.Seed])
			raw = append(raw, strings.Repeat(" ", limits[test.Limit]+test.Plus-len(raw))...)
			if _, err := decodeScriptWorkSeed(test.Seed, raw); (err == nil) != test.Accept {
				t.Fatalf("accepted = %t, want %t", err == nil, test.Accept)
			}
		})
	}
	for _, test := range vectors.Envelopes {
		t.Run(test.ID, func(t *testing.T) {
			payload := test.Payload
			if test.Fill != nil {
				count := test.Fill.Count + limits[test.Fill.Limit] + test.Fill.Plus
				payload = strings.ReplaceAll(payload, test.Fill.Marker, strings.Repeat(test.Fill.Unit, count))
			}
			raw := string(encode(ScriptWorkEnvelopeV1{SchemaVersion: 1, Payload: encodeBase64URL([]byte(payload)), Signature: test.Signature}))
			if test.Edit != nil {
				raw = strings.Replace(raw, test.Edit.Find, test.Edit.Replace, 1)
			}
			if test.Pad != nil {
				raw += strings.Repeat(" ", limits[test.Pad.Limit]+test.Pad.Plus-len(raw))
			}
			trust := vectors.Trust
			if test.PublicKey != "" {
				trust.PublicKey = test.PublicKey
			}
			value, err := AuthenticateScriptWorkV1([]byte(raw), trust, test.Now)
			var refusal *ScriptWorkRefusalV1
			switch {
			case test.Refusal == nil:
				if err != nil || value.Payload.InstanceID != vectors.Trust.InstanceID {
					t.Fatalf("refused: %v", err)
				}
				if value.PayloadSHA256 != test.PayloadSHA256 {
					t.Fatalf("payload digest = %s, want %s", value.PayloadSHA256, test.PayloadSHA256)
				}
			case !errors.As(err, &refusal) || refusal.Code != *test.Refusal || !errors.Is(err, ErrInvalidProtocol):
				t.Fatalf("got %v, want %s", err, *test.Refusal)
			}
		})
	}
}

func TestScriptWorkRefusesInvalidUTF8(t *testing.T) {
	vectors, _ := readScriptWorkVectors(t)
	raw := strings.Replace(string(vectors.Valid["scriptWorkRun"]), "London", "\xff", 1)
	if _, err := DecodeScriptWorkRunV1([]byte(raw)); err == nil {
		t.Fatal("accepted")
	}
}

// The shared validator must use the bounds it is given. The two contracts hold
// the same numbers today, so the vectors cannot tell which limits it applies.
func TestScriptWorkAttributeBoundsAreTheCallers(t *testing.T) {
	_, limits := readScriptWorkVectors(t)
	if scriptWorkAttributeBounds != (managedScriptAttributeBounds{
		stringBytes:    uint64(limits["attributeStringBytes"]), // #nosec G115 -- a positive limit.
		integerMinimum: -int64(limits["attributeIntegerMagnitude"]),
		integerMaximum: int64(limits["attributeIntegerMagnitude"]),
	}) {
		t.Fatalf("bounds = %+v", scriptWorkAttributeBounds)
	}
	small := managedScriptAttributeBounds{stringBytes: 2, integerMinimum: -3, integerMaximum: 3}
	for _, test := range []struct {
		kind, value string
		accept      bool
	}{
		{"string", `"ab"`, true}, {"string", `"abc"`, false},
		{"integer", "3", true}, {"integer", "4", false}, {"integer", "-3", true}, {"integer", "-4", false},
	} {
		attribute := ManagedScriptResultAttributeV1{DefinitionID: scriptWorkVectorID(0), ValueType: test.kind, Value: json.RawMessage(test.value)}
		if validManagedScriptResultAttributeV1(attribute, small) != test.accept {
			t.Errorf("%s %s: accepted = %t, want %t", test.kind, test.value, !test.accept, test.accept)
		}
	}
}

// The policy bound holds the same number, so no vector can tell which one is
// applied. This refuses a call to the policy helpers in the script work codec.
func TestScriptWorkIntegersUseTheirOwnLimit(t *testing.T) {
	_, limits := readScriptWorkVectors(t)
	maximum := uint64(limits["maximumInteger"]) // #nosec G115 -- a positive limit.
	if !scriptWorkIntegers(0, maximum) || scriptWorkIntegers(0, maximum+1) {
		t.Fatalf("the bound is not %d", maximum)
	}
	source, err := os.ReadFile("script_work.go")
	if err != nil {
		t.Fatal(err)
	}
	if found := regexp.MustCompile(`\b(safe|allSafe)\(`).Find(source); found != nil {
		t.Fatalf("script_work.go calls the policy bound %s...)", found)
	}
}

// No valid record reaches either bound, so the vectors cannot tell the bound
// from the structure. This reads shapes that only the bound refuses.
func TestScriptWorkDepthAndNodeLimits(t *testing.T) {
	_, limits := readScriptWorkVectors(t)
	zeros := func(count int) []byte { return []byte("[" + strings.Repeat("0,", count-1) + "0]") }
	nested := func(depth int) []byte { return []byte(strings.Repeat("[", depth) + strings.Repeat("]", depth)) }
	var flat []uint64
	// The array is a node too.
	if err := decodeScriptWork(zeros(limits["aggregateJsonNodes"]-1), ScriptWorkV1PayloadBytes, true, &flat); err != nil {
		t.Fatalf("at the node limit: %v", err)
	}
	if err := decodeScriptWork(zeros(limits["aggregateJsonNodes"]), ScriptWorkV1PayloadBytes, true, &flat); err == nil {
		t.Fatal("accepted one node past the limit")
	}
	var deep [][][][][][]uint64
	if err := decodeScriptWork(nested(limits["nestingDepth"]), ScriptWorkV1PayloadBytes, true, &deep); err != nil {
		t.Fatalf("at the depth limit: %v", err)
	}
	if err := decodeScriptWork(nested(limits["nestingDepth"]+1), ScriptWorkV1PayloadBytes, true, &deep); err == nil {
		t.Fatal("accepted one level past the limit")
	}
}

func TestScriptWorkDeviceKeyDigestCoversTheWholePoint(t *testing.T) {
	digest, err := ScriptWorkDeviceKeySHA256V1("BKiC5p5cb_f0XLj_GhJGjpKJ9vqSwh4BDkGUrMnPw9OcTSRdt47TtO_LJoywqcEtDpquf0fwa5scw4SJLDjQ3wA")
	if err != nil || digest != "qpHwpy6hfk-OjB42SN5X7W0_uYCF57hOFkc7aaNkxEs" {
		t.Fatalf("digest = %q, %v", digest, err)
	}
	if _, err := ScriptWorkDeviceKeySHA256V1("AAAA"); err == nil {
		t.Fatal("digested a value that is not a public key")
	}
}

// The writer must produce bytes that its own reader accepts unchanged, and must
// refuse what the reader would refuse.
func TestScriptWorkEncoding(t *testing.T) {
	vectors, _ := readScriptWorkVectors(t)
	payload, err := DecodeScriptWorkPayloadV1(vectors.Valid["scriptWorkPayload"])
	if err != nil {
		t.Fatal(err)
	}
	payload.Entries[0].Body = "echo '<&>'"
	raw, err := EncodeScriptWorkPayloadV1(payload)
	if err != nil || !strings.Contains(string(raw), "echo '<&>'") {
		t.Fatalf("payload was not written plainly: %v", err)
	}
	again, err := DecodeScriptWorkPayloadV1(raw)
	if err != nil || !reflect.DeepEqual(again, payload) {
		t.Fatalf("payload did not round trip: %v", err)
	}
	// encoding/json would write U+FFFD in its place, so the signed script would not be the given one.
	payload.Entries[0].Body = "echo \xff"
	if _, err := EncodeScriptWorkPayloadV1(payload); err == nil {
		t.Fatal("replaced invalid UTF-8")
	}
	payload.Entries[0].Body = "echo \ufffd"
	if _, err := EncodeScriptWorkPayloadV1(payload); err != nil {
		t.Fatalf("refused a plain U+FFFD: %v", err)
	}
	payload.Entries = nil
	if _, err := EncodeScriptWorkPayloadV1(payload); err == nil {
		t.Fatal("wrote null entries")
	}
	payload.Entries = append(again.Entries, again.Entries[0])
	if _, err := EncodeScriptWorkPayloadV1(payload); err == nil {
		t.Fatal("wrote a repeated entry")
	}
	for size, accept := range map[uint64]bool{0: false, 65536: true, ScriptWorkV1PayloadBytes: true, ScriptWorkV1PayloadBytes + 1: false} {
		_, signErr := BuildScriptWorkSignedBytesV1(make([]byte, size))
		_, wrapErr := EncodeScriptWorkEnvelopeV1(make([]byte, size), vectors.Envelopes[0].Signature)
		if (signErr == nil) != accept || (wrapErr == nil) != accept {
			t.Fatalf("%d bytes: sign %v, wrap %v", size, signErr, wrapErr)
		}
	}
	root, err := DecodePolicyRootV1(vectors.Valid["policyRoot"])
	if err != nil {
		t.Fatal(err)
	}
	if raw, err := EncodePolicyRootV1(root); err != nil || string(raw) == "" {
		t.Fatal("policy root was not written")
	}
	root.Origin += "/"
	if _, err := EncodePolicyRootV1(root); err == nil {
		t.Fatal("wrote a policy root with a path")
	}
}
