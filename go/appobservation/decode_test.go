package appobservation

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

const (
	patcherReceipt = "patcherProgressReceipt"
	pendingReceipt = "pendingAppReceipt"
)

var receiptDecoders = map[string]func([]byte) (any, error){
	patcherReceipt: untypedDecoder(DecodePatcherProgressReceiptV1),
	pendingReceipt: untypedDecoder(DecodePendingAppReceiptV1),
}

func untypedDecoder[T any](decode func([]byte) (T, error)) func([]byte) (any, error) {
	return func(raw []byte) (any, error) { return decode(raw) }
}

type receiptMutation struct {
	ID, Receipt string
	Path        []string
	Value       json.RawMessage // Absent removes a member; explicit JSON null sets it.
}

type rawReceiptEdit struct {
	ID, Receipt, Find, PrependHex, AppendHex string
	Replace, ReplaceHex                      *string
	Accept                                   bool
}

type receiptVectors struct {
	Valid                            map[string]json.RawMessage
	ValidEvidence                    map[string][]json.RawMessage
	InvalidMembers, InvalidSemantics []receiptMutation
	Raw                              []rawReceiptEdit
}

func readReceiptVectors(t *testing.T) receiptVectors {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/app-observation-receipts-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors receiptVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.Valid) != len(receiptDecoders) || len(vectors.ValidEvidence) != len(receiptDecoders) ||
		len(vectors.InvalidMembers) == 0 || len(vectors.InvalidSemantics) == 0 || len(vectors.Raw) == 0 {
		t.Fatal("incomplete receipt corpus")
	}
	return vectors
}

func TestAppObservationSharedReceipts(t *testing.T) {
	vectors := readReceiptVectors(t)
	for receipt := range receiptDecoders {
		t.Run(receipt, func(t *testing.T) {
			seed := vectors.Valid[receipt]
			replacements := vectors.ValidEvidence[receipt]
			if len(seed) == 0 || len(replacements) == 0 {
				t.Fatal("missing receipt seed or valid evidence")
			}
			checkBoth := func(t *testing.T, raw []byte) {
				for family := range receiptDecoders {
					if family == receipt {
						expectReceipt(t, family, raw, raw)
					} else {
						expectReceipt(t, family, raw, nil)
					}
				}
			}
			t.Run("seed", func(t *testing.T) { checkBoth(t, seed) })
			for _, evidence := range replacements {
				t.Run(string(compactReceipt(t, evidence)), func(t *testing.T) {
					checkBoth(t, mutateReceipt(t, seed, []string{"evidence"}, evidence))
				})
			}
		})
	}
}

func TestAppObservationSharedRefusals(t *testing.T) {
	vectors := readReceiptVectors(t)
	for _, group := range [][]receiptMutation{vectors.InvalidMembers, vectors.InvalidSemantics} {
		for _, entry := range group {
			t.Run(entry.ID, func(t *testing.T) {
				raw := mutateReceipt(t, vectors.Valid[entry.Receipt], entry.Path, entry.Value)
				expectReceipt(t, entry.Receipt, raw, nil)
			})
		}
	}
}

func TestAppObservationSharedRaw(t *testing.T) {
	vectors := readReceiptVectors(t)
	for _, entry := range vectors.Raw {
		t.Run(entry.ID, func(t *testing.T) {
			seed := vectors.Valid[entry.Receipt]
			compact := compactReceipt(t, seed)
			raw := compact
			if entry.Find != "" {
				needle := []byte(entry.Find)
				if bytes.Count(raw, needle) != 1 || (entry.Replace == nil) == (entry.ReplaceHex == nil) {
					t.Fatal("raw edit needs one matching site and one replacement")
				}
				var replacement []byte
				if entry.Replace != nil {
					replacement = []byte(*entry.Replace)
				} else {
					replacement = receiptHex(t, *entry.ReplaceHex)
				}
				raw = bytes.Replace(raw, needle, replacement, 1)
			} else if entry.Replace != nil || entry.ReplaceHex != nil {
				t.Fatal("raw replacement has no search site")
			}
			raw = append(receiptHex(t, entry.PrependHex), raw...)
			raw = append(raw, receiptHex(t, entry.AppendHex)...)
			if bytes.Equal(raw, compact) {
				t.Fatal("raw edit did not change the seed")
			}
			var want []byte
			if entry.Accept {
				want = seed
			}
			expectReceipt(t, entry.Receipt, raw, want)
		})
	}
}

func TestAppObservationReceiptBounds(t *testing.T) {
	vectors := readReceiptVectors(t)
	for receipt := range receiptDecoders {
		t.Run(receipt, func(t *testing.T) {
			seed := vectors.Valid[receipt]
			t.Run("body", func(t *testing.T) {
				maximum := int(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes)
				atLimit := append(bytes.Clone(seed), bytes.Repeat([]byte{' '}, maximum-len(seed))...)
				expectReceipt(t, receipt, atLimit, seed)
				expectReceipt(t, receipt, append(atLimit, '\n'), nil)
			})
			checkText := func(t *testing.T, key string, maximum int) {
				text := strings.Repeat("a", maximum)
				path := []string{key}
				atLimit := mutateReceipt(t, seed, path, marshalReceipt(t, text))
				expectReceipt(t, receipt, atLimit, atLimit)
				for _, bad := range []string{text + "a", "a\u00e9", "a\n"} {
					expectReceipt(t, receipt, mutateReceipt(t, seed, path, marshalReceipt(t, bad)), nil)
				}
			}
			t.Run("bundleIdentifier", func(t *testing.T) {
				checkText(t, "bundleIdentifier", AppObservationReceiptsV1BundleIdentifierUtf8Bytes)
			})
			if receipt == patcherReceipt {
				t.Run("expectedPatcherRelease", func(t *testing.T) {
					checkText(t, "expectedPatcherRelease", AppObservationReceiptsV1PatcherReleaseAsciiBytes)
				})
			}
			t.Run("timestamps", func(t *testing.T) {
				maximum := deviceauthv2.DeviceAuthenticationV2MaximumUnixSeconds
				withTimes := func(sampledAt, observedAt uint64) []byte {
					packet := mutateReceipt(t, seed, []string{"sampledAt"}, marshalReceipt(t, sampledAt))
					return mutateReceipt(t, packet, []string{"evidence", "observedAt"}, marshalReceipt(t, observedAt))
				}
				for _, seconds := range []uint64{0, maximum} {
					raw := withTimes(seconds, seconds)
					expectReceipt(t, receipt, raw, raw) // A present zero must survive decoding, not disappear.
				}
				// Keep the ordering valid even when both timestamps are too large.
				expectReceipt(t, receipt, withTimes(maximum+1, maximum+1), nil)
				unknown := mutateReceipt(t, seed, []string{"evidence"}, json.RawMessage(`{"result":"unknown"}`))
				expectReceipt(t, receipt, mutateReceipt(t, unknown, []string{"sampledAt"}, marshalReceipt(t, maximum+1)), nil)
			})
		})
	}
}

func TestPatcherProgressReceiptV2SharedVectors(t *testing.T) {
	raw, err := os.ReadFile("../../vectors/app-observation-receipts-v2.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Valid                        json.RawMessage
		ValidMembers, InvalidMembers []receiptMutation
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	if len(vectors.ValidMembers) == 0 || len(vectors.InvalidMembers) == 0 {
		t.Fatal("incomplete receipt corpus")
	}
	accepted := [][]byte{vectors.Valid}
	for _, entry := range vectors.ValidMembers {
		accepted = append(accepted, mutateReceipt(t, vectors.Valid, entry.Path, entry.Value))
	}
	for _, receipt := range accepted {
		got, err := DecodePatcherProgressReceiptV2(receipt)
		if err != nil {
			t.Fatalf("refused %s: %v", receipt, err)
		}
		if !reflect.DeepEqual(receiptValue(t, marshalReceipt(t, got)), receiptValue(t, receipt)) {
			t.Fatalf("decoded %+v from %s", got, receipt)
		}
		expectReceipt(t, patcherReceipt, receipt, nil)
	}
	for _, entry := range vectors.InvalidMembers {
		receipt := mutateReceipt(t, vectors.Valid, entry.Path, entry.Value)
		if _, err := DecodePatcherProgressReceiptV2(receipt); err == nil {
			t.Errorf("%s was accepted", entry.ID)
		}
	}
	if _, err := DecodePatcherProgressReceiptV2(readReceiptVectors(t).Valid[patcherReceipt]); err == nil {
		t.Error("a v1 receipt was accepted as v2")
	}
}

func TestAppObservationPreflightUnicode(t *testing.T) {
	// ASCII receipt fields would reject a replacement rune anyway. Check
	// malformed escapes at preflight, where the raw distinction still exists.
	for _, tc := range []struct {
		raw  string
		want bool
	}{
		{`"\ud800\udc00"`, true},
		{`"\\ud800"`, true},
		{`"\ud800"`, false},
		{`"\udc00"`, false},
		{`"\ud800\u0041"`, false},
	} {
		_, err := preflightJSON([]byte(tc.raw), deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes)
		if (err == nil) != tc.want {
			t.Fatalf("preflight of %s: %v, want acceptance %t", tc.raw, err, tc.want)
		}
	}
}

func TestAppObservationPreflightBounds(t *testing.T) {
	// Receipt shapes cannot reach these bounds. Test the preflight separately
	// and raise only the byte cap for array probes to isolate the node budget.
	t.Run("depth", func(t *testing.T) {
		maximum := int(deviceauthv2.DeviceAuthenticationV2NestingDepth)
		for _, depth := range []int{maximum, maximum + 1} {
			raw := []byte(strings.Repeat("[", depth) + "0" + strings.Repeat("]", depth))
			_, err := preflightJSON(raw, deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes)
			if (err == nil) != (depth == maximum) {
				t.Fatalf("preflight depth %d: %v", depth, err)
			}
		}
	})
	t.Run("nodes", func(t *testing.T) {
		maximum := int(deviceauthv2.DeviceAuthenticationV2AggregateJsonNodes)
		for _, count := range []int{maximum, maximum + 1} {
			// The array itself counts as one node; the rest are scalars.
			raw := []byte("[" + strings.Repeat("0,", count-2) + "0]")
			_, err := preflightJSON(raw, uint64(len(raw)))
			if (err == nil) != (count == maximum) {
				t.Fatalf("preflight node count %d: %v", count, err)
			}
		}
	})
}

func expectReceipt(t *testing.T, receipt string, raw, want []byte) {
	t.Helper()
	decode, ok := receiptDecoders[receipt]
	if !ok {
		t.Fatalf("unknown receipt family %q", receipt)
	}
	got, err := decode(raw)
	if want == nil {
		if err == nil {
			t.Fatalf("%s unexpectedly accepted %d bytes", receipt, len(raw))
		}
		if !reflect.ValueOf(got).IsZero() {
			t.Fatal("refusal returned a partial receipt")
		}
		return
	}
	if err != nil {
		t.Fatalf("%s refused %d bytes: %v", receipt, len(raw), err)
	}
	// Compare every JSON field and distinguish omitted members from explicit
	// values, including zero. Ignore member ordering and whitespace only.
	gotJSON := marshalReceipt(t, got)
	if !reflect.DeepEqual(receiptValue(t, gotJSON), receiptValue(t, want)) {
		t.Fatalf("decoded %s = %s, want %s", receipt, gotJSON, want)
	}
}

func receiptValue(t *testing.T, raw []byte) any {
	t.Helper()
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var value any
	if err := decoder.Decode(&value); err != nil {
		t.Fatal(err)
	}
	return value
}

func mutateReceipt(t *testing.T, seed []byte, path []string, value json.RawMessage) []byte {
	t.Helper()
	if len(path) == 0 {
		t.Fatal("empty receipt mutation path")
	}
	root, ok := receiptValue(t, seed).(map[string]any)
	if !ok {
		t.Fatal("receipt seed is not an object")
	}
	target := root
	for _, key := range path[:len(path)-1] {
		target, ok = target[key].(map[string]any)
		if !ok {
			t.Fatalf("no object at receipt mutation member %q", key)
		}
	}
	key := path[len(path)-1]
	previous, exists := target[key]
	if value == nil {
		if !exists {
			t.Fatalf("cannot delete missing member %q", key)
		}
		delete(target, key)
	} else {
		replacement := receiptValue(t, value)
		if exists && reflect.DeepEqual(previous, replacement) {
			t.Fatalf("mutation would not change member %q", key)
		}
		target[key] = replacement
	}
	return marshalReceipt(t, root)
}

func compactReceipt(t *testing.T, raw []byte) []byte {
	t.Helper()
	var compact bytes.Buffer
	if err := json.Compact(&compact, raw); err != nil {
		t.Fatal(err)
	}
	return compact.Bytes()
}

func marshalReceipt(t *testing.T, value any) []byte {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func receiptHex(t *testing.T, encoded string) []byte {
	t.Helper()
	raw, err := hex.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}
