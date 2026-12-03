package companionnotices

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/m7kni/brewmdm-protocol/go/catalogue"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

var packetDecoders = map[string]func([]byte) error{
	"queryRequest":    errorOnly(DecodeQueryRequestV1),
	"queryResponse":   errorOnly(DecodeQueryResponseV1),
	"receiptRequest":  errorOnly(DecodeReceiptRequestV1),
	"receiptResponse": errorOnly(DecodeReceiptResponseV1),
}

func errorOnly[T any](decode func([]byte) (T, error)) func([]byte) error {
	return func(raw []byte) error {
		_, err := decode(raw)
		return err
	}
}

type noticeMutation struct {
	ID, Packet string
	Path       []any
	Value      json.RawMessage // nil means remove; the bytes "null" mean set to null.
}

type noticeVectors struct {
	Valid                            map[string]json.RawMessage
	InvalidMembers, InvalidSemantics []noticeMutation
	InvalidRaw                       []struct{ ID, Packet, Raw, ReplaceUtf8, WithHex string }
}

func readNoticeVectors(t *testing.T) noticeVectors {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/companion-notices-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors noticeVectors
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors
}

func TestCompanionNoticesRouteAndDirection(t *testing.T) {
	vectors := readNoticeVectors(t)
	for name, decoder := range packetDecoders {
		for packet, raw := range vectors.Valid {
			t.Run(name+"/"+packet, func(t *testing.T) {
				expectPacket(t, decoder, raw, name == packet)
			})
		}
	}
	response, err := DecodeQueryResponseV1(vectors.Valid["queryResponse"])
	if err != nil {
		t.Fatal(err)
	}
	if len(response.Messages) != 1 || response.Messages[0].Body != "Synthetic text: 😀 e\u0301" || response.Messages[0].DeadlineText != nil {
		t.Fatal("query success did not preserve the literal display data")
	}
	escaped := bytes.Replace(vectors.Valid["queryResponse"], []byte("😀"), []byte(`\ud83d\ude00`), 1)
	escapedResponse, err := DecodeQueryResponseV1(escaped)
	if err != nil || len(escapedResponse.Messages) != 1 || escapedResponse.Messages[0].Body != response.Messages[0].Body {
		t.Fatal("a paired surrogate escape must preserve the same display text")
	}
}

func TestCompanionNoticesSharedRefusals(t *testing.T) {
	vectors := readNoticeVectors(t)
	for _, group := range [][]noticeMutation{vectors.InvalidMembers, vectors.InvalidSemantics} {
		for _, entry := range group {
			t.Run(entry.ID, func(t *testing.T) {
				packet := packetObject(t, vectors.Valid[entry.Packet])
				var target any = packet
				for _, part := range entry.Path[:len(entry.Path)-1] {
					switch key := part.(type) {
					case string:
						target = target.(map[string]any)[key]
					case float64:
						target = target.([]any)[int(key)]
					}
				}
				key := entry.Path[len(entry.Path)-1].(string)
				if entry.Value == nil {
					delete(target.(map[string]any), key)
				} else {
					target.(map[string]any)[key] = entry.Value
				}
				expectPacket(t, packetDecoders[entry.Packet], packetBytes(t, packet), false)
			})
		}
	}
	for _, entry := range vectors.InvalidRaw {
		t.Run(entry.ID, func(t *testing.T) {
			raw := []byte(entry.Raw)
			if entry.ReplaceUtf8 != "" {
				var compact bytes.Buffer
				if err := json.Compact(&compact, vectors.Valid[entry.Packet]); err != nil {
					t.Fatal(err)
				}
				needle := []byte(entry.ReplaceUtf8)
				if bytes.Count(compact.Bytes(), needle) != 1 {
					t.Fatal("expected a unique raw vector replacement site")
				}
				replacement, err := hex.DecodeString(entry.WithHex)
				if err != nil {
					t.Fatal(err)
				}
				raw = bytes.Replace(compact.Bytes(), needle, replacement, 1)
			}
			expectPacket(t, packetDecoders[entry.Packet], raw, false)
		})
	}
}

func TestCompanionNoticesPacketByteLimits(t *testing.T) {
	vectors := readNoticeVectors(t)
	for packet, decoder := range packetDecoders {
		t.Run(packet, func(t *testing.T) {
			maximum := int(deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes)
			if strings.HasSuffix(packet, "Response") {
				maximum = CompanionNoticesV1ResponseBytes
			}
			valid := vectors.Valid[packet]
			atLimit := append(bytes.Clone(valid), bytes.Repeat([]byte{' '}, maximum-len(valid)-1)...)
			atLimit = append(atLimit, '\n')
			expectPacket(t, decoder, atLimit, true)
			expectPacket(t, decoder, append(atLimit, ' '), false)
		})
	}
}

func TestCompanionNoticesLocalUserBoundsAndSpelling(t *testing.T) {
	vectors := readNoticeVectors(t)
	for _, packet := range []string{"queryRequest", "receiptRequest"} {
		t.Run(packet, func(t *testing.T) {
			decoder := packetDecoders[packet]
			valid := vectors.Valid[packet]
			for _, tc := range []struct {
				key              string
				minimum, maximum uint64
			}{
				{"uid", catalogue.CatalogueV1LocalUserUIDMinimum, catalogue.CatalogueV1LocalUserUIDMaximum},
				{"auditSessionId", catalogue.CatalogueV1LocalUserAuditSessionIDMinimum, catalogue.CatalogueV1LocalUserAuditSessionIDMaximum},
			} {
				t.Run(tc.key, func(t *testing.T) {
					value := packetObject(t, valid)
					user := value["localUser"].(map[string]any)
					for _, bound := range []uint64{tc.minimum, tc.maximum} {
						user[tc.key] = bound
						expectPacket(t, decoder, packetBytes(t, value), true)
					}
					for _, bound := range []int64{int64(tc.minimum) - 1, int64(tc.maximum) + 1} {
						user[tc.key] = bound
						expectPacket(t, decoder, packetBytes(t, value), false)
					}
					for _, spelling := range []string{"-0", "1e0", "1.0", `"1"`, "null"} {
						user[tc.key] = json.RawMessage(spelling)
						expectPacket(t, decoder, packetBytes(t, value), false)
					}
				})
			}
			expectPacket(t, decoder, append([]byte{0xef, 0xbb, 0xbf}, valid...), false)
			expectPacket(t, decoder, bytes.Replace(valid, []byte(`"schemaVersion"`), []byte(`"SchemaVersion"`), 1), false)
		})
	}
}

func TestCompanionNoticesTextAndPackageBounds(t *testing.T) {
	vectors := readNoticeVectors(t)
	for _, tc := range []struct {
		field   string
		maximum int
	}{
		{"title", CompanionNoticesV1TitleMaximumCharacters},
		{"body", CompanionNoticesV1BodyMaximumCharacters},
		{"deadlineText", CompanionNoticesV1DeadlineTextMaximumCharacters},
	} {
		t.Run(tc.field, func(t *testing.T) {
			packet := packetObject(t, vectors.Valid["queryResponse"])
			message := packet["messages"].([]any)[0].(map[string]any)
			text := strings.Repeat("😀", tc.maximum-2) + "e\u0301"
			message[tc.field] = text
			expectPacket(t, packetDecoders["queryResponse"], packetBytes(t, packet), true)
			message[tc.field] = text + "\u0301" // Another scalar, not another grapheme.
			expectPacket(t, packetDecoders["queryResponse"], packetBytes(t, packet), false)
		})
	}
	t.Run("packageIdentity", func(t *testing.T) {
		packet := packetObject(t, vectors.Valid["queryResponse"])
		pending := packet["pendingChanges"].(map[string]any)
		op := pending["operations"].([]any)[0].(map[string]any)
		// Fill the owner and tap components to keep both package names below
		// the token width in the qualified grammar; vary only the total size.
		prefix := strings.Repeat("a", 39) + "/" + strings.Repeat("b", 99) + "/"
		identity := prefix + strings.Repeat("c", int(protocol.OperationCommandPackageIdentityUtf8Bytes)-len(prefix))
		op["packageIdentity"] = identity
		expectPacket(t, packetDecoders["queryResponse"], packetBytes(t, packet), true)
		op["packageIdentity"] = identity + "c"
		expectPacket(t, packetDecoders["queryResponse"], packetBytes(t, packet), false)
		op["packageIdentity"] = "unqualified"
		expectPacket(t, packetDecoders["queryResponse"], packetBytes(t, packet), false)
	})
}

func TestCompanionNoticesIndependentListLimits(t *testing.T) {
	vectors := readNoticeVectors(t)
	packet := packetObject(t, vectors.Valid["queryResponse"])
	pending := packet["pendingChanges"].(map[string]any)
	lists := []struct {
		parent        map[string]any
		key, distinct string
		maximum       int
	}{
		{packet, "messages", "id", CompanionNoticesV1DeviceMessages},
		{pending, "osUpdates", "targetOsVersion", CompanionNoticesV1DeviceChanges},
		{pending, "operations", "id", CompanionNoticesV1DeviceChanges},
	}
	for _, list := range lists {
		sample := packetBytes(t, list.parent[list.key].([]any)[0])
		items := make([]any, list.maximum)
		for i := range items {
			row := packetObject(t, sample)
			if list.distinct == "id" {
				row["id"] = fmt.Sprintf("11111111-1111-4111-8111-%012x", i+1)
			} else {
				row["targetOsVersion"] = fmt.Sprintf("99.%d", i+1)
			}
			items[i] = row
		}
		list.parent[list.key] = items
	}
	// All three lists can reach their own limit in the same response.
	expectPacket(t, packetDecoders["queryResponse"], packetBytes(t, packet), true)
	for _, list := range lists {
		t.Run(list.key, func(t *testing.T) {
			items := list.parent[list.key].([]any)
			extra := packetObject(t, packetBytes(t, items[0]))
			if list.distinct == "id" {
				extra["id"] = "99999999-9999-4999-8999-999999999999"
			} else {
				extra["targetOsVersion"] = "999"
			}
			list.parent[list.key] = append(items, extra)
			expectPacket(t, packetDecoders["queryResponse"], packetBytes(t, packet), false)
			list.parent[list.key] = items
		})
	}
}

func TestCompanionNoticesOSProjection(t *testing.T) {
	vectors := readNoticeVectors(t)
	for _, tc := range []struct {
		name, state string
		updates     string
		accept      bool
	}{
		{"no enrolment", "not-enrolled", `[]`, true},
		{"incomplete with rows", "unknown", `[{"targetOsVersion":"99.0","targetBuildVersion":null,"deadlineLocal":"2032-02-29T12:00:00"}]`, true},
		{"distinct builds", "known", `[{"targetOsVersion":"99.0","targetBuildVersion":null,"deadlineLocal":"2032-02-29T12:00:00"},{"targetOsVersion":"99","targetBuildVersion":"99A1","deadlineLocal":"2032-02-29T12:00:00"}]`, true},
		{"duplicate normalised target", "known", `[{"targetOsVersion":"99.0","targetBuildVersion":null,"deadlineLocal":"2032-02-29T12:00:00"},{"targetOsVersion":"99","targetBuildVersion":null,"deadlineLocal":"2032-02-29T12:00:00"}]`, false},
		{"later deadline first", "known", `[{"targetOsVersion":"99.0","targetBuildVersion":null,"deadlineLocal":"2032-02-29T12:00:00"},{"targetOsVersion":"98","targetBuildVersion":null,"deadlineLocal":"2032-02-28T12:00:00"}]`, false},
		{"wide Apple tokens", "known", fmt.Sprintf(`[{"targetOsVersion":"%s","targetBuildVersion":"%sA1","deadlineLocal":"2032-02-29T12:00:00"}]`, strings.Repeat("9", 512), strings.Repeat("9", 512)), true},
		{"leading zero component", "known", `[{"targetOsVersion":"99.01","targetBuildVersion":null,"deadlineLocal":"2032-02-29T12:00:00"}]`, false},
		{"lower case build", "known", `[{"targetOsVersion":"99","targetBuildVersion":"99a1","deadlineLocal":"2032-02-29T12:00:00"}]`, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			packet := packetObject(t, vectors.Valid["queryResponse"])
			pending := packet["pendingChanges"].(map[string]any)
			pending["osUpdateState"], pending["osUpdates"] = tc.state, json.RawMessage(tc.updates)
			expectPacket(t, packetDecoders["queryResponse"], packetBytes(t, packet), tc.accept)
		})
	}
}

func TestCompanionNoticesReceiptTimes(t *testing.T) {
	vectors := readNoticeVectors(t)
	for _, tc := range []struct {
		displayed, acknowledged any
		accept                  bool
	}{
		{"2032-02-29T12:00:00Z", nil, true},
		{"2032-02-29T12:00:00.1Z", "2032-02-29T12:00:00.100000000Z", true},
		{"2032-02-29T12:00:00.000000002Z", "2032-02-29T12:00:00.000000001Z", false},
		{"2032-02-29T12:00:00.0000000000Z", nil, false},
		{"2032-02-29T12:00:00,1Z", nil, false},
		{"2032-02-29T12:00:60Z", nil, false},
		{"2032-02-29T12:00:00+00:00", nil, false},
		{"0000-02-29T12:00:00Z", nil, false},
		{nil, nil, false},
	} {
		t.Run(fmt.Sprint(tc.displayed, " / ", tc.acknowledged), func(t *testing.T) {
			packet := packetObject(t, vectors.Valid["receiptResponse"])
			receipt := packet["receipt"].(map[string]any)
			receipt["displayedAt"], receipt["acknowledgedAt"] = tc.displayed, tc.acknowledged
			expectPacket(t, packetDecoders["receiptResponse"], packetBytes(t, packet), tc.accept)
		})
	}
}

func packetObject(t *testing.T, raw []byte) map[string]any {
	t.Helper()
	var packet map[string]any
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	if err := decoder.Decode(&packet); err != nil {
		t.Fatal(err)
	}
	return packet
}

func packetBytes(t *testing.T, packet any) []byte {
	t.Helper()
	raw, err := json.Marshal(packet)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func expectPacket(t *testing.T, decode func([]byte) error, raw []byte, accept bool) {
	t.Helper()
	if err := decode(raw); (err == nil) != accept {
		t.Fatalf("valid = %t, want %t (%d bytes): %v", err == nil, accept, len(raw), err)
	}
}
