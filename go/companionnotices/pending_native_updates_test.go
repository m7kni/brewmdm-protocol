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
)

func readNativeUpdatesVectors(t *testing.T) (map[string]string, []struct{ ID, Anchor, Replacement, WithHex string }) {
	t.Helper()
	raw, err := os.ReadFile("../../vectors/pending-native-updates-v1.json")
	if err != nil {
		t.Fatal(err)
	}
	var vectors struct {
		Valid   map[string]string
		Invalid []struct{ ID, Anchor, Replacement, WithHex string }
	}
	if err := json.Unmarshal(raw, &vectors); err != nil {
		t.Fatal(err)
	}
	return vectors.Valid, vectors.Invalid
}

func TestPendingNativeUpdatesCompatibility(t *testing.T) {
	valid, invalid := readNativeUpdatesVectors(t)
	decode := errorOnly(DecodePendingNativeUpdatesResponseV1)
	for key, raw := range valid {
		t.Run(key, func(t *testing.T) {
			expectPacket(t, decode, []byte(raw), true)
			for _, old := range packetDecoders {
				expectPacket(t, old, []byte(raw), false)
			}
		})
	}
	for direction, raw := range readNoticeVectors(t).Valid {
		t.Run("legacy/"+direction, func(t *testing.T) {
			expectPacket(t, packetDecoders[direction], raw, true)
			expectPacket(t, decode, raw, false)
		})
	}
	for _, entry := range invalid {
		t.Run(entry.ID, func(t *testing.T) {
			base := []byte(valid["known"])
			anchor, replacement := []byte(entry.Anchor), []byte(entry.Replacement)
			if entry.WithHex != "" {
				var err error
				replacement, err = hex.DecodeString(entry.WithHex)
				if err != nil {
					t.Fatal(err)
				}
			}
			if bytes.Count(base, anchor) != 1 || bytes.Equal(anchor, replacement) {
				t.Fatal("invalid raw fixture replacement")
			}
			expectPacket(t, decode, bytes.Replace(base, anchor, replacement, 1), false)
		})
	}
	known, err := DecodePendingNativeUpdatesResponseV1([]byte(valid["known"]))
	if err != nil || known.State != PendingNativeUpdatesStateV1Known || len(known.Updates) != 4 {
		t.Fatalf("known: %#v, %v", known, err)
	}
	row := known.Updates[0]
	if row.Title != "Synthetic <App> 😀 e\u0301" || row.TargetVersion != "2.0 (candidate 1)" || row.DeadlineAt != "2032-02-29T12:00:00.1Z" ||
		row.Process.Result != PendingNativeUpdatesResultV1Observed || row.Process.RunningState == nil || *row.Process.RunningState != PendingNativeUpdatesRunningStateV1Running ||
		row.Process.ObservedAt == nil || *row.Process.ObservedAt != "2032-02-28T12:00:00.000000001Z" {
		t.Fatalf("exact known row not preserved: %#v", row)
	}
	stale, unknown := known.Updates[2].Process, known.Updates[3].Process
	if stale.Result != PendingNativeUpdatesResultV1Stale || stale.RunningState != nil || stale.ObservedAt == nil ||
		unknown.Result != PendingNativeUpdatesResultV1Unknown || unknown.RunningState != nil || unknown.ObservedAt != nil {
		t.Fatal("stale or unknown misrepresented")
	}
	prefix, err := DecodePendingNativeUpdatesResponseV1([]byte(valid["prefix"]))
	if err != nil || prefix.State != PendingNativeUpdatesStateV1Incomplete || len(prefix.Updates) != 1 || prefix.Updates[0].ItemID != row.ItemID {
		t.Fatalf("incomplete prefix: %#v, %v", prefix, err)
	}
	for name, state := range map[string]PendingNativeUpdatesStateV1{"knownEmpty": PendingNativeUpdatesStateV1Known, "incompleteEmpty": PendingNativeUpdatesStateV1Incomplete} {
		empty, err := DecodePendingNativeUpdatesResponseV1([]byte(valid[name]))
		if err != nil || empty.State != state || empty.Updates == nil || len(empty.Updates) != 0 {
			t.Fatalf("%s: %#v, %v", name, empty, err)
		}
	}
}

func TestPendingNativeUpdatesReusesWireBounds(t *testing.T) {
	valid, _ := readNativeUpdatesVectors(t)
	decode := errorOnly(DecodePendingNativeUpdatesResponseV1)
	prefix := []byte(valid["prefix"])
	framed := append(bytes.Clone(prefix), bytes.Repeat([]byte(" "), CompanionNoticesV1ResponseBytes-len(prefix))...)
	expectPacket(t, decode, framed, true)
	expectPacket(t, decode, append(framed, '\n'), false)
	cap := int(catalogue.CatalogueV1ManagedTextUTF8BytesMaximum)
	text := strings.Repeat("é", cap/2) + strings.Repeat("a", cap%2)
	for _, anchor := range []string{`Synthetic <App> \ud83d\ude00 e\u0301`, "2.0 (candidate 1)"} {
		expectPacket(t, decode, bytes.Replace(prefix, []byte(anchor), []byte(text), 1), true)
		expectPacket(t, decode, bytes.Replace(prefix, []byte(anchor), []byte(text+"a"), 1), false)
	}
	packet, err := DecodePendingNativeUpdatesResponseV1(prefix)
	if err != nil || len(packet.Updates) != 1 {
		t.Fatalf("prefix: %#v, %v", packet, err)
	}
	row := packet.Updates[0]
	packet.Updates = nil
	for i := range CompanionNoticesV1DeviceChanges + 1 {
		row.ItemID = fmt.Sprintf("11111111-1111-4111-8111-%012d", i)
		packet.Updates = append(packet.Updates, row)
	}
	all := packet.Updates
	for _, count := range []int{CompanionNoticesV1DeviceChanges, CompanionNoticesV1DeviceChanges + 1} {
		packet.Updates = all[:count]
		raw, err := json.Marshal(packet)
		if err != nil {
			t.Fatal(err)
		}
		expectPacket(t, decode, raw, count == CompanionNoticesV1DeviceChanges)
	}
}
