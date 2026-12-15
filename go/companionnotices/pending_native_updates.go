package companionnotices

import (
	"encoding/json"
	"errors"
	"strings"
	"time"

	"github.com/m7kni/brewmdm-protocol/go/catalogue"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
)

// ErrInvalidPendingNativeUpdates indicates an invalid packet for the selected read.
var ErrInvalidPendingNativeUpdates = errors.New("invalid pending native updates protocol packet")

// DecodePendingNativeUpdatesResponseV1 validates original bytes of the separate
// read success. The returned observations are display data, not authority.
func DecodePendingNativeUpdatesResponseV1(raw []byte) (PendingNativeUpdatesResponseV1, error) {
	var packet PendingNativeUpdatesResponseV1
	fields, ok := readPacketObject(raw, CompanionNoticesV1ResponseBytes, &packetBudget{
		maximumDepth:   deviceauthv2.DeviceAuthenticationV2NestingDepth,
		remainingNodes: deviceauthv2.DeviceAuthenticationV2AggregateJsonNodes,
	})
	if !ok || !validNativeUpdates(fields) {
		return packet, ErrInvalidPendingNativeUpdates
	}
	if err := json.Unmarshal(raw, &packet); err != nil {
		return PendingNativeUpdatesResponseV1{}, ErrInvalidPendingNativeUpdates
	}
	return packet, nil
}

func validNativeUpdates(value object) bool {
	if _, ok := exactObject(value, "schemaId", "state", "updates"); !ok || value["schemaId"] != PendingNativeUpdatesSchemaIDV1 ||
		(value["state"] != string(PendingNativeUpdatesStateV1Known) && value["state"] != string(PendingNativeUpdatesStateV1Incomplete)) {
		return false
	}
	items, ok := value["updates"].([]any)
	if !ok || len(items) > CompanionNoticesV1DeviceChanges {
		return false
	}
	seen := make(map[string]bool, len(items))
	var previousDeadline time.Time
	var previousID string
	for _, item := range items {
		row, ok := exactObject(item, "itemId", "title", "targetVersion", "deadlineAt", "process")
		if !ok || !validUUID(row["itemId"]) || !validNativeCatalogueText(row["title"]) ||
			!validNativeCatalogueText(row["targetVersion"]) || !validNativeProcess(row["process"]) {
			return false
		}
		id := row["itemId"].(string)
		deadline, ok := parseUTC(row["deadlineAt"])
		if !ok || seen[id] || (previousID != "" && (deadline.Before(previousDeadline) ||
			(deadline.Equal(previousDeadline) && id <= previousID))) {
			return false
		}
		seen[id] = true
		previousID, previousDeadline = id, deadline
	}
	return true
}

func validNativeCatalogueText(value any) bool {
	text, ok := value.(string)
	return ok && text != "" && uint64(len(text)) <= catalogue.CatalogueV1ManagedTextUTF8BytesMaximum &&
		strings.TrimSpace(text) == text && !strings.ContainsFunc(text, func(r rune) bool { return r < 0x20 || r == 0x7f })
}

func validNativeProcess(value any) bool {
	fields, ok := value.(object)
	if !ok {
		return false
	}
	switch fields["result"] {
	case string(PendingNativeUpdatesResultV1Observed):
		_, shape := exactObject(fields, "result", "observedAt", "runningState")
		_, stamp := parseUTC(fields["observedAt"])
		return shape && stamp && (fields["runningState"] == string(PendingNativeUpdatesRunningStateV1Running) ||
			fields["runningState"] == string(PendingNativeUpdatesRunningStateV1NotRunning))
	case string(PendingNativeUpdatesResultV1Stale):
		_, shape := exactObject(fields, "result", "observedAt")
		_, stamp := parseUTC(fields["observedAt"])
		return shape && stamp
	case string(PendingNativeUpdatesResultV1Unknown):
		_, shape := exactObject(fields, "result")
		return shape
	default:
		return false
	}
}
