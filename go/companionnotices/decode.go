package companionnotices

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/catalogue"
	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/protocol"
)

// ErrInvalidProtocol indicates that the bytes are not a valid packet for the selected route and direction.
var ErrInvalidProtocol = errors.New("invalid companion notices protocol packet")

// DecodeQueryRequestV1 validates a complete notices query request.
func DecodeQueryRequestV1(raw []byte) (CompanionNoticesQueryRequestV1, error) {
	return decodePacket[CompanionNoticesQueryRequestV1](raw, deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes, validQueryRequest)
}

// DecodeQueryResponseV1 validates a complete query success before it can be presented.
func DecodeQueryResponseV1(raw []byte) (CompanionNoticesQueryResponseV1, error) {
	return decodePacket[CompanionNoticesQueryResponseV1](raw, CompanionNoticesV1ResponseBytes, validQueryResponse)
}

// DecodeReceiptRequestV1 validates a complete receipt request, not the caller's authority to report it.
func DecodeReceiptRequestV1(raw []byte) (CompanionNoticesReceiptRequestV1, error) {
	return decodePacket[CompanionNoticesReceiptRequestV1](raw, deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes, validReceiptRequest)
}

// DecodeReceiptResponseV1 validates a complete receipt success. The caller must
// match its message ID to the request before applying it.
func DecodeReceiptResponseV1(raw []byte) (CompanionNoticesReceiptResponseV1, error) {
	return decodePacket[CompanionNoticesReceiptResponseV1](raw, CompanionNoticesV1ResponseBytes, validReceiptResponse)
}

type object = map[string]any

func decodePacket[T any](raw []byte, maximumBytes uint64, valid func(object) bool) (T, error) {
	var zero T
	fields, ok := readPacketObject(raw, maximumBytes, nil)
	if !ok || !validVersion(fields["schemaVersion"]) || !valid(fields) {
		return zero, ErrInvalidProtocol
	}
	var packet T
	if err := json.Unmarshal(raw, &packet); err != nil {
		return zero, ErrInvalidProtocol
	}
	return packet, nil
}

func readPacketObject(raw []byte, maximumBytes uint64, budget *packetBudget) (object, bool) {
	if uint64(len(raw)) > maximumBytes || !utf8.Valid(raw) || !json.Valid(raw) || hasUnpairedSurrogateEscape(raw) {
		return nil, false
	}
	// json.Valid requires one complete JSON document (with no BOM). Use the
	// token spelling and decoded key names before unmarshalling the typed model.
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	value, err := readValue(decoder, 0, budget)
	fields, ok := value.(object)
	return fields, err == nil && ok
}

type packetBudget struct {
	maximumDepth, remainingNodes uint64
}

func readValue(decoder *json.Decoder, depth uint64, budget *packetBudget) (any, error) {
	if budget != nil {
		if budget.remainingNodes == 0 {
			return nil, ErrInvalidProtocol
		}
		budget.remainingNodes--
	}
	token, err := decoder.Token()
	if err != nil {
		return nil, err
	}
	if delim, ok := token.(json.Delim); ok && (delim == '{' || delim == '[') {
		depth++
		if budget != nil && depth > budget.maximumDepth {
			return nil, ErrInvalidProtocol
		}
	}
	switch token {
	case json.Delim('{'):
		fields := object{}
		for decoder.More() {
			keyToken, err := decoder.Token()
			if err != nil {
				return nil, err
			}
			key, ok := keyToken.(string)
			if !ok {
				return nil, ErrInvalidProtocol
			}
			if _, duplicate := fields[key]; duplicate {
				return nil, ErrInvalidProtocol
			}
			value, err := readValue(decoder, depth, budget)
			if err != nil {
				return nil, err
			}
			fields[key] = value
		}
		_, err := decoder.Token()
		return fields, err
	case json.Delim('['):
		items := []any{}
		for decoder.More() {
			value, err := readValue(decoder, depth, budget)
			if err != nil {
				return nil, err
			}
			items = append(items, value)
		}
		_, err := decoder.Token()
		return items, err
	default:
		return token, nil
	}
}

// hasUnpairedSurrogateEscape runs on syntactically valid JSON. The only
// backslashes are escapes in strings, and every \u has four hex digits.
// Like the endpoint secret preflight, skip escaped backslashes and require
// each high surrogate to be followed immediately by a low surrogate.
func hasUnpairedSurrogateEscape(raw []byte) bool {
	for i := 0; i < len(raw); i++ {
		if raw[i] != '\\' {
			continue
		}
		i++
		if raw[i] != 'u' {
			continue
		}
		unit, _ := strconv.ParseUint(string(raw[i+1:i+5]), 16, 16)
		i += 4
		switch {
		case unit >= 0xd800 && unit <= 0xdbff:
			if i+6 >= len(raw) || raw[i+1] != '\\' || raw[i+2] != 'u' {
				return true
			}
			low, _ := strconv.ParseUint(string(raw[i+3:i+7]), 16, 16)
			if low < 0xdc00 || low > 0xdfff {
				return true
			}
			i += 6
		case unit >= 0xdc00 && unit <= 0xdfff:
			return true
		}
	}
	return false
}

func exactObject(value any, keys ...string) (object, bool) {
	fields, ok := value.(object)
	if !ok || len(fields) != len(keys) {
		return nil, false
	}
	for _, key := range keys {
		if _, exists := fields[key]; !exists {
			return nil, false
		}
	}
	return fields, true
}

func unsignedInteger(value any) (uint64, bool) {
	number, ok := value.(json.Number)
	if !ok || !unsignedIntegerPattern.MatchString(number.String()) {
		return 0, false
	}
	parsed, err := strconv.ParseUint(number.String(), 10, 64)
	return parsed, err == nil
}

func validVersion(value any) bool {
	version, ok := unsignedInteger(value)
	return ok && version == CompanionNoticesV1FormatVersion
}

func validLocalUser(value any) bool {
	user, ok := exactObject(value, "kind", "uid", "auditSessionId")
	if !ok || user["kind"] != "local-macos-user" {
		return false
	}
	uid, uidOK := unsignedInteger(user["uid"])
	audit, auditOK := unsignedInteger(user["auditSessionId"])
	return uidOK && uid >= catalogue.CatalogueV1LocalUserUIDMinimum && uid <= catalogue.CatalogueV1LocalUserUIDMaximum &&
		auditOK && audit >= catalogue.CatalogueV1LocalUserAuditSessionIDMinimum && audit <= catalogue.CatalogueV1LocalUserAuditSessionIDMaximum
}

func validQueryRequest(value object) bool {
	_, ok := exactObject(value, "schemaVersion", "localUser")
	return ok && validLocalUser(value["localUser"])
}

func validReceiptRequest(value object) bool {
	_, ok := exactObject(value, "schemaVersion", "messageId", "event", "localUser")
	return ok && validUUID(value["messageId"]) && validLocalUser(value["localUser"]) &&
		(value["event"] == "displayed" || value["event"] == "acknowledged")
}

func validQueryResponse(value object) bool {
	_, ok := exactObject(value, "schemaVersion", "messages", "messagesTruncated", "pendingChanges")
	return ok && isBool(value["messagesTruncated"]) &&
		validList(value["messages"], CompanionNoticesV1DeviceMessages, validMessage) && validPendingChanges(value["pendingChanges"])
}

func validReceiptResponse(value object) bool {
	if _, ok := exactObject(value, "schemaVersion", "receipt"); !ok {
		return false
	}
	receipt, ok := exactObject(value["receipt"], "messageId", "displayedAt", "acknowledgedAt")
	if !ok || !validUUID(receipt["messageId"]) {
		return false
	}
	displayed, ok := parseUTC(receipt["displayedAt"])
	if !ok || receipt["acknowledgedAt"] == nil {
		return ok
	}
	acknowledged, ok := parseUTC(receipt["acknowledgedAt"])
	return ok && !acknowledged.Before(displayed)
}

func validList(value any, maximum int, valid func(any) bool) bool {
	items, ok := value.([]any)
	if !ok || len(items) > maximum {
		return false
	}
	for _, item := range items {
		if !valid(item) {
			return false
		}
	}
	return true
}

func isBool(value any) bool {
	_, ok := value.(bool)
	return ok
}

func validMessage(value any) bool {
	m, ok := exactObject(value, "id", "title", "body", "deadlineText", "sentAt", "expiresAt", "displayed", "acknowledged")
	if !ok || !validUUID(m["id"]) || !validNoticeText(m["title"], CompanionNoticesV1TitleMaximumCharacters) ||
		!validNoticeText(m["body"], CompanionNoticesV1BodyMaximumCharacters) ||
		(m["deadlineText"] != nil && !validNoticeText(m["deadlineText"], CompanionNoticesV1DeadlineTextMaximumCharacters)) {
		return false
	}
	displayed, displayOK := m["displayed"].(bool)
	acknowledged, ackOK := m["acknowledged"].(bool)
	sent, sentOK := parseUTC(m["sentAt"])
	expires, expiresOK := parseUTC(m["expiresAt"])
	return displayOK && ackOK && (!acknowledged || displayed) && sentOK && expiresOK && expires.After(sent)
}

func validNoticeText(value any, maximum int) bool {
	text, ok := value.(string)
	if !ok || utf8.RuneCountInString(text) > maximum || strings.ContainsRune(text, 0) {
		return false
	}
	return strings.IndexFunc(text, func(scalar rune) bool { return !unicode.IsSpace(scalar) }) >= 0
}

func validPendingChanges(value any) bool {
	p, ok := exactObject(value, "osUpdateState", "osUpdates", "operations", "operationsTruncated")
	if !ok || !isBool(p["operationsTruncated"]) || !validList(p["operations"], CompanionNoticesV1DeviceChanges, validOperation) {
		return false
	}
	updates, ok := p["osUpdates"].([]any)
	if !ok || len(updates) > CompanionNoticesV1DeviceChanges {
		return false
	}
	switch p["osUpdateState"] {
	case "not-enrolled":
		return len(updates) == 0
	case "known", "unknown":
		return validOSUpdates(updates)
	default:
		return false
	}
}

func validOSUpdates(items []any) bool {
	type target struct{ version, build string }
	seen := make(map[target]struct{}, len(items))
	var previous string
	for _, item := range items {
		row, ok := exactObject(item, "targetOsVersion", "targetBuildVersion", "deadlineLocal")
		if !ok {
			return false
		}
		version, versionOK := row["targetOsVersion"].(string)
		deadline, deadlineOK := row["deadlineLocal"].(string)
		if !versionOK || !appleVersionPattern.MatchString(version) || !deadlineOK || !validLocalDeadline(deadline) || deadline < previous {
			return false
		}
		var build string
		if row["targetBuildVersion"] != nil {
			build, ok = row["targetBuildVersion"].(string)
			if !ok || !appleBuildPattern.MatchString(build) {
				return false
			}
		}
		// Canonical dotted components are already decimal strings. Removing
		// trailing zeroes avoids parsing arbitrarily wide components as integers.
		for strings.HasSuffix(version, ".0") {
			version = strings.TrimSuffix(version, ".0")
		}
		key := target{version, build} // An empty build represents null only.
		if _, duplicate := seen[key]; duplicate {
			return false
		}
		seen[key] = struct{}{}
		previous = deadline // Valid local deadlines have fixed width and sort chronologically.
	}
	return true
}

func validOperation(value any) bool {
	op, ok := exactObject(value, "id", "action", "packageKind", "packageIdentity", "state", "notBefore", "expiresAt")
	if !ok || !validUUID(op["id"]) || (op["packageKind"] != "formula" && op["packageKind"] != "cask") {
		return false
	}
	switch op["action"] {
	case "install", "upgrade", "uninstall":
	default:
		return false
	}
	identity, ok := op["packageIdentity"].(string)
	if !ok || uint64(len(identity)) > protocol.OperationCommandPackageIdentityUtf8Bytes || !packageIdentityPattern.MatchString(identity) {
		return false
	}
	expires, ok := parseUTC(op["expiresAt"])
	if !ok {
		return false
	}
	switch op["state"] {
	case "scheduled":
		start, ok := parseUTC(op["notBefore"])
		return ok && start.Before(expires)
	case "queued", "running":
		return op["notBefore"] == nil
	default:
		return false
	}
}

var (
	unsignedIntegerPattern = regexp.MustCompile(`^(0|[1-9][0-9]*)$`)

	// These lexical grammars mirror the catalogue and companion notices schemas.
	uuidPattern            = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	packageIdentityPattern = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$`)
	appleVersionPattern    = regexp.MustCompile(`^(0|[1-9][0-9]*)(\.(0|[1-9][0-9]*))*$`)
	appleBuildPattern      = regexp.MustCompile(`^[0-9]+[A-Z][0-9]+[a-z]?$`)
	utcPattern             = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(\.[0-9]{1,9})?Z$`)
	localDeadlinePattern   = regexp.MustCompile(`^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}$`)
)

func validUUID(value any) bool {
	id, ok := value.(string)
	return ok && id != "00000000-0000-0000-0000-000000000000" && uuidPattern.MatchString(id)
}

func parseUTC(value any) (time.Time, bool) {
	text, ok := value.(string)
	if !ok || !utcPattern.MatchString(text) {
		return time.Time{}, false
	}
	stamp, err := time.Parse(time.RFC3339Nano, text)
	return stamp, err == nil && stamp.Year() != 0
}

func validLocalDeadline(value string) bool {
	if !localDeadlinePattern.MatchString(value) {
		return false
	}
	stamp, err := time.Parse("2006-01-02T15:04:05", value)
	return err == nil && stamp.Year() != 0
}
