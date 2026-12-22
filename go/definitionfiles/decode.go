package definitionfiles

import (
	"encoding/json"
	"errors"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/m7kni/brewmdm-protocol/go/deviceauthv2"
	"github.com/m7kni/brewmdm-protocol/go/internal/strictjson"
)

// ErrInvalidProtocol indicates that the bytes are not valid for the selected record.
var ErrInvalidProtocol = errors.New("invalid definition file record")

// DecodeDefinitionFileReceiptV1 validates one whole reading. It does not
// authorise the scope, and it cannot tell whether the files are the reviewed ones.
func DecodeDefinitionFileReceiptV1(raw []byte) (DefinitionFileReceiptV1, error) {
	return decodeRecord[DefinitionFileReceiptV1](raw, deviceauthv2.DeviceAuthenticationV2AuthenticationIngressBytes, validReceipt)
}

// DecodeDefinitionFileScopePageV1 validates one whole page of scopes. The
// reader must still check each root and path against its own fixed locations.
func DecodeDefinitionFileScopePageV1(raw []byte) (DefinitionFileScopePageV1, error) {
	return decodeRecord[DefinitionFileScopePageV1](raw, DefinitionFilesV1ScopePageBytes, validScopePage)
}

type object = map[string]any

const nilUUID = "00000000-0000-0000-0000-000000000000"

var (
	uuidPattern   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\z`)
	digestPattern = regexp.MustCompile(`^[0-9a-f]{64}\z`)
	rootPattern   = regexp.MustCompile(`^/(?:[A-Za-z0-9._ +-]+/)+\z`)
	pathPattern   = regexp.MustCompile(`^[A-Za-z0-9._ +-]+(?:/[A-Za-z0-9._ +-]+)*\z`)
)

func decodeRecord[T any](raw []byte, maximumBytes uint64, valid func(object) bool) (T, error) {
	var zero T
	value, err := preflightJSON(raw, maximumBytes)
	fields, ok := value.(object)
	if err != nil || !ok || !valid(fields) {
		return zero, ErrInvalidProtocol
	}
	// Exact member names and every value have already been checked.
	var record T
	if err := json.Unmarshal(raw, &record); err != nil {
		return zero, ErrInvalidProtocol
	}
	return record, nil
}

func validReceipt(fields object) bool {
	if !exactKeys(fields, "schemaId", "protocolVersion", "scopeId", "attemptId", "observedAt", "files") ||
		!validHeader(fields, DefinitionFileReceiptSchemaIDV1) ||
		!identifier(fields["scopeId"]) || !identifier(fields["attemptId"]) ||
		!unsignedAtMost(fields["observedAt"], deviceauthv2.DeviceAuthenticationV2MaximumUnixSeconds) {
		return false
	}
	files, ok := fields["files"].([]any)
	if !ok || len(files) > DefinitionFilesV1FilesPerScope {
		return false
	}
	previous := "" // Every valid path sorts after the empty string.
	for _, entry := range files {
		file, ok := entry.(object)
		if !ok || !exactKeys(file, "path", "size", "sha256") ||
			!unsignedAtMost(file["size"], DefinitionFilesV1FileSizeBytes) {
			return false
		}
		path, pathOK := location(file["path"], DefinitionFilesV1PathAsciiBytes, pathPattern)
		digest, digestOK := file["sha256"].(string)
		if !pathOK || path <= previous || !digestOK || !digestPattern.MatchString(digest) {
			return false
		}
		previous = path
	}
	return true
}

func validScopePage(fields object) bool {
	if !exactKeys(fields, "schemaId", "protocolVersion", "scopes", "nextAfter") ||
		!validHeader(fields, DefinitionFileScopePageSchemaIDV1) {
		return false
	}
	scopes, ok := fields["scopes"].([]any)
	if !ok || len(scopes) > DefinitionFilesV1ScopesPerPage {
		return false
	}
	seen := make(map[any]bool, len(scopes))
	lastItem := ""
	for _, entry := range scopes {
		scope, ok := entry.(object)
		if !ok || !validScope(scope) || seen[scope["scopeId"]] {
			return false
		}
		item, _ := scope["itemId"].(string)
		if item <= lastItem {
			return false
		}
		seen[scope["scopeId"]], lastItem = true, item
	}
	if fields["nextAfter"] == nil {
		return true
	}
	cursor, _ := fields["nextAfter"].(string)
	return identifier(fields["nextAfter"]) && cursor >= lastItem
}

func validScope(scope object) bool {
	if !exactKeys(scope, "scopeId", "itemId", "attemptId", "kind", "root", "paths", "issuedAt") ||
		!identifier(scope["scopeId"]) || !identifier(scope["itemId"]) || !identifier(scope["attemptId"]) ||
		scope["kind"] != DefinitionFilesScopeKindV1 ||
		!unsignedAtMost(scope["issuedAt"], deviceauthv2.DeviceAuthenticationV2MaximumUnixSeconds) {
		return false
	}
	if _, ok := location(scope["root"], DefinitionFilesV1RootAsciiBytes, rootPattern); !ok {
		return false
	}
	paths, ok := scope["paths"].([]any)
	if !ok || len(paths) == 0 || len(paths) > DefinitionFilesV1FilesPerScope {
		return false
	}
	previous := ""
	for _, entry := range paths {
		path, ok := location(entry, DefinitionFilesV1PathAsciiBytes, pathPattern)
		if !ok || path <= previous {
			return false
		}
		previous = path
	}
	return true
}

func validHeader(fields object, schemaID string) bool {
	version, ok := unsignedInteger(fields["protocolVersion"])
	return ok && version == DefinitionFilesV1FormatVersion && fields["schemaId"] == schemaID
}

func identifier(value any) bool {
	text, ok := value.(string)
	return ok && text != nilUUID && uuidPattern.MatchString(text)
}

// location accepts a bounded path with no segment that names itself or its parent.
func location(value any, maximum int, pattern *regexp.Regexp) (string, bool) {
	text, ok := value.(string)
	if !ok || len(text) > maximum || !pattern.MatchString(text) {
		return "", false
	}
	for _, segment := range strings.Split(text, "/") {
		if segment == "." || segment == ".." {
			return "", false
		}
	}
	return text, true
}

func exactKeys(fields object, keys ...string) bool {
	if len(fields) != len(keys) {
		return false
	}
	for _, key := range keys {
		if _, ok := fields[key]; !ok {
			return false
		}
	}
	return true
}

func unsignedInteger(value any) (uint64, bool) {
	number, ok := value.(json.Number) // Preflight has checked its spelling.
	if !ok {
		return 0, false
	}
	parsed, err := strconv.ParseUint(number.String(), 10, 64)
	return parsed, err == nil
}

func unsignedAtMost(value any, maximum uint64) bool {
	number, ok := unsignedInteger(value)
	return ok && number <= maximum
}

func preflightJSON(raw []byte, maximumBytes uint64) (any, error) {
	if uint64(len(raw)) > maximumBytes || !utf8.Valid(raw) || strictjson.HasUnpairedSurrogateEscape(raw) {
		return nil, ErrInvalidProtocol
	}
	rules := strictjson.Tokens{
		MaximumDepth: deviceauthv2.DeviceAuthenticationV2NestingDepth,
		MaximumNodes: deviceauthv2.DeviceAuthenticationV2AggregateJsonNodes,
		Number:       strictjson.CanonicalUnsigned,
	}
	value, ok := rules.Decode(raw)
	if !ok {
		return nil, ErrInvalidProtocol
	}
	return value, nil
}
