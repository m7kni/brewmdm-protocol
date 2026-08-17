package protocol

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var homebrewMirrorDNSLabelV1 = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
var homebrewMirrorPathSegmentV1 = regexp.MustCompile(`^[A-Za-z0-9!$&'()*+,;=:@._~-]+$`)
var homebrewMirrorIPv4PartV1 = regexp.MustCompile(`^(25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$`)
var homebrewMirrorLegacyIPv4PartV1 = regexp.MustCompile(`^(?:[0-9]+|0x[0-9a-f]*)$`)

// ValidHomebrewMirrorURLV1 reports whether value is a canonical coordinate
// accepted by the protocol cut. The caller applies the field-specific byte
// limit when validating a complete record.
func ValidHomebrewMirrorURLV1(value string) bool {
	return canonicalHomebrewMirrorURLV1(value, HomebrewMirrorConfigurationV1APIBaseURLUTF8Bytes)
}

func validHomebrewMirrorConfigurationV1(value HomebrewMirrorConfigurationV1) bool {
	return value.SchemaID == HomebrewMirrorConfigurationV1SchemaID &&
		value.ProtocolVersion == HomebrewMirrorConfigurationV1ProtocolVersion &&
		canonicalHomebrewMirrorURLV1(value.APIBaseURL, HomebrewMirrorConfigurationV1APIBaseURLUTF8Bytes) &&
		canonicalHomebrewMirrorURLV1(value.ArtifactBaseURL, HomebrewMirrorConfigurationV1ArtifactBaseURLUTF8Bytes) &&
		value.PackageKind == HomebrewMirrorConfigurationV1PackageKind &&
		value.ArtifactDomainNoFallback &&
		value.PublicAPIFallback == HomebrewMirrorConfigurationV1PublicAPIFallback &&
		value.PublicEgress == HomebrewMirrorConfigurationV1PublicEgress &&
		value.SourceBuildFallback == HomebrewMirrorConfigurationV1SourceBuildFallback
}

// ValidHomebrewMirrorConfigurationV1 validates an already-decoded value. It
// does not replace DecodeHomebrewMirrorConfigurationV1 for wire input because
// duplicate members and raw structural limits must be checked before decoding.
func ValidHomebrewMirrorConfigurationV1(value HomebrewMirrorConfigurationV1) bool {
	return validHomebrewMirrorConfigurationV1(value)
}

func DecodeHomebrewMirrorConfigurationV1(raw []byte) (HomebrewMirrorConfigurationV1, error) {
	if uint64(len(raw)) > HomebrewMirrorConfigurationV1IngressBytes ||
		!utf8.Valid(raw) ||
		!validOperationJSONStructureV1(raw, HomebrewMirrorConfigurationV1NestingDepth, HomebrewMirrorConfigurationV1AggregateJSONNodes) ||
		hasDuplicateOperationJSONKeys(raw) {
		return HomebrewMirrorConfigurationV1{}, ErrInvalidProtocol
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object,
		"schemaId", "protocolVersion", "apiBaseURL", "artifactBaseURL", "packageKind",
		"artifactDomainNoFallback", "publicAPIFallback", "publicEgress", "sourceBuildFallback",
	) {
		return HomebrewMirrorConfigurationV1{}, ErrInvalidProtocol
	}
	for _, field := range []string{
		"schemaId", "protocolVersion", "apiBaseURL", "artifactBaseURL", "packageKind",
		"artifactDomainNoFallback", "publicAPIFallback", "publicEgress", "sourceBuildFallback",
	} {
		if bytes.Equal(bytes.TrimSpace(object[field]), []byte("null")) {
			return HomebrewMirrorConfigurationV1{}, ErrInvalidProtocol
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	var value HomebrewMirrorConfigurationV1
	if decoder.Decode(&value) != nil || !validHomebrewMirrorConfigurationV1(value) {
		return HomebrewMirrorConfigurationV1{}, ErrInvalidProtocol
	}
	var extra any
	if !errors.Is(decoder.Decode(&extra), io.EOF) {
		return HomebrewMirrorConfigurationV1{}, ErrInvalidProtocol
	}
	return value, nil
}

func EncodeHomebrewMirrorConfigurationV1(value HomebrewMirrorConfigurationV1) ([]byte, error) {
	if !validHomebrewMirrorConfigurationV1(value) {
		return nil, ErrInvalidProtocol
	}
	raw, err := json.Marshal(value)
	if err != nil || uint64(len(raw)) > HomebrewMirrorConfigurationV1IngressBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}

func canonicalHomebrewMirrorURLV1(value string, maximumBytes uint64) bool {
	if uint64(len(value)) > maximumBytes || !asciiHomebrewMirrorV1(value) || !strings.HasPrefix(value, "https://") {
		return false
	}
	remainder := value[len("https://"):]
	slash := strings.IndexByte(remainder, '/')
	authority, path := remainder, ""
	if slash >= 0 {
		authority, path = remainder[:slash], remainder[slash:]
	}
	canonicalAuthority, ok := canonicalHomebrewMirrorAuthorityV1(authority)
	if !ok {
		return false
	}
	if path != "" {
		if path[0] != '/' {
			return false
		}
		segments := strings.Split(path[1:], "/")
		for _, segment := range segments {
			if segment == "" || segment == "." || segment == ".." || !homebrewMirrorPathSegmentV1.MatchString(segment) {
				return false
			}
		}
	}
	return "https://"+canonicalAuthority+path == value
}

func canonicalHomebrewMirrorAuthorityV1(value string) (string, bool) {
	if strings.HasPrefix(value, "[") {
		closing := strings.IndexByte(value, ']')
		if closing < 0 {
			return "", false
		}
		host := value[1:closing]
		suffix := value[closing+1:]
		if !canonicalHomebrewMirrorIPv6V1(host) {
			return "", false
		}
		if suffix == "" {
			return "[" + host + "]", true
		}
		if !strings.HasPrefix(suffix, ":") {
			return "", false
		}
		port, ok := canonicalHomebrewMirrorPortV1(suffix[1:])
		if !ok {
			return "", false
		}
		return "[" + host + "]:" + port, true
	}

	separator := strings.IndexByte(value, ':')
	host, suffix := value, ""
	if separator >= 0 {
		host, suffix = value[:separator], value[separator:]
		if strings.IndexByte(value[separator+1:], ':') >= 0 {
			return "", false
		}
	}
	if host == "" || (!canonicalHomebrewMirrorIPv4V1(host) && !canonicalHomebrewMirrorDNSV1(host)) {
		return "", false
	}
	if suffix == "" {
		return host, true
	}
	port, ok := canonicalHomebrewMirrorPortV1(suffix[1:])
	if !ok {
		return "", false
	}
	return host + ":" + port, true
}

func canonicalHomebrewMirrorPortV1(value string) (string, bool) {
	if value == "" || value[0] == '0' || len(value) > 5 {
		return "", false
	}
	port, err := strconv.Atoi(value)
	if err != nil || port < 1 || port > 65535 || port == 443 || strconv.Itoa(port) != value {
		return "", false
	}
	return value, true
}

func canonicalHomebrewMirrorDNSV1(value string) bool {
	labels := strings.Split(value, ".")
	return len(labels) > 0 && !legacyNumericHomebrewMirrorIPv4AliasV1(value) && slicesAllHomebrewMirrorV1(labels, func(label string) bool {
		return homebrewMirrorDNSLabelV1.MatchString(label)
	})
}

func legacyNumericHomebrewMirrorIPv4AliasV1(value string) bool {
	labels := strings.Split(value, ".")
	return len(labels) <= 4 && slicesAllHomebrewMirrorV1(labels, func(label string) bool {
		return homebrewMirrorLegacyIPv4PartV1.MatchString(label)
	})
}

func canonicalHomebrewMirrorIPv4V1(value string) bool {
	parts := strings.Split(value, ".")
	return len(parts) == 4 && slicesAllHomebrewMirrorV1(parts, func(part string) bool {
		if !homebrewMirrorIPv4PartV1.MatchString(part) {
			return false
		}
		number, err := strconv.Atoi(part)
		return err == nil && strconv.Itoa(number) == part
	})
}

func slicesAllHomebrewMirrorV1(values []string, predicate func(string) bool) bool {
	for _, value := range values {
		if !predicate(value) {
			return false
		}
	}
	return true
}

func canonicalHomebrewMirrorIPv6V1(value string) bool {
	groups, ok := parseHomebrewMirrorIPv6V1(value)
	return ok && serializeHomebrewMirrorIPv6V1(groups) == value
}

func parseHomebrewMirrorIPv6V1(value string) ([]uint16, bool) {
	if value == "" || strings.Contains(value, ":::") || strings.Count(value, "::") > 1 {
		return nil, false
	}
	for _, character := range value {
		if (character < '0' || character > '9') && (character < 'a' || character > 'f') && character != ':' {
			return nil, false
		}
	}
	hasCompression := strings.Contains(value, "::")
	leftText, rightText := value, ""
	if hasCompression {
		parts := strings.Split(value, "::")
		leftText, rightText = parts[0], parts[1]
	}
	left, ok := parseHomebrewMirrorIPv6PartsV1(leftText)
	if !ok {
		return nil, false
	}
	right, ok := parseHomebrewMirrorIPv6PartsV1(rightText)
	if !ok {
		return nil, false
	}
	if (!hasCompression && len(left) != 8) || (hasCompression && len(left)+len(right) >= 8) {
		return nil, false
	}
	groups := append([]uint16{}, left...)
	if hasCompression {
		groups = append(groups, make([]uint16, 8-len(left)-len(right))...)
	}
	groups = append(groups, right...)
	return groups, len(groups) == 8
}

func parseHomebrewMirrorIPv6PartsV1(value string) ([]uint16, bool) {
	if value == "" {
		return nil, true
	}
	parts := strings.Split(value, ":")
	groups := make([]uint16, 0, len(parts))
	for _, part := range parts {
		if len(part) == 0 || len(part) > 4 || (len(part) > 1 && part[0] == '0') {
			return nil, false
		}
		number, err := strconv.ParseUint(part, 16, 16)
		if err != nil || strconv.FormatUint(number, 16) != part {
			return nil, false
		}
		groups = append(groups, uint16(number))
	}
	return groups, true
}

func serializeHomebrewMirrorIPv6V1(groups []uint16) string {
	bestStart, bestLength := -1, 0
	for index := 0; index < len(groups); {
		if groups[index] != 0 {
			index++
			continue
		}
		start := index
		for index < len(groups) && groups[index] == 0 {
			index++
		}
		if index-start >= 2 && index-start > bestLength {
			bestStart, bestLength = start, index-start
		}
	}
	parts := make([]string, len(groups))
	for index, group := range groups {
		parts[index] = strconv.FormatUint(uint64(group), 16)
	}
	if bestLength == 0 {
		return strings.Join(parts, ":")
	}
	return strings.Join(parts[:bestStart], ":") + "::" + strings.Join(parts[bestStart+bestLength:], ":")
}

func asciiHomebrewMirrorV1(value string) bool {
	for index := 0; index < len(value); index++ {
		if value[index] >= 0x80 {
			return false
		}
	}
	return true
}
