package protocol

import (
	"bytes"
	"encoding/json"
	"regexp"
	"strconv"
	"strings"
	"unicode/utf8"
)

var (
	brewHTTPProxyV3    = brewProxyPatternV3(brewConfigurationV3HttpProxyPattern)
	brewAllProxyV3     = brewProxyPatternV3(brewConfigurationV3AllProxyPattern)
	brewNoProxyV3      = brewProxyPatternV3(brewConfigurationV3NoProxyPattern)
	brewProxyDNSV3     = brewProxyPatternV3(brewConfigurationV3DnsPattern)
	brewProxyNumericV3 = brewProxyPatternV3(brewConfigurationV3NumericNamePattern)
	brewProxyIPv4V3    = brewProxyPatternV3(brewConfigurationV3Ipv4Pattern)
	brewProxyIPv6V3    = brewProxyPatternV3(brewConfigurationV3Ipv6Pattern)
	brewProxyPrefixV3  = brewProxyPatternV3(brewConfigurationV3PrefixPattern)
)

func brewProxyPatternV3(pattern string) *regexp.Regexp {
	return regexp.MustCompile(`^(?:` + pattern + `)$`)
}

// ValidBrewConfigurationV3 checks the inherited settings and closed public proxy literals.
func ValidBrewConfigurationV3(v BrewConfigurationV3) bool {
	if v.HashRevision != BrewConfigurationV3HashRevision || !ValidBrewConfigurationV2(BrewConfigurationV2{
		HashRevision: BrewConfigurationV2HashRevision, Revision: v.Revision, IssuedAt: v.IssuedAt, Settings: v.Settings,
	}) {
		return false
	}
	p := v.Proxy
	return (p.HTTPSProxy != nil || p.HTTPProxy != nil || p.AllProxy != nil || p.NoProxy != nil) &&
		validBrewProxyURLV3(p.HTTPSProxy, brewHTTPProxyV3) && validBrewProxyURLV3(p.HTTPProxy, brewHTTPProxyV3) &&
		validBrewProxyURLV3(p.AllProxy, brewAllProxyV3) && validBrewNoProxyV3(p.NoProxy)
}

func validBrewProxyURLV3(value *string, pattern *regexp.Regexp) bool {
	if value == nil {
		return true
	}
	if len(*value) > BrewConfigurationV3MaximumProxyValueBytes || !pattern.MatchString(*value) {
		return false
	}
	// The lexical gate excludes userinfo (including percent escapes) before we
	// split authority and port. A URL parser must not repair this input.
	_, authority, _ := strings.Cut(*value, "://")
	separator := strings.LastIndexByte(authority, ':')
	host := authority[:separator]
	port, err := strconv.ParseUint(authority[separator+1:], 10, 64)
	if err != nil || port < BrewConfigurationV3MinimumProxyPort || port > BrewConfigurationV3MaximumProxyPort {
		return false
	}
	if strings.HasPrefix(host, "[") {
		return brewProxyIPv6V3.MatchString(host[1 : len(host)-1])
	}
	return brewProxyIPv4V3.MatchString(host) || validBrewProxyDNSV3(host)
}

func validBrewProxyDNSV3(host string) bool {
	host = strings.TrimSuffix(host, ".")
	return len(host) <= BrewConfigurationV3MaximumDNSNameBytes && brewProxyDNSV3.MatchString(host) &&
		!brewProxyNumericV3.MatchString(host)
}

func validBrewNoProxyV3(value *string) bool {
	if value == nil || *value == "" || *value == "*" {
		return true
	}
	if len(*value) > BrewConfigurationV3MaximumProxyValueBytes || !brewNoProxyV3.MatchString(*value) {
		return false
	}
	for _, member := range strings.Split(*value, ",") {
		host, prefix, hasPrefix := strings.Cut(member, "/")
		var maximum uint64
		switch {
		case brewProxyIPv4V3.MatchString(host):
			maximum = BrewConfigurationV3MaximumIPv4PrefixBits
		case brewProxyIPv6V3.MatchString(host):
			maximum = BrewConfigurationV3MaximumIPv6PrefixBits
		default:
			if hasPrefix || !validBrewProxyDNSV3(strings.TrimPrefix(host, ".")) {
				return false
			}
			continue
		}
		if hasPrefix {
			bits, err := strconv.ParseUint(prefix, 10, 64)
			if err != nil || bits > maximum || !brewProxyPrefixV3.MatchString(prefix) {
				return false
			}
		}
	}
	return true
}

// DecodeBrewConfigurationV3 reads one closed v3 document without revision fallback.
func DecodeBrewConfigurationV3(raw []byte) (BrewConfigurationV3, error) {
	var zero BrewConfigurationV3
	if uint64(len(raw)) > BrewConfigurationV3OuterIngressBytes || !utf8.Valid(raw) {
		return zero, ErrInvalidProtocol
	}
	p := jsonPreflight{
		raw: raw, maximumNodes: int(BrewConfigurationV3AggregateJSONNodes), maximumDepth: int(BrewConfigurationV3NestingDepth),
		canonicalUnsignedNumbers: true,
	}
	if p.run() != nil {
		return zero, ErrInvalidProtocol
	}
	var object map[string]json.RawMessage
	if json.Unmarshal(raw, &object) != nil || !exactRawKeys(object, "hashRevision", "revision", "issuedAt", "settings", "proxy") {
		return zero, ErrInvalidProtocol
	}
	// encoding/json accepts a null revision or optional string as if absent.
	if revision := object["revision"]; revision[0] < '0' || revision[0] > '9' {
		return zero, ErrInvalidProtocol
	}
	var proxy map[string]json.RawMessage
	if json.Unmarshal(object["proxy"], &proxy) != nil || len(proxy) == 0 {
		return zero, ErrInvalidProtocol
	}
	for key, leaf := range proxy {
		if _, known := brewConfigurationProxyNamesV3[key]; !known || leaf[0] != '"' {
			return zero, ErrInvalidProtocol
		}
	}
	var settings []map[string]json.RawMessage
	if json.Unmarshal(object["settings"], &settings) != nil || settings == nil {
		return zero, ErrInvalidProtocol
	}
	for _, setting := range settings {
		if !exactRawKeys(setting, "name", "value") {
			return zero, ErrInvalidProtocol
		}
	}
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.UseNumber()
	var v BrewConfigurationV3
	if decoder.Decode(&v) != nil || !ValidBrewConfigurationV3(v) {
		return zero, ErrInvalidProtocol
	}
	return v, nil
}

// EncodeBrewConfigurationV3 writes a valid document, not canonical digest bytes.
func EncodeBrewConfigurationV3(v BrewConfigurationV3) ([]byte, error) {
	if !ValidBrewConfigurationV3(v) {
		return nil, ErrInvalidProtocol
	}
	raw, err := json.Marshal(v)
	if err != nil || uint64(len(raw)) > BrewConfigurationV3OuterIngressBytes {
		return nil, ErrInvalidProtocol
	}
	return raw, nil
}
