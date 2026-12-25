import Foundation

/// Strict readers and writers for public Brew Configuration proxy settings.
public enum BrewConfigurationProtocolV3 {
    public static func valid(_ value: BrewConfigurationV3) -> Bool {
        guard value.hashRevision == BrewConfigurationV3Constants.hashRevision,
            BrewConfigurationProtocolV2.valid(
                .init(
                    hashRevision: BrewConfigurationV2Constants.hashRevision, revision: value.revision,
                    issuedAt: value.issuedAt, settings: value.settings
                ))
        else { return false }
        let proxy = value.proxy
        return (proxy.httpsProxy != nil || proxy.httpProxy != nil || proxy.allProxy != nil || proxy.noProxy != nil)
            && validURL(proxy.httpsProxy, BrewConfigurationV3Constants.httpProxyPattern)
            && validURL(proxy.httpProxy, BrewConfigurationV3Constants.httpProxyPattern)
            && validURL(proxy.allProxy, BrewConfigurationV3Constants.allProxyPattern)
            && validBypass(proxy.noProxy)
    }

    /// Decode one v3 document without revision fallback.
    public static func decode(_ data: Data) throws -> BrewConfigurationV3 {
        do {
            try StrictJSONPreflight.validate(
                data,
                maximumBytes: BrewConfigurationLimitsV3.outerIngressBytes,
                maximumNestingDepth: BrewConfigurationLimitsV3.nestingDepth,
                maximumNodes: BrewConfigurationLimitsV3.aggregateJsonNodes,
                canonicalUnsignedIntegersEverywhere: true
            )
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                Set(object.keys) == ["hashRevision", "revision", "issuedAt", "settings", "proxy"],
                let settings = object["settings"] as? [[String: Any]],
                settings.allSatisfy({ Set($0.keys) == ["name", "value"] }),
                let proxy = object["proxy"] as? [String: Any], !proxy.isEmpty,
                Set(proxy.keys).isSubset(of: BrewConfigurationV3Constants.proxyNames),
                proxy.values.allSatisfy({ $0 is String })
            else { throw BrewConfigurationProtocolError.invalidEnvelope }
            let value = try JSONDecoder().decode(BrewConfigurationV3.self, from: data)
            guard valid(value) else { throw BrewConfigurationProtocolError.invalidEnvelope }
            return value
        } catch { throw BrewConfigurationProtocolError.invalidEnvelope }
    }

    /// Encode one valid document, not canonical digest bytes.
    public static func encode(_ value: BrewConfigurationV3) throws -> Data {
        guard valid(value) else { throw BrewConfigurationProtocolError.invalidEnvelope }
        let encoder = JSONEncoder()
        encoder.outputFormatting = .withoutEscapingSlashes
        let data = try encoder.encode(value)
        guard data.count <= BrewConfigurationLimitsV3.outerIngressBytes else {
            throw BrewConfigurationProtocolError.invalidEnvelope
        }
        return data
    }

    private static func validURL(_ value: String?, _ pattern: String) -> Bool {
        guard let value else { return true }
        // Split only a lexical match, without interpreting or repairing a URL.
        guard value.utf8.count <= BrewConfigurationLimitsV3.maximumProxyValueBytes,
            fullyMatches(value, pattern), let scheme = value.range(of: "://"),
            let separator = value.lastIndex(of: ":"),
            let port = Int(value[value.index(after: separator)...]),
            (BrewConfigurationLimitsV3.minimumProxyPort...BrewConfigurationLimitsV3.maximumProxyPort).contains(port)
        else { return false }
        let host = value[scheme.upperBound..<separator]
        if host.hasPrefix("[") {
            return fullyMatches(String(host.dropFirst().dropLast()), BrewConfigurationV3Constants.ipv6Pattern)
        }
        return fullyMatches(String(host), BrewConfigurationV3Constants.ipv4Pattern) || validDNS(host)
    }

    private static func validDNS(_ host: Substring) -> Bool {
        let name = String(host.hasSuffix(".") ? host.dropLast() : host)
        return name.utf8.count <= BrewConfigurationLimitsV3.maximumDNSNameBytes
            && fullyMatches(name, BrewConfigurationV3Constants.dnsPattern)
            && !fullyMatches(name, BrewConfigurationV3Constants.numericNamePattern)
    }

    private static func validBypass(_ value: String?) -> Bool {
        guard let value, !value.isEmpty, value != "*" else { return true }
        guard value.utf8.count <= BrewConfigurationLimitsV3.maximumProxyValueBytes,
            fullyMatches(value, BrewConfigurationV3Constants.noProxyPattern)
        else { return false }
        return value.split(separator: ",").allSatisfy { member in
            let parts = member.split(separator: "/", maxSplits: 1, omittingEmptySubsequences: false)
            let host = parts[0]
            let maximum: Int
            if fullyMatches(String(host), BrewConfigurationV3Constants.ipv4Pattern) {
                maximum = BrewConfigurationLimitsV3.maximumIPv4PrefixBits
            } else if fullyMatches(String(host), BrewConfigurationV3Constants.ipv6Pattern) {
                maximum = BrewConfigurationLimitsV3.maximumIPv6PrefixBits
            } else {
                return parts.count == 1 && validDNS(host.hasPrefix(".") ? host.dropFirst() : host)
            }
            if parts.count == 1 { return true }
            let prefix = String(parts[1])
            guard fullyMatches(prefix, BrewConfigurationV3Constants.prefixPattern), let bits = Int(prefix) else {
                return false
            }
            return bits <= maximum
        }
    }
}
