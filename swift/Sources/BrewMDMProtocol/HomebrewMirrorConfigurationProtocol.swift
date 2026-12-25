import Foundation

public enum HomebrewMirrorConfigurationProtocolError: Error, Equatable, Sendable {
    case invalidEnvelope
}

public enum HomebrewMirrorConfigurationProtocolV1 {
    private static let pathSegmentBytes = Set<UInt8>(
        Array("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789!$&'()*+,;=:@._~-".utf8)
    )

    public static func valid(_ value: HomebrewMirrorConfigurationV1) -> Bool {
        value.schemaId == HomebrewMirrorConfigurationV1Constants.schemaId
            && value.protocolVersion == HomebrewMirrorConfigurationV1Constants.protocolVersion
            && canonicalURL(
                value.apiBaseURL, maximumBytes: Int(HomebrewMirrorConfigurationLimitsV1.apiBaseURLUTF8Bytes)
            )
            && canonicalURL(
                value.artifactBaseURL,
                maximumBytes: Int(HomebrewMirrorConfigurationLimitsV1.artifactBaseURLUTF8Bytes)
            )
            && value.packageKind == HomebrewMirrorConfigurationV1Constants.packageKind
            && value.artifactDomainNoFallback
                == HomebrewMirrorConfigurationV1Constants.artifactDomainNoFallback
            && value.publicAPIFallback == HomebrewMirrorConfigurationV1Constants.publicAPIFallback
            && value.publicEgress == HomebrewMirrorConfigurationV1Constants.publicEgress
            && value.sourceBuildFallback == HomebrewMirrorConfigurationV1Constants.sourceBuildFallback
    }

    public static func validURL(_ value: String) -> Bool {
        canonicalURL(value, maximumBytes: Int(HomebrewMirrorConfigurationLimitsV1.apiBaseURLUTF8Bytes))
    }

    public static func decode(_ data: Data) throws -> HomebrewMirrorConfigurationV1 {
        do {
            try StrictJSONPreflight.validate(
                data,
                maximumBytes: Int(HomebrewMirrorConfigurationLimitsV1.ingressBytes),
                maximumNestingDepth: Int(HomebrewMirrorConfigurationLimitsV1.nestingDepth),
                maximumNodes: Int(HomebrewMirrorConfigurationLimitsV1.aggregateJsonNodes),
                canonicalUnsignedIntegerMemberNames: [Data("protocolVersion".utf8)]
            )
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                exactKeys(object, fields),
                object["apiBaseURL"] is String,
                object["artifactBaseURL"] is String
            else { throw HomebrewMirrorConfigurationProtocolError.invalidEnvelope }
            let value = try JSONDecoder().decode(HomebrewMirrorConfigurationV1.self, from: data)
            guard valid(value) else { throw HomebrewMirrorConfigurationProtocolError.invalidEnvelope }
            return value
        } catch { throw HomebrewMirrorConfigurationProtocolError.invalidEnvelope }
    }

    public static func encode(_ value: HomebrewMirrorConfigurationV1) throws -> Data {
        guard valid(value) else { throw HomebrewMirrorConfigurationProtocolError.invalidEnvelope }
        let data = try JSONEncoder().encode(value)
        guard data.count <= Int(HomebrewMirrorConfigurationLimitsV1.ingressBytes) else {
            throw HomebrewMirrorConfigurationProtocolError.invalidEnvelope
        }
        return data
    }

    private static let fields = [
        "schemaId", "protocolVersion", "apiBaseURL", "artifactBaseURL", "packageKind",
        "artifactDomainNoFallback", "publicAPIFallback", "publicEgress", "sourceBuildFallback",
    ]

    private static func exactKeys(_ object: [String: Any], _ expected: [String]) -> Bool {
        object.count == expected.count && expected.allSatisfy { object[$0] != nil }
    }

    private static func canonicalURL(_ value: String, maximumBytes: Int) -> Bool {
        guard value.utf8.count <= maximumBytes,
            value.unicodeScalars.allSatisfy({ $0.value < 0x80 }),
            value.hasPrefix("https://")
        else { return false }
        let remainder = String(value.dropFirst("https://".count))
        let slash = remainder.firstIndex(of: "/")
        let authority = slash.map { String(remainder[..<$0]) } ?? remainder
        let path = slash.map { String(remainder[$0...]) } ?? ""
        guard let canonicalAuthority = canonicalAuthority(authority) else { return false }
        if !path.isEmpty {
            let segments = path.dropFirst().split(separator: "/", omittingEmptySubsequences: false)
            guard !segments.isEmpty else { return false }
            for segment in segments {
                let text = String(segment)
                guard !text.isEmpty, text != ".", text != "..",
                    text.utf8.allSatisfy({ pathSegmentBytes.contains($0) })
                else { return false }
            }
        }
        return "https://\(canonicalAuthority)\(path)" == value
    }

    private static func canonicalAuthority(_ value: String) -> String? {
        if value.hasPrefix("[") {
            guard let closing = value.firstIndex(of: "]") else { return nil }
            let host = String(value[value.index(after: value.startIndex)..<closing])
            let suffix = String(value[value.index(after: closing)...])
            guard canonicalIPv6(host) else { return nil }
            if suffix.isEmpty { return "[\(host)]" }
            guard suffix.first == ":", let port = canonicalPort(String(suffix.dropFirst())) else {
                return nil
            }
            return "[\(host)]:\(port)"
        }
        let colons = value.filter { $0 == ":" }.count
        guard colons <= 1 else { return nil }
        let host: String
        let suffix: String
        if let separator = value.firstIndex(of: ":") {
            host = String(value[..<separator])
            suffix = String(value[separator...])
        } else {
            host = value
            suffix = ""
        }
        guard !host.isEmpty, canonicalIPv4(host) || canonicalDNS(host) else { return nil }
        if suffix.isEmpty { return host }
        guard let port = canonicalPort(String(suffix.dropFirst())) else { return nil }
        return "\(host):\(port)"
    }

    private static func canonicalPort(_ value: String) -> String? {
        guard !value.isEmpty, value.utf8.count <= 5, value.first != "0",
            value.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
            let port = UInt64(value), port >= 1, port <= 65_535, port != 443,
            String(port) == value
        else { return nil }
        return value
    }

    private static func canonicalDNS(_ value: String) -> Bool {
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        return !labels.isEmpty && !legacyNumericIPv4Alias(value)
            && labels.allSatisfy { canonicalDNSLabel(String($0)) }
    }

    private static func legacyNumericIPv4Alias(_ value: String) -> Bool {
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count <= 4 else { return false }
        return labels.allSatisfy { label in
            let bytes = Array(label.utf8)
            let decimal = !bytes.isEmpty && bytes.allSatisfy { $0 >= 0x30 && $0 <= 0x39 }
            let hexadecimal =
                bytes.count >= 2 && bytes[0] == 0x30 && bytes[1] == 0x78
                && bytes.dropFirst(2).allSatisfy { isASCIIHex($0) }
            return decimal || hexadecimal
        }
    }

    private static func canonicalDNSLabel(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard !bytes.isEmpty, bytes.count <= 63,
            isASCIILowerAlphaNumeric(bytes[0]),
            isASCIILowerAlphaNumeric(bytes[bytes.count - 1])
        else { return false }
        return bytes.allSatisfy { isASCIILowerAlphaNumeric($0) || $0 == 0x2D }
    }

    private static func canonicalIPv4(_ value: String) -> Bool {
        let parts = value.split(separator: ".", omittingEmptySubsequences: false).map(String.init)
        guard parts.count == 4 else { return false }
        return parts.allSatisfy { part in
            guard !part.isEmpty, part.count <= 3, part.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                !(part.count > 1 && part.first == "0"), let number = UInt64(part), number <= 255
            else { return false }
            return String(number) == part
        }
    }

    private static func canonicalIPv6(_ value: String) -> Bool {
        guard let groups = parseIPv6(value) else { return false }
        return serializeIPv6(groups) == value
    }

    private static func parseIPv6(_ value: String) -> [UInt16]? {
        guard !value.isEmpty, !value.contains(":::"), value.components(separatedBy: "::").count <= 2,
            value.utf8.allSatisfy({ isASCIIHex($0) || $0 == 0x3A })
        else { return nil }
        let compressed = value.contains("::")
        let parts = compressed ? value.components(separatedBy: "::") : [value, ""]
        guard let left = parseIPv6Parts(parts[0]), let right = parseIPv6Parts(parts[1]) else { return nil }
        guard (!compressed && left.count == 8) || (compressed && left.count + right.count < 8) else {
            return nil
        }
        var groups = left
        if compressed { groups.append(contentsOf: Array(repeating: 0, count: 8 - left.count - right.count)) }
        groups.append(contentsOf: right)
        return groups.count == 8 ? groups : nil
    }

    private static func parseIPv6Parts(_ value: String) -> [UInt16]? {
        guard !value.isEmpty else { return [] }
        let parts = value.split(separator: ":", omittingEmptySubsequences: false).map(String.init)
        var groups: [UInt16] = []
        for part in parts {
            guard !part.isEmpty, part.count <= 4, !(part.count > 1 && part.first == "0"),
                part.utf8.allSatisfy(isASCIIHex), let group = UInt16(part, radix: 16),
                String(group, radix: 16) == part
            else { return nil }
            groups.append(group)
        }
        return groups
    }

    private static func serializeIPv6(_ groups: [UInt16]) -> String {
        var bestStart = -1
        var bestLength = 0
        var index = 0
        while index < groups.count {
            if groups[index] != 0 {
                index += 1
                continue
            }
            let start = index
            while index < groups.count && groups[index] == 0 { index += 1 }
            if index - start >= 2 && index - start > bestLength {
                bestStart = start
                bestLength = index - start
            }
        }
        let text = groups.map { String($0, radix: 16) }
        guard bestLength > 0 else { return text.joined(separator: ":") }
        let left = text[..<bestStart].joined(separator: ":")
        let right = text[(bestStart + bestLength)...].joined(separator: ":")
        return "\(left)::\(right)"
    }

    private static func isASCIILowerAlphaNumeric(_ value: UInt8) -> Bool {
        (value >= 0x30 && value <= 0x39) || (value >= 0x61 && value <= 0x7A)
    }

    private static func isASCIIHex(_ value: UInt8) -> Bool {
        (value >= 0x30 && value <= 0x39) || (value >= 0x41 && value <= 0x46)
            || (value >= 0x61 && value <= 0x66)
    }
}
