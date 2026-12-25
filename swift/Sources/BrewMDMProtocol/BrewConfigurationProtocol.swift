import Foundation

public enum BrewConfigurationProtocolError: Error, Equatable, Sendable { case invalidEnvelope }
public enum BrewConfigurationProtocolV1 {
    public static func valid(_ value: BrewConfigurationV1) -> Bool {
        guard value.hashRevision == BrewConfigurationV1Constants.hashRevision, ISO8601DateFormatter().date(from: value.issuedAt) != nil,
            value.settings.count <= BrewConfigurationLimitsV1.maximumSettingRecords
        else { return false }
        var names = Set<String>()
        return value.settings.allSatisfy { names.insert($0.name).inserted && validSetting($0) }
    }
    private static func validSetting(_ s: BrewConfigurationSettingV1) -> Bool {
        switch s.name {
        case "HOMEBREW_NO_ANALYTICS", "HOMEBREW_NO_AUTO_UPDATE", "HOMEBREW_NO_INSTALL_CLEANUP", "HOMEBREW_NO_INSTALL_UPGRADE", "HOMEBREW_NO_ENV_HINTS", "HOMEBREW_DISPLAY_INSTALL_TIMES",
            "HOMEBREW_VERBOSE", "HOMEBREW_BAT", "HOMEBREW_NO_COLOR", "HOMEBREW_NO_EMOJI":
            if case .bool = s.value { return true }
            return false
        case "HOMEBREW_AUTO_UPDATE_SECS": return bounded(s.value, 60, 604_800)
        case "HOMEBREW_CLEANUP_MAX_AGE_DAYS": return bounded(s.value, 0, 365)
        case "HOMEBREW_DOWNLOAD_CONCURRENCY": return bounded(s.value, 1, 16)
        default: return false
        }
    }
    private static func bounded(_ value: BrewConfigurationJSONValueV1, _ low: UInt64, _ high: UInt64) -> Bool {
        if case .integer(let n) = value { return n >= low && n <= high }
        return false
    }
    public static func decode(_ data: Data) throws -> BrewConfigurationV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: BrewConfigurationLimitsV1.outerIngressBytes, maximumNestingDepth: BrewConfigurationLimitsV1.nestingDepth,
                maximumNodes: BrewConfigurationLimitsV1.aggregateJsonNodes)
            guard let o = try JSONSerialization.jsonObject(with: data) as? [String: Any], exact(o, ["hashRevision", "revision", "issuedAt", "settings"]),
                let s = o["settings"] as? [[String: Any]], s.count <= BrewConfigurationLimitsV1.maximumSettingRecords, s.allSatisfy({ exact($0, ["name", "value"]) })
            else { throw BrewConfigurationProtocolError.invalidEnvelope }
            let v = try JSONDecoder().decode(BrewConfigurationV1.self, from: data)
            guard valid(v) else { throw BrewConfigurationProtocolError.invalidEnvelope }
            return v
        } catch { throw BrewConfigurationProtocolError.invalidEnvelope }
    }
    public static func encode(_ value: BrewConfigurationV1) throws -> Data {
        guard valid(value) else { throw BrewConfigurationProtocolError.invalidEnvelope }
        let data = try JSONEncoder().encode(value)
        guard data.count <= BrewConfigurationLimitsV1.outerIngressBytes else { throw BrewConfigurationProtocolError.invalidEnvelope }
        return data
    }
    private static func exact(_ value: [String: Any], _ keys: [String]) -> Bool { value.count == keys.count && keys.allSatisfy { value[$0] != nil } }
}

/// Strict readers and writers for the configured v2 vocabulary. No receipt is produced.
public enum BrewConfigurationProtocolV2 {
    public static func valid(_ value: BrewConfigurationV2) -> Bool {
        guard value.hashRevision == BrewConfigurationV2Constants.hashRevision,
            (UInt64(BrewConfigurationLimitsV2.minimumRevision)...UInt64(BrewConfigurationLimitsV2.maximumRevision)).contains(value.revision),
            value.settings.count <= BrewConfigurationLimitsV2.maximumSettingRecords,
            validTimestamp(value.issuedAt)
        else { return false }

        var names = Set<String>()
        return value.settings.allSatisfy { setting in
            guard names.insert(setting.name).inserted else { return false }
            switch setting.value {
            case .bool:
                return BrewConfigurationV2Constants.booleanNames.contains(setting.name)
            case .integer(let integer):
                return BrewConfigurationV2Constants.integerBounds[setting.name]?.contains(integer) == true
            }
        }
    }

    /// Decode the exact v2 wire shape. There is no v1 fallback.
    public static func decode(_ data: Data) throws -> BrewConfigurationV2 {
        do {
            try StrictJSONPreflight.validate(
                data,
                maximumBytes: BrewConfigurationLimitsV2.outerIngressBytes,
                maximumNestingDepth: BrewConfigurationLimitsV2.nestingDepth,
                maximumNodes: BrewConfigurationLimitsV2.aggregateJsonNodes,
                canonicalUnsignedIntegersEverywhere: true
            )
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                Set(object.keys) == ["hashRevision", "revision", "issuedAt", "settings"],
                let settings = object["settings"] as? [[String: Any]],
                settings.count <= BrewConfigurationLimitsV2.maximumSettingRecords,
                settings.allSatisfy({ Set($0.keys) == ["name", "value"] })
            else { throw BrewConfigurationProtocolError.invalidEnvelope }
            let value = try JSONDecoder().decode(BrewConfigurationV2.self, from: data)
            guard valid(value) else { throw BrewConfigurationProtocolError.invalidEnvelope }
            return value
        } catch { throw BrewConfigurationProtocolError.invalidEnvelope }
    }

    /// Encode one valid v2 document, not canonical digest bytes.
    public static func encode(_ value: BrewConfigurationV2) throws -> Data {
        guard valid(value) else { throw BrewConfigurationProtocolError.invalidEnvelope }
        let bytes = try JSONEncoder().encode(value)
        guard bytes.count <= BrewConfigurationLimitsV2.outerIngressBytes else {
            throw BrewConfigurationProtocolError.invalidEnvelope
        }
        return bytes
    }

    private static func validTimestamp(_ value: String) -> Bool {
        guard fullyMatches(value, BrewConfigurationV2Constants.timestampPattern) else { return false }
        // Check the written date before time zone conversion. Date parsers can
        // normalise impossible dates, and their fractional options vary by platform.
        let parts = value.prefix(10).split(separator: "-").compactMap { Int($0) }
        guard parts.count == 3, (1...12).contains(parts[1]) else { return false }
        let year = parts[0]
        let leap = year.isMultiple(of: 4) && (!year.isMultiple(of: 100) || year.isMultiple(of: 400))
        let days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        return (1...days[parts[1] - 1]).contains(parts[2])
    }
}
