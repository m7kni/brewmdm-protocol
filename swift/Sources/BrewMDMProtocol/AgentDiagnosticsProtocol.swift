import Foundation

public enum AgentDiagnosticsProtocolError: Error, Equatable, Sendable {
    case invalidEnvelope
}

public enum AgentDiagnosticsProtocolV1 {
    /// The two rules JSON Schema cannot express, because they are arithmetic.
    /// Both matter: a document with no upper bound on its validity is how a Mac
    /// someone forgot about stays at `debug` forever, and the endpoint is the
    /// authority on expiry precisely so a control plane that goes away cannot
    /// leave one there.
    public static func valid(_ value: AgentDiagnosticsConfigurationV1) -> Bool {
        guard value.schemaId == AgentDiagnosticsConfigurationV1Constants.schemaId,
            value.protocolVersion == AgentDiagnosticsConfigurationV1Constants.protocolVersion,
            value.issuedAt <= UInt64(AgentDiagnosticsLimitsV1.maximumSafeInteger),
            value.expiresAt <= UInt64(AgentDiagnosticsLimitsV1.maximumSafeInteger),
            value.expiresAt > value.issuedAt
        else { return false }
        return value.expiresAt - value.issuedAt
            <= UInt64(AgentDiagnosticsLimitsV1.maximumRaisedLevelSeconds)
    }

    /// An expired configuration is not an error: the caller applies
    /// `AgentDiagnosticsLevelsV1.fallback`, so the failure mode is always toward
    /// the quiet default.
    public static func expired(
        _ value: AgentDiagnosticsConfigurationV1,
        now: UInt64
    ) -> Bool {
        now >= value.expiresAt
    }

    public static func decodeConfiguration(_ data: Data) throws
        -> AgentDiagnosticsConfigurationV1
    {
        do {
            try StrictJSONPreflight.validate(
                data,
                maximumBytes: Int(AgentDiagnosticsLimitsV1.outerIngressBytes),
                maximumNestingDepth: Int(AgentDiagnosticsLimitsV1.nestingDepth),
                maximumNodes: Int(AgentDiagnosticsLimitsV1.aggregateJsonNodes),
                canonicalUnsignedIntegerMemberNames: [
                    Data("protocolVersion".utf8),
                    Data("issuedAt".utf8),
                    Data("expiresAt".utf8),
                ]
            )
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                exactKeys(object, ["schemaId", "protocolVersion", "levels", "issuedAt", "expiresAt"]),
                let rawLevels = object["levels"] as? [String: Any],
                exactKeys(rawLevels, ["daemon", "containment", "rootHelper"]),
                let daemon = AgentDiagnosticsLevelV1(rawValue: text(rawLevels["daemon"])),
                let containment = AgentDiagnosticsLevelV1(rawValue: text(rawLevels["containment"])),
                let rootHelper = AgentDiagnosticsLevelV1(rawValue: text(rawLevels["rootHelper"]))
            else { throw AgentDiagnosticsProtocolError.invalidEnvelope }
            let value = AgentDiagnosticsConfigurationV1(
                schemaId: text(object["schemaId"]),
                protocolVersion: integer(object["protocolVersion"]),
                levels: AgentDiagnosticsLevelsV1(
                    daemon: daemon,
                    containment: containment,
                    rootHelper: rootHelper
                ),
                issuedAt: integer(object["issuedAt"]),
                expiresAt: integer(object["expiresAt"])
            )
            guard valid(value) else { throw AgentDiagnosticsProtocolError.invalidEnvelope }
            return value
        } catch { throw AgentDiagnosticsProtocolError.invalidEnvelope }
    }

    /// The levels an endpoint should apply for this document at this instant:
    /// the document's own when it is live, and the quiet default once it lapses.
    public static func effectiveLevels(
        _ value: AgentDiagnosticsConfigurationV1,
        now: UInt64
    ) -> AgentDiagnosticsLevelsV1 {
        expired(value, now: now) ? .fallback : value.levels
    }

    private static func exactKeys(_ object: [String: Any], _ keys: [String]) -> Bool {
        object.count == keys.count && keys.allSatisfy { object[$0] != nil }
    }

    private static func text(_ value: Any?) -> String {
        value as? String ?? ""
    }

    private static func integer(_ value: Any?) -> UInt64 {
        guard let number = value as? NSNumber,
            number.doubleValue >= 0,
            number.doubleValue.rounded(.towardZero) == number.doubleValue,
            number.doubleValue <= Double(AgentDiagnosticsLimitsV1.maximumSafeInteger)
        else { return UInt64.max }
        return number.uint64Value
    }
}
