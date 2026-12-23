import Foundation

/// Strict readers for app observations, not installation reports. The receiver
/// still has to authenticate the sender, attribute the scope and assess freshness.
public enum AppObservationReceiptsProtocolV1 {
    /// Decode a patcher's scoped progress. Even an attempt does not verify installation.
    public static func decodePatcherProgressReceipt(_ data: Data) throws -> PatcherProgressReceiptV1 {
        let object = try parse(data, extraMembers: ["expectedPatcherRelease"])
        let header = try decodeHeader(object, schemaId: patcherProgressReceiptSchemaIdV1, version: Limits.formatVersion)
        let release = try decodeRelease(object)
        let evidence = try decodeEvidence(
            object["evidence"], sampledAt: header.sampledAt, factKey: "stage",
            as: PatcherProgressStageV1.self, requiresSampleTime: false
        )
        return PatcherProgressReceiptV1(
            schemaId: patcherProgressReceiptSchemaIdV1, protocolVersion: Limits.formatVersion,
            scopeId: header.scopeId, bundleIdentifier: header.bundleIdentifier, expectedPatcherRelease: release,
            sampledAt: header.sampledAt, evidence: .init(
                result: evidence.result, observedAt: evidence.observedAt, stage: evidence.fact
            )
        )
    }

    /// Decode a patcher's scoped progress that also carries the signing team of the installed app.
    /// The team is an observation, not proof that it is the right one.
    public static func decodePatcherProgressReceiptV2(_ data: Data) throws -> PatcherProgressReceiptV2 {
        let object = try parse(data, extraMembers: ["expectedPatcherRelease", "installedSignature"])
        let header = try decodeHeader(
            object, schemaId: patcherProgressReceiptSchemaIdV2, version: patcherProgressReceiptV2ProtocolVersion
        )
        let release = try decodeRelease(object)
        let evidence = try decodeEvidence(
            object["evidence"], sampledAt: header.sampledAt, factKey: "stage",
            as: PatcherProgressStageV1.self, requiresSampleTime: false
        )
        return try PatcherProgressReceiptV2(
            schemaId: patcherProgressReceiptSchemaIdV2, protocolVersion: patcherProgressReceiptV2ProtocolVersion,
            scopeId: header.scopeId, bundleIdentifier: header.bundleIdentifier, expectedPatcherRelease: release,
            sampledAt: header.sampledAt, evidence: .init(
                result: evidence.result, observedAt: evidence.observedAt, stage: evidence.fact
            ), installedSignature: decodeInstalledSignature(object["installedSignature"])
        )
    }

    /// Decode a scoped running-app sample. A sample says nothing about future running state or app presence on disk.
    public static func decodePendingAppReceipt(_ data: Data) throws -> PendingAppReceiptV1 {
        let object = try parse(data)
        let header = try decodeHeader(object, schemaId: pendingAppReceiptSchemaIdV1, version: Limits.formatVersion)
        let evidence = try decodeEvidence(
            object["evidence"], sampledAt: header.sampledAt, factKey: "runningState",
            as: PendingAppRunningStateV1.self, requiresSampleTime: true
        )
        return PendingAppReceiptV1(
            schemaId: pendingAppReceiptSchemaIdV1, protocolVersion: Limits.formatVersion,
            scopeId: header.scopeId, bundleIdentifier: header.bundleIdentifier, sampledAt: header.sampledAt,
            evidence: .init(result: evidence.result, observedAt: evidence.observedAt, runningState: evidence.fact)
        )
    }

    private typealias Limits = AppObservationReceiptsLimitsV1
    private typealias AuthLimits = DeviceAuthenticationV2Limits
    private typealias Object = [String: Any]
    private enum DecodeError: Error { case invalidReceipt }
    private static let invalidReceipt = DecodeError.invalidReceipt
    private static let commonMembers: Set<String> = [
        "schemaId", "protocolVersion", "scopeId", "bundleIdentifier", "sampledAt", "evidence",
    ]

    static func preflight(_ data: Data, maximumBytes: Int = Int(AuthLimits.authenticationIngressBytes)) throws {
        try V4JSON.preflight(
            data, bytes: maximumBytes, depth: Int(AuthLimits.nestingDepth), nodes: Int(AuthLimits.aggregateJsonNodes),
            unsigned: ["protocolVersion", "sampledAt", "observedAt"]
        )
    }

    private static func parse(_ data: Data, extraMembers: Set<String> = []) throws -> Object {
        let members = commonMembers.union(extraMembers)
        do {
            // Check the original bytes before Foundation can merge member names or coerce numbers.
            try preflight(data)
            guard let object = try JSONSerialization.jsonObject(with: data) as? Object,
                  Set(object.keys) == members
            else { throw invalidReceipt }
            return object
        } catch { throw invalidReceipt }
    }

    private static func decodeHeader(_ object: Object, schemaId: String, version: UInt64) throws
        -> (scopeId: String, bundleIdentifier: String, sampledAt: UInt64)
    {
        guard let schema = object["schemaId"] as? String, schema.utf8.elementsEqual(schemaId.utf8),
              object["protocolVersion"] as? UInt64 == version,
              let scopeId = object["scopeId"] as? String,
              fullyMatches(scopeId, "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
              scopeId != "00000000-0000-0000-0000-000000000000",
              let bundleIdentifier = object["bundleIdentifier"] as? String,
              bundleIdentifier.utf8.count <= Limits.bundleIdentifierUtf8Bytes,
              fullyMatches(bundleIdentifier, "[A-Za-z0-9][A-Za-z0-9.-]*"),
              let sampledAt = object["sampledAt"] as? UInt64,
              sampledAt <= UInt64(AuthLimits.maximumUnixSeconds)
        else { throw invalidReceipt }
        return (scopeId, bundleIdentifier, sampledAt)
    }

    private static func decodeRelease(_ object: Object) throws -> String {
        guard let release = object["expectedPatcherRelease"] as? String,
              release.utf8.count <= Limits.patcherReleaseAsciiBytes,
              fullyMatches(release, "[A-Za-z0-9][A-Za-z0-9.+-]*")
        else { throw invalidReceipt }
        return release
    }

    private static func decodeInstalledSignature(_ value: Any?) throws -> InstalledSignatureV2 {
        guard let object = value as? Object,
              let rawResult = object["result"] as? String,
              let result = InstalledSignatureResultV2(rawValue: rawResult),
              rawResult.utf8.elementsEqual(result.rawValue.utf8)
        else { throw invalidReceipt }
        switch result {
        case .signed:
            guard Set(object.keys) == ["result", "teamIdentifier"],
                  let team = object["teamIdentifier"] as? String,
                  team.utf8.count == Limits.teamIdentifierAsciiBytes, fullyMatches(team, "[A-Z0-9]+")
            else { throw invalidReceipt }
            return .init(result: result, teamIdentifier: team)
        case .unsigned, .unreadable:
            guard Set(object.keys) == ["result"] else { throw invalidReceipt }
            return .init(result: result)
        }
    }

    private static func decodeEvidence<Fact: RawRepresentable>(
        _ value: Any?, sampledAt: UInt64, factKey: String, as _: Fact.Type, requiresSampleTime: Bool
    ) throws -> (result: AppObservationResultV1, observedAt: UInt64?, fact: Fact?) where Fact.RawValue == String {
        guard let object = value as? Object,
              let rawResult = object["result"] as? String,
              let result = AppObservationResultV1(rawValue: rawResult),
              rawResult.utf8.elementsEqual(result.rawValue.utf8)
        else { throw invalidReceipt }
        let members = Set(object.keys)
        switch result {
        case .observed:
            guard members == ["result", "observedAt", factKey],
                  let observedAt = object["observedAt"] as? UInt64, observedAt <= sampledAt,
                  !requiresSampleTime || observedAt == sampledAt,
                  let rawFact = object[factKey] as? String, let fact = Fact(rawValue: rawFact),
                  rawFact.utf8.elementsEqual(fact.rawValue.utf8)
            else { throw invalidReceipt }
            return (result, observedAt, fact)
        case .stale:
            guard members == ["result", "observedAt"],
                  let observedAt = object["observedAt"] as? UInt64, observedAt <= sampledAt
            else { throw invalidReceipt }
            return (result, observedAt, nil)
        case .unknown:
            guard members == ["result"] else { throw invalidReceipt }
            return (result, nil, nil)
        }
    }
}
