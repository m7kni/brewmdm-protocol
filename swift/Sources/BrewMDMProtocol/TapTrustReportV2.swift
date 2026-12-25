import Foundation

extension TapTrustApplicationReportV2 {
    public init(
        instanceId: String, deviceId: String, policyIdentity: PolicyIdentityV1, observedAt: UInt64,
        state: TapTrustReportStateV2, appliedTaps: [TapTrustReportRowV2]?
    ) {
        self.init(
            schemaId: TapTrustReportCodecV2.schemaId,
            protocolVersion: TapTrustReportCodecV2.protocolVersion,
            instanceId: instanceId, deviceId: deviceId, policyIdentity: policyIdentity,
            observedAt: observedAt, state: state, appliedTaps: appliedTaps)
    }
}

public enum TapTrustReportCodecV2 {
    static let schemaId = d8ReportSchemaIdV2
    static let protocolVersion = d8ReportVersionV2
    private static let repairDomain = Data("brewmdm.tap-trust-repair.v2".utf8) + Data([0])

    public static func decode(_ data: Data) throws -> TapTrustApplicationReportV2 {
        try V4JSON.preflight(
            data, bytes: EffectivePolicyV2Generated.outerIngressBytes,
            depth: EffectivePolicyV2Generated.nestingDepth,
            nodes: EffectivePolicyV2Generated.aggregateJsonNodes,
            unsigned: ["protocolVersion", "effectiveRevision", "observedAt"], plainMemberNames: true)
        try V4JSON.Shape.object(
            [
                "schemaId": .leaf, "protocolVersion": .leaf, "instanceId": .leaf, "deviceId": .leaf,
                "policyIdentity": .object([
                    "effectiveRevision": .leaf, "authenticatedEnvelopeDigest": .leaf,
                ]),
                "observedAt": .leaf, "state": .leaf,
                "appliedTaps": .array(.object(["repairKey": .leaf, "remote": .leaf])),
            ], optional: ["appliedTaps"]
        ).validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(TapTrustApplicationReportV2.self, from: data)
        try validate(value)
        return value
    }

    public static func encode(_ value: TapTrustApplicationReportV2) throws -> Data {
        try validate(value)
        let bytes = try V4JSON.canonical(V4JSON.object(value))
        _ = try decode(bytes)
        return bytes
    }

    /// Derive the complete ordered row list only from a verified T snapshot and a still-current
    /// binding. The caller owns lifecycle serialisation and readback; this is not observed state.
    public static func repairRows(
        for issued: D8VerifiedPolicy, independentlyVerifiedCurrent: D8EnrolmentBinding?
    ) throws -> [TapTrustReportRowV2] {
        try issued.readerContext.binding.requireCurrent(independentlyVerifiedCurrent)
        guard issued.readerContext.tier == .privateTapTrust,
            let entries = issued.envelope.payload.tapTrust
        else {
            throw invalid()
        }
        let envelopeDigest = try digestBytes(issued.identity.authenticatedEnvelopeDigest)
        return try deriveRows(entries: entries, envelopeDigest: envelopeDigest) {
            Data(BrewMDMCryptoSHA256.hash(data: $0))
        }
    }

    /// Derive the complete ordered row list from the standing terms of a verified v12 policy and a
    /// still-current binding. The caller owns lifecycle serialisation; this is not observed state.
    public static func repairRows(
        for issued: StandingPolicyV12, independentlyVerifiedCurrent: D8EnrolmentBinding?
    ) throws -> [TapTrustReportRowV2] {
        try issued.binding.requireCurrent(independentlyVerifiedCurrent)
        let envelopeDigest = try digestBytes(issued.identity.authenticatedEnvelopeDigest)
        return try deriveRows(entries: issued.payload.tapTrust, envelopeDigest: envelopeDigest) {
            Data(BrewMDMCryptoSHA256.hash(data: $0))
        }
    }

    /// Verify content against the selected, delivered snapshot and its observation window.
    /// The caller checks actual delivery, current selection and retry admission transactionally.
    public static func verifyBinding(
        _ report: TapTrustApplicationReportV2, issued: D8VerifiedPolicy,
        independentlyVerifiedCurrent: D8EnrolmentBinding?, receivedAt: UInt64
    ) throws {
        try verifySubject(
            report, instanceId: issued.envelope.instanceId, deviceId: issued.envelope.deviceId,
            identity: issued.identity, issuedAt: issued.envelope.issuedAt, receivedAt: receivedAt)
        try verifyRows(
            report,
            expected: repairRows(
                for: issued, independentlyVerifiedCurrent: independentlyVerifiedCurrent))
    }

    /// The v12 equivalent, with the same rules. Script expiry does not affect it.
    public static func verifyBinding(
        _ report: TapTrustApplicationReportV2, issued: StandingPolicyV12,
        independentlyVerifiedCurrent: D8EnrolmentBinding?, receivedAt: UInt64
    ) throws {
        try verifySubject(
            report, instanceId: issued.instanceId, deviceId: issued.deviceId,
            identity: issued.identity, issuedAt: issued.issuedAt, receivedAt: receivedAt)
        try verifyRows(
            report,
            expected: repairRows(
                for: issued, independentlyVerifiedCurrent: independentlyVerifiedCurrent))
    }

    private static func verifySubject(
        _ report: TapTrustApplicationReportV2, instanceId: String, deviceId: String,
        identity: PolicyIdentityV1, issuedAt: UInt64, receivedAt: UInt64
    ) throws {
        try validate(report)
        guard report.instanceId.utf8.elementsEqual(instanceId.utf8),
            report.deviceId.utf8.elementsEqual(deviceId.utf8),
            report.policyIdentity == identity,
            receivedAt <= EffectivePolicyV2Generated.maximumSafeInteger,
            report.observedAt >= issuedAt, report.observedAt <= receivedAt
        else { throw invalid() }
    }

    // Advance only in signed order. The signed remote must match too.
    private static func verifyRows(
        _ report: TapTrustApplicationReportV2, expected: [TapTrustReportRowV2]
    ) throws {
        var next = expected.startIndex
        for row in report.appliedTaps ?? [] {
            guard
                let index = expected[next...].firstIndex(where: {
                    row.repairKey.utf8.elementsEqual($0.repairKey.utf8)
                        && row.remote.utf8.elementsEqual($0.remote.utf8)
                })
            else { throw invalid() }
            next = expected.index(after: index)
        }
    }

    // The internal digest seam exercises a collision without storing any identities in report bytes.
    static func deriveRows(
        entries: [TapTrustEntryV1], envelopeDigest: Data, hash: (Data) -> Data
    ) throws -> [TapTrustReportRowV2] {
        var seen: Set<String> = []
        return try entries.map { entry in
            let digest = hash(repairDomain + envelopeDigest + Data(entry.identity.utf8))
            let key = DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(digest)
            guard seen.insert(key).inserted else { throw invalid() }
            return TapTrustReportRowV2(repairKey: key, remote: entry.remote)
        }
    }

    private static func validate(_ value: TapTrustApplicationReportV2) throws {
        guard value.schemaId.utf8.elementsEqual(schemaId.utf8),
            value.protocolVersion == protocolVersion,
            value.observedAt <= EffectivePolicyV2Generated.maximumSafeInteger,
            value.policyIdentity.effectiveRevision <= EffectivePolicyV2Generated.maximumSafeInteger,
            (value.state == .verified) == (value.appliedTaps != nil),
            UInt64(value.appliedTaps?.count ?? 0) <= TapTrustLimitsV1.maximumTaps
        else { throw invalid() }
        _ = try V4JSON.uuid(value.instanceId)
        _ = try V4JSON.uuid(value.deviceId)
        _ = try digestBytes(value.policyIdentity.authenticatedEnvelopeDigest)
        var seen: Set<String> = []
        for row in value.appliedTaps ?? [] {
            _ = try digestBytes(row.repairKey)
            guard seen.insert(row.repairKey).inserted,
                row.remote.utf8.count <= TapOperationLimitsV1.gitRemoteURLUTF8Bytes,
                canonicalPublicTapRemoteV1(row.remote)
            else { throw invalid() }
        }
    }

    private static func digestBytes(_ text: String) throws -> Data {
        try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            text, expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes)
    }

    private static func invalid() -> TapTrustProtocolError { .invalidProtocol }
}
