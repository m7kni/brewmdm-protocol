import Foundation

public enum TapTrustProtocolError: Error, Equatable, Sendable {
    case invalidProtocol
}

/// One effective-policy v8 tapTrust entry: the issued identity and remote pair
/// and the sources that produced it.
public struct TapTrustEntryV1: Codable, Equatable, Sendable {
    public var identity: String
    public var remote: String
    public var sources: [String]
    public init(identity: String, remote: String, sources: [String]) {
        self.identity = identity
        self.remote = remote
        self.sources = sources
    }
}

/// One applied pair in a tap trust application report.
public struct TapTrustPairV1: Codable, Equatable, Sendable {
    public var identity: String
    public var remote: String
    public init(identity: String, remote: String) {
        self.identity = identity
        self.remote = remote
    }
}

/// Authenticated evidence for one exact issued v8 policy. `appliedTaps` is
/// present (possibly empty) exactly when `state` is verified.
public struct TapTrustApplicationReportV1: Codable, Equatable, Sendable {
    public var schemaId: String
    public var protocolVersion: UInt64
    public var instanceId: String
    public var deviceId: String
    public var policyIdentity: PolicyIdentityV1
    public var observedAt: UInt64
    public var state: String
    public var appliedTaps: [TapTrustPairV1]?
    public init(
        schemaId: String = TapTrustV1Constants.reportSchemaId,
        protocolVersion: UInt64 = TapTrustV1Constants.reportProtocolVersion,
        instanceId: String, deviceId: String, policyIdentity: PolicyIdentityV1, observedAt: UInt64,
        state: String, appliedTaps: [TapTrustPairV1]?
    ) {
        self.schemaId = schemaId
        self.protocolVersion = protocolVersion
        self.instanceId = instanceId
        self.deviceId = deviceId
        self.policyIdentity = policyIdentity
        self.observedAt = observedAt
        self.state = state
        self.appliedTaps = appliedTaps
    }
}

/// Strictly decodes the original bytes of an effective-policy v8 tapTrust array.
/// It does not authenticate the policy that carried the list.
public func decodeTapTrustV1(_ data: Data) throws -> [TapTrustEntryV1] {
    do {
        try tapTrustPreflightV1(data, unsigned: [])
        try TapTrustShapesV1.list.validate(
            JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]))
        let entries = try JSONDecoder().decode([TapTrustEntryV1].self, from: data)
        try validateTapTrustV1(entries)
        return entries
    } catch { throw TapTrustProtocolError.invalidProtocol }
}

/// Checks a tapTrust list: at most the tap-trust-limits count, ascending
/// bytewise identity with no repeat, a valid identity, a canonical public remote
/// within the tap-operation byte limit and an admitted sources array. An empty
/// list is a valid withdrawal.
public func validateTapTrustV1(_ entries: [TapTrustEntryV1]) throws {
    guard UInt64(entries.count) <= TapTrustLimitsV1.maximumTaps else {
        throw TapTrustProtocolError.invalidProtocol
    }
    for (index, entry) in entries.enumerated() {
        guard validTapTrustPairV1(entry.identity, entry.remote),
            TapTrustV1Constants.sourceSets.contains(where: { sameTapTrustStringsV1($0, entry.sources) }),
            index == 0 || tapTrustIdentityPrecedesV1(entries[index - 1].identity, entry.identity)
        else { throw TapTrustProtocolError.invalidProtocol }
    }
}

/// Strictly decodes a report under the effective-policy ingress, depth, node and
/// safe integer limits. Binding to the issued policy is a separate step.
public func decodeTapTrustApplicationReportV1(_ data: Data) throws -> TapTrustApplicationReportV1 {
    do {
        try tapTrustPreflightV1(data, unsigned: ["protocolVersion", "effectiveRevision", "observedAt"])
        try TapTrustShapesV1.report.validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(TapTrustApplicationReportV1.self, from: data)
        try validateTapTrustApplicationReportV1(value)
        return value
    } catch { throw TapTrustProtocolError.invalidProtocol }
}

/// Validates and encodes a report. An empty verified readback stays `[]`.
public func encodeTapTrustApplicationReportV1(_ value: TapTrustApplicationReportV1) throws -> Data {
    try validateTapTrustApplicationReportV1(value)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    return try encoder.encode(value)
}

public func validateTapTrustApplicationReportV1(_ value: TapTrustApplicationReportV1) throws {
    guard value.schemaId == TapTrustV1Constants.reportSchemaId,
        value.protocolVersion == TapTrustV1Constants.reportProtocolVersion,
        value.observedAt <= EffectivePolicyV2Generated.maximumSafeInteger,
        value.policyIdentity.effectiveRevision <= EffectivePolicyV2Generated.maximumSafeInteger
    else { throw TapTrustProtocolError.invalidProtocol }
    do {
        _ = try V4JSON.uuid(value.instanceId)
        _ = try V4JSON.uuid(value.deviceId)
        _ = try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            value.policyIdentity.authenticatedEnvelopeDigest,
            expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes)
    } catch { throw TapTrustProtocolError.invalidProtocol }
    switch value.state {
    case TapTrustV1Constants.stateVerified:
        guard let applied = value.appliedTaps, UInt64(applied.count) <= TapTrustLimitsV1.maximumTaps
        else { throw TapTrustProtocolError.invalidProtocol }
        for (index, pair) in applied.enumerated() {
            guard validTapTrustPairV1(pair.identity, pair.remote),
                index == 0 || tapTrustIdentityPrecedesV1(applied[index - 1].identity, pair.identity)
            else { throw TapTrustProtocolError.invalidProtocol }
        }
    case TapTrustV1Constants.stateUnavailable:
        guard value.appliedTaps == nil else { throw TapTrustProtocolError.invalidProtocol }
    default:
        throw TapTrustProtocolError.invalidProtocol
    }
}

/// Accepts a report only as evidence for the exact issued policy: the same
/// instance and device, the issued policy identity, and every applied pair
/// present with the same identity and remote in that policy's tapTrust list.
public func verifyTapTrustApplicationReportBindingV1(
    _ report: TapTrustApplicationReportV1, instanceId: String, deviceId: String,
    issued: PolicyIdentityV1, tapTrust: [TapTrustEntryV1]
) throws {
    try validateTapTrustApplicationReportV1(report)
    try validateTapTrustV1(tapTrust)
    guard report.instanceId.utf8.elementsEqual(instanceId.utf8),
        report.deviceId.utf8.elementsEqual(deviceId.utf8),
        report.policyIdentity.effectiveRevision == issued.effectiveRevision,
        report.policyIdentity.authenticatedEnvelopeDigest.utf8.elementsEqual(
            issued.authenticatedEnvelopeDigest.utf8)
    else { throw TapTrustProtocolError.invalidProtocol }
    for pair in report.appliedTaps ?? [] {
        guard
            tapTrust.contains(where: {
                $0.identity.utf8.elementsEqual(pair.identity.utf8)
                    && $0.remote.utf8.elementsEqual(pair.remote.utf8)
            })
        else { throw TapTrustProtocolError.invalidProtocol }
    }
}

private enum TapTrustShapesV1 {
    static let pair: V4JSON.Shape = .object(["identity": .leaf, "remote": .leaf])
    static let list: V4JSON.Shape = .array(
        .object(["identity": .leaf, "remote": .leaf, "sources": .array(.leaf)]))
    static let report: V4JSON.Shape = .object(
        [
            "schemaId": .leaf, "protocolVersion": .leaf, "instanceId": .leaf, "deviceId": .leaf,
            "policyIdentity": .object(["effectiveRevision": .leaf, "authenticatedEnvelopeDigest": .leaf]),
            "observedAt": .leaf, "state": .leaf, "appliedTaps": .array(pair),
        ],
        optional: ["appliedTaps"])
}

private func tapTrustPreflightV1(_ data: Data, unsigned: [String]) throws {
    try V4JSON.preflight(
        data, bytes: EffectivePolicyV2Generated.outerIngressBytes,
        depth: EffectivePolicyV2Generated.nestingDepth,
        nodes: EffectivePolicyV2Generated.aggregateJsonNodes, unsigned: unsigned,
        plainMemberNames: true)
}

private func validTapTrustPairV1(_ identity: String, _ remote: String) -> Bool {
    identity.utf8.count <= TapOperationLimitsV1.tapNameUTF8Bytes
        && fullyMatches(identity, "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}$")
        && remote.utf8.count <= TapOperationLimitsV1.gitRemoteURLUTF8Bytes
        && canonicalPublicTapRemoteV1(remote)
}

private func tapTrustIdentityPrecedesV1(_ left: String, _ right: String) -> Bool {
    left.utf8.lexicographicallyPrecedes(right.utf8)
}

private func sameTapTrustStringsV1(_ left: [String], _ right: [String]) -> Bool {
    left.count == right.count && zip(left, right).allSatisfy { $0.utf8.elementsEqual($1.utf8) }
}
