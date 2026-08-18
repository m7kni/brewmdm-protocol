#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public enum HomebrewContainmentOutcomeV1: String, Codable, Equatable, Sendable {
    case policyUnavailableOrCorrupt = "policy-unavailable-or-corrupt"
    case targetDenied = "target-denied"
    case predictionUnavailableOrAmbiguous = "prediction-unavailable-or-ambiguous"
    case predictedMemberDenied = "predicted-member-denied"
    case preStateChanged = "pre-state-changed"
    case executedContained = "executed-contained"
    case executedWithAdmittedDivergence = "executed-with-admitted-divergence"
    case executionFailedContained = "execution-failed-contained"
    case containmentBreach = "containment-breach"
    case containmentUnknown = "containment-unknown"
}

public enum HomebrewContainmentChangeKindV1: String, Codable, Equatable, Sendable {
    case added
    case changed
    case removed
}

public enum HomebrewContainmentAdmissionV1: String, Codable, Equatable, Sendable {
    case admitted
    case denied
}

public enum HomebrewContainmentOperationV1: String, Codable, Equatable, Sendable {
    case install, upgrade, uninstall
    case tapAdd = "tap-add"
}

public enum HomebrewContainmentTargetKindV1: String, Codable, Equatable, Sendable {
    case formula, cask, tap
}

public struct HomebrewContainmentTargetV1: Codable, Equatable, Sendable {
    public var kind: HomebrewContainmentTargetKindV1
    public var identity: String
    public init(kind: HomebrewContainmentTargetKindV1, identity: String) {
        self.kind = kind
        self.identity = identity
    }
    public init(_ reference: HomebrewPackageReferenceV1) {
        self.kind = reference.kind == .formula ? .formula : .cask
        self.identity = reference.identity
    }
}

public struct HomebrewContainmentChangeV1: Codable, Equatable, Sendable {
    public var reference: HomebrewPackageReferenceV1
    public var change: HomebrewContainmentChangeKindV1
    public var admission: HomebrewContainmentAdmissionV1

    public init(
        reference: HomebrewPackageReferenceV1,
        change: HomebrewContainmentChangeKindV1,
        admission: HomebrewContainmentAdmissionV1
    ) {
        self.reference = reference
        self.change = change
        self.admission = admission
    }
}

public struct HomebrewContainmentReportV1: Codable, Equatable, Sendable {
    public var schemaId: String
    public var protocolVersion: UInt64
    public var executionId: String
    public var operation: HomebrewContainmentOperationV1
    public var target: HomebrewContainmentTargetV1
    public var effectiveRevision: UInt64
    public var authenticatedEnvelopeDigest: String
    public var planDigest: String
    public var preStateDigest: String
    public var postStateDigest: String?
    public var outcome: HomebrewContainmentOutcomeV1
    public var unexpectedChanges: [HomebrewContainmentChangeV1]

    public init(
        schemaId: String = HomebrewContainmentReportV1Schema.id,
        protocolVersion: UInt64 = HomebrewContainmentReportV1Limits.protocolVersion,
        executionId: String,
        operation: HomebrewPolicyOperationV1,
        target: HomebrewPackageReferenceV1,
        effectiveRevision: UInt64,
        authenticatedEnvelopeDigest: String,
        planDigest: String,
        preStateDigest: String,
        postStateDigest: String?,
        outcome: HomebrewContainmentOutcomeV1,
        unexpectedChanges: [HomebrewContainmentChangeV1]
    ) {
        self.schemaId = schemaId
        self.protocolVersion = protocolVersion
        self.executionId = executionId
        self.operation = HomebrewContainmentOperationV1(rawValue: operation.rawValue)!
        self.target = HomebrewContainmentTargetV1(target)
        self.effectiveRevision = effectiveRevision
        self.authenticatedEnvelopeDigest = authenticatedEnvelopeDigest
        self.planDigest = planDigest
        self.preStateDigest = preStateDigest
        self.postStateDigest = postStateDigest
        self.outcome = outcome
        self.unexpectedChanges = unexpectedChanges
    }

    public init(
        schemaId: String = HomebrewContainmentReportV1Schema.id,
        protocolVersion: UInt64 = HomebrewContainmentReportV1Limits.protocolVersion,
        executionId: String,
        containmentOperation: HomebrewContainmentOperationV1,
        containmentTarget: HomebrewContainmentTargetV1,
        effectiveRevision: UInt64,
        authenticatedEnvelopeDigest: String,
        planDigest: String,
        preStateDigest: String,
        postStateDigest: String?,
        outcome: HomebrewContainmentOutcomeV1,
        unexpectedChanges: [HomebrewContainmentChangeV1]
    ) {
        self.schemaId = schemaId
        self.protocolVersion = protocolVersion
        self.executionId = executionId
        self.operation = containmentOperation
        self.target = containmentTarget
        self.effectiveRevision = effectiveRevision
        self.authenticatedEnvelopeDigest = authenticatedEnvelopeDigest
        self.planDigest = planDigest
        self.preStateDigest = preStateDigest
        self.postStateDigest = postStateDigest
        self.outcome = outcome
        self.unexpectedChanges = unexpectedChanges
    }
}

public enum HomebrewContainmentReportProtocolError: Error, Equatable, Sendable {
    case invalidProtocol
}

public func canonicalizeHomebrewContainmentChangesV1(
    _ changes: [HomebrewContainmentChangeV1]
) throws -> [HomebrewContainmentChangeV1] {
    let result = changes.sorted { compareContainmentChangesV1($0, $1) < 0 }
    for (index, change) in result.enumerated() {
        guard isHomebrewContainmentChangeV1(change),
              index == result.startIndex || compareContainmentChangesV1(result[index - 1], change) != 0
        else {
            throw EffectivePolicyProtocolError.invalidEnvelope
        }
    }
    return result
}

public func buildHomebrewContainmentReportBytesV1(
    _ report: HomebrewContainmentReportV1
) throws -> Data {
    try validateHomebrewContainmentReportV1(report)
    var frames = [
        Data("brewmdm.homebrew-containment-report".utf8),
        Data([UInt8(HomebrewContainmentReportV1Limits.protocolVersion)]),
        try containmentUUIDBytes(report.executionId),
        Data(report.operation.rawValue.utf8),
        Data(report.target.kind.rawValue.utf8),
        Data(report.target.identity.utf8),
        containmentUnsignedInteger(report.effectiveRevision),
        try containmentDigestBytes(report.authenticatedEnvelopeDigest),
        try containmentDigestBytes(report.planDigest),
        try containmentDigestBytes(report.preStateDigest),
        try report.postStateDigest.map(containmentDigestBytes) ?? Data(),
        Data(report.outcome.rawValue.utf8),
    ]
    for change in report.unexpectedChanges {
        frames.append(contentsOf: [
            Data(change.reference.kind.rawValue.utf8),
            Data(change.reference.identity.utf8),
            Data(change.change.rawValue.utf8),
            Data(change.admission.rawValue.utf8),
        ])
    }
    return try frameContainmentReport(frames)
}

public func hashHomebrewContainmentReportV1(
    _ report: HomebrewContainmentReportV1
) throws -> Data {
    Data(BrewMDMCryptoSHA256.hash(data: try buildHomebrewContainmentReportBytesV1(report)))
}

public func verifyHomebrewContainmentReportV1(
    _ report: HomebrewContainmentReportV1,
    digest: Data
) throws -> Bool {
    guard digest.count == Int(HomebrewContainmentReportV1Limits.digestBytes) else {
        throw HomebrewContainmentReportProtocolError.invalidProtocol
    }
    return try hashHomebrewContainmentReportV1(report) == digest
}

public func encodeHomebrewContainmentReportDigestV1(_ digest: Data) throws -> String {
    guard digest.count == Int(HomebrewContainmentReportV1Limits.digestBytes) else {
        throw HomebrewContainmentReportProtocolError.invalidProtocol
    }
    return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(digest)
}

public func decodeHomebrewContainmentReportV1(_ data: Data) throws
    -> HomebrewContainmentReportV1
{
    do {
        try StrictJSONPreflight.validate(
            data,
            maximumBytes: Int(HomebrewContainmentReportV1Limits.ingressBytes),
            maximumNestingDepth: Int(HomebrewContainmentReportV1Limits.nestingDepth),
            maximumNodes: Int(HomebrewContainmentReportV1Limits.aggregateJsonNodes)
        )
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
              exactContainmentKeys(
                object,
                [
                    "schemaId", "protocolVersion", "executionId", "operation", "target",
                    "effectiveRevision", "authenticatedEnvelopeDigest", "planDigest",
                    "preStateDigest", "postStateDigest", "outcome", "unexpectedChanges",
                ]
              ),
              let target = object["target"] as? [String: Any],
              exactContainmentKeys(target, ["kind", "identity"]),
              let changes = object["unexpectedChanges"] as? [[String: Any]],
              UInt64(changes.count) <= HomebrewContainmentReportV1Limits.unexpectedChanges
        else {
            throw HomebrewContainmentReportProtocolError.invalidProtocol
        }
        for change in changes {
            guard exactContainmentKeys(change, ["reference", "change", "admission"]),
                  let reference = change["reference"] as? [String: Any],
                  exactContainmentKeys(reference, ["kind", "identity"])
            else {
                throw HomebrewContainmentReportProtocolError.invalidProtocol
            }
        }
        let report = try JSONDecoder().decode(HomebrewContainmentReportV1.self, from: data)
        try validateHomebrewContainmentReportV1(report)
        return report
    } catch {
        throw HomebrewContainmentReportProtocolError.invalidProtocol
    }
}

private func validateHomebrewContainmentReportV1(
    _ report: HomebrewContainmentReportV1
) throws {
    guard report.schemaId == HomebrewContainmentReportV1Schema.id,
          report.protocolVersion == HomebrewContainmentReportV1Limits.protocolVersion,
          isHomebrewContainmentOperationTargetV1(report.operation, report.target),
          report.effectiveRevision >= HomebrewContainmentReportV1Limits.minimumEffectiveRevision,
          report.effectiveRevision <= HomebrewContainmentReportV1Limits.maximumSafeInteger,
          UInt64(report.unexpectedChanges.count)
            <= HomebrewContainmentReportV1Limits.unexpectedChanges
    else {
        throw HomebrewContainmentReportProtocolError.invalidProtocol
    }
    _ = try containmentUUIDBytes(report.executionId)
    _ = try containmentDigestBytes(report.authenticatedEnvelopeDigest)
    _ = try containmentDigestBytes(report.planDigest)
    _ = try containmentDigestBytes(report.preStateDigest)
    if let postStateDigest = report.postStateDigest {
        _ = try containmentDigestBytes(postStateDigest)
    }
    for (index, change) in report.unexpectedChanges.enumerated() {
        guard isHomebrewContainmentChangeV1(change),
              index == report.unexpectedChanges.startIndex
                || compareContainmentChangesV1(report.unexpectedChanges[index - 1], change) < 0
        else {
            throw HomebrewContainmentReportProtocolError.invalidProtocol
        }
    }
    let containsDenied = report.unexpectedChanges.contains { $0.admission == .denied }
    guard (!containsDenied || report.outcome == .containmentBreach),
          (report.outcome != .containmentBreach || containsDenied),
          (report.outcome != .containmentUnknown || report.postStateDigest == nil),
          (![.executedContained, .executedWithAdmittedDivergence].contains(report.outcome)
            || !containsDenied)
    else {
        throw HomebrewContainmentReportProtocolError.invalidProtocol
    }
}

private func isHomebrewContainmentChangeV1(_ value: HomebrewContainmentChangeV1) -> Bool {
    isHomebrewContainmentReferenceV1(value.reference)
}

private func isHomebrewContainmentOperationTargetV1(
    _ operation: HomebrewContainmentOperationV1,
    _ target: HomebrewContainmentTargetV1
) -> Bool {
    if operation == .tapAdd {
        return target.kind == .tap
            && target.identity.utf8.count <= TapOperationLimitsV1.tapNameUTF8Bytes
            && target.identity.range(
                of: "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}$",
                options: .regularExpression
            ) != nil
    }
    guard target.kind != .tap,
          let packageKind = HomebrewPackageKindV1(rawValue: target.kind.rawValue)
    else { return false }
    return isHomebrewContainmentReferenceV1(
        HomebrewPackageReferenceV1(kind: packageKind, identity: target.identity)
    )
}

private func isHomebrewContainmentReferenceV1(_ value: HomebrewPackageReferenceV1) -> Bool {
    guard value.identity.utf8.count
            <= HomebrewContainmentReportV1Limits.packageIdentityUtf8Bytes,
          let expression = try? NSRegularExpression(
            pattern: HomebrewContainmentReportV1Schema.packageIdentityPattern
          )
    else {
        return false
    }
    let range = NSRange(value.identity.startIndex..<value.identity.endIndex, in: value.identity)
    return expression.firstMatch(in: value.identity, range: range)?.range == range
}

private func containmentUUIDBytes(_ value: String) throws -> Data {
    guard let expression = try? NSRegularExpression(
        pattern: HomebrewContainmentReportV1Schema.uuidPattern
    ) else {
        throw HomebrewContainmentReportProtocolError.invalidProtocol
    }
    let range = NSRange(value.startIndex..<value.endIndex, in: value)
    guard expression.firstMatch(in: value, range: range)?.range == range else {
        throw HomebrewContainmentReportProtocolError.invalidProtocol
    }
    let hexadecimal = value.replacingOccurrences(of: "-", with: "")
    var bytes = Data()
    var index = hexadecimal.startIndex
    while index < hexadecimal.endIndex {
        let next = hexadecimal.index(index, offsetBy: 2)
        guard let byte = UInt8(hexadecimal[index..<next], radix: 16) else {
            throw HomebrewContainmentReportProtocolError.invalidProtocol
        }
        bytes.append(byte)
        index = next
    }
    guard bytes.count == Int(HomebrewContainmentReportV1Limits.uuidBytes) else {
        throw HomebrewContainmentReportProtocolError.invalidProtocol
    }
    return bytes
}

private func containmentDigestBytes(_ value: String) throws -> Data {
    try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
        value,
        expectedByteCount: Int(HomebrewContainmentReportV1Limits.digestBytes)
    )
}

private func containmentUnsignedInteger(_ value: UInt64) -> Data {
    var remaining = value
    var bytes = Data(
        repeating: 0,
        count: Int(HomebrewContainmentReportV1Limits.unsignedIntegerFrameBytes)
    )
    for index in bytes.indices.reversed() {
        bytes[index] = UInt8(truncatingIfNeeded: remaining)
        remaining >>= UInt8.bitWidth
    }
    return bytes
}

private func frameContainmentReport(_ frames: [Data]) throws -> Data {
    let width = Int(HomebrewContainmentReportV1Limits.frameLengthBytes)
    var output = Data()
    for frame in frames {
        var remaining = frame.count
        var prefix = Data(repeating: 0, count: width)
        for index in prefix.indices.reversed() {
            prefix[index] = UInt8(truncatingIfNeeded: remaining)
            remaining >>= UInt8.bitWidth
        }
        guard remaining == 0 else {
            throw HomebrewContainmentReportProtocolError.invalidProtocol
        }
        output.append(prefix)
        output.append(frame)
    }
    return output
}

private func exactContainmentKeys(
    _ object: [String: Any],
    _ expected: [String]
) -> Bool {
    Set(object.keys) == Set(expected)
}

private func compareContainmentChangesV1(
    _ left: HomebrewContainmentChangeV1,
    _ right: HomebrewContainmentChangeV1
) -> Int {
    if left.reference.kind.rawValue != right.reference.kind.rawValue {
        return left.reference.kind.rawValue.utf8.lexicographicallyPrecedes(
            right.reference.kind.rawValue.utf8
        ) ? -1 : 1
    }
    if left.reference.identity != right.reference.identity {
        return left.reference.identity.utf8.lexicographicallyPrecedes(right.reference.identity.utf8)
            ? -1 : 1
    }
    return 0
}
