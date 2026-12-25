import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public let tapOperationDomainV1 = "brewmdm.tap-operation"
public let tapConnectionTrustV1 = "https-system-pki-same-origin/v1"
public let tapCredentialHandoffV1 = "none"

public enum TapOperationProtocolError: Error, Equatable, Sendable { case invalidProtocol }

public struct TapOperationOfferDraftV1: Equatable, Sendable {
    public let operationId: String
    public let deliveryAttemptId: String
    public let requestDigest: String
    public let targetBinding: TargetBindingV1
    public let tap: TapOperationV1
    public let policyIdentity: PolicyIdentityV1
    public let offeredAt: UInt64
    public let leaseExpiresAt: UInt64

    public init(
        operationId: String, deliveryAttemptId: String, requestDigest: String, targetBinding: TargetBindingV1, tap: TapOperationV1, policyIdentity: PolicyIdentityV1, offeredAt: UInt64,
        leaseExpiresAt: UInt64
    ) {
        self.operationId = operationId
        self.deliveryAttemptId = deliveryAttemptId
        self.requestDigest = requestDigest
        self.targetBinding = targetBinding
        self.tap = tap
        self.policyIdentity = policyIdentity
        self.offeredAt = offeredAt
        self.leaseExpiresAt = leaseExpiresAt
    }
}

public func decodeTapOperationRequestV1(_ data: Data) throws -> TapOperationRequestV1 {
    do {
        let object = try tapOperationObjectV1(
            data, schema: TapOperationSchemaIDsV1.request, keys: ["schemaId", "protocolVersion", "operationId", "tap", "targetSnapshotDigest", "creator", "createdAt"],
            integers: ["protocolVersion", "createdAt"], numbers: ["uid", "auditSessionId"])
        try validateTapNestedV1(object)
        let value = try JSONDecoder().decode(TapOperationRequestV1.self, from: data)
        guard isTapUUIDV1(value.operationId), isTapDigestV1(value.targetSnapshotDigest), value.createdAt <= CommandLimitsV1.maximumSafeInteger else {
            throw TapOperationProtocolError.invalidProtocol
        }
        return value
    } catch { throw TapOperationProtocolError.invalidProtocol }
}

public func decodeTapOperationOfferV1(_ data: Data) throws -> TapOperationOfferV1 {
    do {
        let object = try tapOperationObjectV1(
            data, schema: TapOperationSchemaIDsV1.offer,
            keys: [
                "schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "requestDigest", "targetBinding", "tap", "policyIdentity", "offeredAt", "leaseExpiresAt", "offerDigest",
            ], integers: ["protocolVersion", "authorityVersion", "effectiveRevision", "offeredAt", "leaseExpiresAt"])
        try validateTapNestedV1(object)
        let value = try JSONDecoder().decode(TapOperationOfferV1.self, from: data)
        guard verifyTapOperationOfferDigestV1(value) else { throw TapOperationProtocolError.invalidProtocol }
        return value
    } catch { throw TapOperationProtocolError.invalidProtocol }
}

public func buildTapOperationOfferV1(_ draft: TapOperationOfferDraftV1) throws -> TapOperationOfferV1 {
    try validateTapOfferDraftV1(draft)
    let digest = try hashTapOperationOfferV1(draft)
    let value = TapOperationOfferV1(
        operationId: draft.operationId, deliveryAttemptId: draft.deliveryAttemptId, requestDigest: draft.requestDigest, targetBinding: draft.targetBinding, tap: draft.tap,
        policyIdentity: draft.policyIdentity, offeredAt: draft.offeredAt, leaseExpiresAt: draft.leaseExpiresAt, offerDigest: Base64URL.encode(Array(digest)))
    guard verifyTapOperationOfferDigestV1(value) else { throw TapOperationProtocolError.invalidProtocol }
    return value
}

public func hashTapOperationOfferV1(_ draft: TapOperationOfferDraftV1) throws -> Data {
    try validateTapOfferDraftV1(draft)
    let value: [String: Any] = [
        "schemaId": TapOperationSchemaIDsV1.offer,
        "protocolVersion": TapOperationLimitsV1.protocolVersion,
        "operationId": draft.operationId,
        "deliveryAttemptId": draft.deliveryAttemptId,
        "requestDigest": draft.requestDigest,
        "targetBinding": try jsonObjectV1(draft.targetBinding),
        "tap": try jsonObjectV1(draft.tap),
        "policyIdentity": try jsonObjectV1(draft.policyIdentity),
        "offeredAt": draft.offeredAt,
        "leaseExpiresAt": draft.leaseExpiresAt,
    ]
    let canonical = try JSONSerialization.data(withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
    return Data(BrewMDMCryptoSHA256.hash(data: try frameTapOperationV1([Data(tapOperationDomainV1.utf8), Data(TapOperationSchemaIDsV1.offer.utf8), canonical])))
}

public func verifyTapOperationOfferDigestV1(_ value: TapOperationOfferV1) -> Bool {
    guard value.schemaId == TapOperationSchemaIDsV1.offer, value.protocolVersion == TapOperationLimitsV1.protocolVersion, isTapDigestV1(value.offerDigest) else { return false }
    let draft = TapOperationOfferDraftV1(
        operationId: value.operationId, deliveryAttemptId: value.deliveryAttemptId, requestDigest: value.requestDigest, targetBinding: value.targetBinding, tap: value.tap,
        policyIdentity: value.policyIdentity, offeredAt: value.offeredAt, leaseExpiresAt: value.leaseExpiresAt)
    guard let digest = try? hashTapOperationOfferV1(draft) else { return false }
    return Base64URL.encode(Array(digest)) == value.offerDigest
}

private func tapOperationObjectV1(_ data: Data, schema: String, keys: [String], integers: [String], numbers: [String] = []) throws -> [String: Any] {
    try StrictJSONPreflight.validate(
        data, maximumBytes: Int(TapOperationLimitsV1.outerIngressBytes), maximumNestingDepth: Int(TapOperationLimitsV1.nestingDepth),
        maximumNodes: Int(TapOperationLimitsV1.aggregateJsonNodes), canonicalUnsignedIntegerMemberNames: Set(integers.map { Data($0.utf8) }),
        jsonNumberMemberNames: Set(numbers.map { Data($0.utf8) }))
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any], Set(object.keys) == Set(keys), object["schemaId"] as? String == schema,
        tapIntegerV1(object["protocolVersion"]) == TapOperationLimitsV1.protocolVersion
    else { throw TapOperationProtocolError.invalidProtocol }
    return object
}

private func validateTapNestedV1(_ object: [String: Any]) throws {
    guard let tap = object["tap"] as? [String: Any], Set(tap.keys) == Set(["name", "gitRemoteURL", "connectionTrust", "credentialHandoff"]), let name = tap["name"] as? String,
        name.utf8.count <= TapOperationLimitsV1.tapNameUTF8Bytes, fullyMatches(name, "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}$"), let remote = tap["gitRemoteURL"] as? String,
        remote.utf8.count <= TapOperationLimitsV1.gitRemoteURLUTF8Bytes, canonicalPublicTapRemoteV1(remote), tap["connectionTrust"] as? String == tapConnectionTrustV1,
        tap["credentialHandoff"] as? String == tapCredentialHandoffV1
    else { throw TapOperationProtocolError.invalidProtocol }
    if let creator = object["creator"] as? [String: Any] {
        switch creator["kind"] as? String {
        case "console-user": guard Set(creator.keys) == Set(["kind", "userId"]), isTapUUIDV1(creator["userId"] as? String) else { throw TapOperationProtocolError.invalidProtocol }
        case "device-self-service":
            guard Set(creator.keys) == Set(["kind", "deviceId", "localUser"]), isTapUUIDV1(creator["deviceId"] as? String), let local = creator["localUser"] as? [String: Any],
                Set(local.keys) == Set(["kind", "uid", "auditSessionId"]), local["kind"] as? String == "local-macos-user", tapIntegerV1(local["uid"]) != nil,
                tapIntegerV1(local["auditSessionId"]) != nil
            else { throw TapOperationProtocolError.invalidProtocol }
        default: throw TapOperationProtocolError.invalidProtocol
        }
    }
    if let binding = object["targetBinding"] as? [String: Any] {
        guard Set(binding.keys) == Set(["endpointId", "deviceKeyId", "deviceKeyFingerprint", "authorityVersion"]), isTapUUIDV1(binding["endpointId"] as? String),
            isTapUUIDV1(binding["deviceKeyId"] as? String), isTapDigestV1(binding["deviceKeyFingerprint"] as? String), tapIntegerV1(binding["authorityVersion"]) != nil
        else { throw TapOperationProtocolError.invalidProtocol }
    }
    if let policy = object["policyIdentity"] as? [String: Any] {
        guard Set(policy.keys) == Set(["effectiveRevision", "authenticatedEnvelopeDigest"]), tapIntegerV1(policy["effectiveRevision"]) != nil,
            isTapDigestV1(policy["authenticatedEnvelopeDigest"] as? String)
        else { throw TapOperationProtocolError.invalidProtocol }
    }
}

private func validateTapOfferDraftV1(_ draft: TapOperationOfferDraftV1) throws {
    guard isTapUUIDV1(draft.operationId), isTapUUIDV1(draft.deliveryAttemptId), isTapDigestV1(draft.requestDigest), isTapUUIDV1(draft.targetBinding.endpointId),
        isTapUUIDV1(draft.targetBinding.deviceKeyId), isTapDigestV1(draft.targetBinding.deviceKeyFingerprint), draft.targetBinding.authorityVersion <= CommandLimitsV1.maximumSafeInteger,
        isTapDigestV1(draft.policyIdentity.authenticatedEnvelopeDigest), draft.policyIdentity.effectiveRevision <= CommandLimitsV1.maximumSafeInteger,
        draft.offeredAt <= CommandLimitsV1.maximumSafeInteger, draft.leaseExpiresAt <= CommandLimitsV1.maximumSafeInteger, draft.leaseExpiresAt > draft.offeredAt,
        draft.leaseExpiresAt - draft.offeredAt <= OperationTransportLimitsV1.offerLeaseSeconds
    else { throw TapOperationProtocolError.invalidProtocol }
    try validateTapNestedV1(["tap": try jsonObjectV1(draft.tap)])
}

/// Shared with the managed tap trust codec, which applies the same remote rule.
func canonicalPublicTapRemoteV1(_ value: String) -> Bool {
    guard value.utf8.allSatisfy({ $0 < 0x80 }), value.hasPrefix("https://"), let slash = value.dropFirst(8).firstIndex(of: "/") else { return false }
    let authority = value[value.index(value.startIndex, offsetBy: 8)..<slash]
    let labels = authority.split(separator: ".", omittingEmptySubsequences: false)
    guard !authority.contains("@"), !authority.contains(":"), authority == authority.lowercased(), !authority.hasSuffix("."), authority != "localhost", !authority.hasSuffix(".local"),
        labels.count >= 2, !fullyMatches(String(authority), "^[0-9]+(?:\\.[0-9]+){3}$")
    else { return false }
    for label in labels where !fullyMatches(String(label), "^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$") { return false }
    guard let components = URLComponents(string: value), components.scheme == "https", components.user == nil, components.password == nil, components.port == nil, components.query == nil,
        components.fragment == nil, components.string == value
    else { return false }
    let path = components.percentEncodedPath
    guard path.hasPrefix("/"), path != "/", !path.hasSuffix("/"), !path.contains("\\"), !path.contains("%") else { return false }
    return path.dropFirst().split(separator: "/", omittingEmptySubsequences: false).allSatisfy { !$0.isEmpty && $0 != "." && $0 != ".." }
}

private func isTapUUIDV1(_ value: String?) -> Bool { value.map { fullyMatches($0, "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$") } ?? false }
private func isTapDigestV1(_ value: String?) -> Bool {
    guard let value else { return false }
    return (try? DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(value, expectedByteCount: Int(CommandLimitsV1.digestBytes))) != nil
}
private func tapIntegerV1(_ value: Any?) -> UInt64? {
    guard let number = value as? NSNumber, number.doubleValue >= 0, number.doubleValue.rounded(.towardZero) == number.doubleValue,
        number.doubleValue <= Double(CommandLimitsV1.maximumSafeInteger)
    else { return nil }
    return number.uint64Value
}
private func jsonObjectV1<T: Encodable>(_ value: T) throws -> Any { try JSONSerialization.jsonObject(with: JSONEncoder().encode(value)) }
private func frameTapOperationV1(_ values: [Data]) throws -> Data {
    var result = Data()
    for value in values {
        var length = UInt64(value.count)
        var prefix = Data(repeating: 0, count: Int(CommandLimitsV1.frameLengthBytes))
        for index in prefix.indices.reversed() {
            prefix[index] = UInt8(truncatingIfNeeded: length)
            length >>= 8
        }
        guard length == 0 else { throw TapOperationProtocolError.invalidProtocol }
        result.append(prefix)
        result.append(value)
    }
    return result
}
