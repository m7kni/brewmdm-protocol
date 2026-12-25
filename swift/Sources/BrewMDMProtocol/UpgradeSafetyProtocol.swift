import Foundation

public enum UpgradeSafetyProtocolError: Error, Equatable, Sendable { case invalidRecord }

public enum UpgradeSafetyProtocolV1 {
    private static let statusFields: Set<String> = [
        "schemaId", "protocolVersion", "deferralId", "sequence", "previousStatusDigest", "instanceId", "deviceId", "operationId", "deliveryAttemptId", "offerDigest", "policyIdentity",
        "package", "targetVersion", "upgradeRequirementId", "deadlineAt", "deadlineDisposition", "state", "deferralCount", "observedBlockingProcesses", "observedBlockingProcessCount",
        "observedAt", "nextEvaluationAt", "notificationGraceStartedAt", "operationStartReceiptAcceptedAt", "statusDigest",
    ]
    private static let receiptFields: Set<String> = ["schemaId", "protocolVersion", "deferralId", "sequence", "statusDigest", "acceptedState", "acceptedAt", "receiptDigest"]
    private static let uuid = try! NSRegularExpression(pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
    private static let digest = try! NSRegularExpression(pattern: "^[A-Za-z0-9_-]{43}$")
    private static let identity = try! NSRegularExpression(pattern: "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$")
    private static let blocker = try! NSRegularExpression(pattern: "^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$")

    public static func decodeStatus(_ data: Data) throws -> UpgradeSafetyStatusV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(UpgradeSafetyLimitsV1.statusIngressBytes), maximumNestingDepth: Int(UpgradeSafetyLimitsV1.nestingDepth),
                maximumNodes: Int(UpgradeSafetyLimitsV1.aggregateJsonNodes),
                canonicalUnsignedIntegerMemberNames: Set(["protocolVersion", "sequence", "effectiveRevision", "deferralCount", "observedAt"].map { Data($0.utf8) }))
            guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any], Set(root.keys) == statusFields,
                exact(root["policyIdentity"], ["effectiveRevision", "authenticatedEnvelopeDigest"]), exact(root["package"], ["kind", "identity"])
            else { throw UpgradeSafetyProtocolError.invalidRecord }
            if let values = root["observedBlockingProcesses"] as? [Any] { guard values.allSatisfy({ exact($0, ["kind", "value"]) }) else { throw UpgradeSafetyProtocolError.invalidRecord } }
            let value = try JSONDecoder().decode(UpgradeSafetyStatusV1.self, from: data)
            guard valid(value) else { throw UpgradeSafetyProtocolError.invalidRecord }
            return value
        } catch { throw UpgradeSafetyProtocolError.invalidRecord }
    }

    public static func decodeReceipt(_ data: Data) throws -> UpgradeSafetyReceiptV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(UpgradeSafetyLimitsV1.receiptIngressBytes), maximumNestingDepth: Int(UpgradeSafetyLimitsV1.nestingDepth),
                maximumNodes: Int(UpgradeSafetyLimitsV1.aggregateJsonNodes), canonicalUnsignedIntegerMemberNames: Set(["protocolVersion", "sequence", "acceptedAt"].map { Data($0.utf8) }))
            guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any], Set(root.keys) == receiptFields else { throw UpgradeSafetyProtocolError.invalidRecord }
            let value = try JSONDecoder().decode(UpgradeSafetyReceiptV1.self, from: data)
            guard valid(value) else { throw UpgradeSafetyProtocolError.invalidRecord }
            return value
        } catch { throw UpgradeSafetyProtocolError.invalidRecord }
    }

    public static func validTransition(from: UpgradeSafetyStateV1, to: UpgradeSafetyStateV1) -> Bool { upgradeSafetyTransitionsV1[from]?.contains(to) == true }

    public static func valid(_ value: UpgradeSafetyStatusV1) -> Bool {
        guard value.schemaId == "urn:brewmdm:protocol:upgrade-safety-status:v1", value.protocolVersion == UpgradeSafetyLimitsV1.protocolVersion, matches(value.deferralId, uuid),
            value.sequence <= UpgradeSafetyLimitsV1.maximumStatusSequence, matches(value.instanceId, uuid), matches(value.deviceId, uuid), matches(value.operationId, uuid),
            matches(value.deliveryAttemptId, uuid), validDigest(value.offerDigest), value.policyIdentity.effectiveRevision <= UpgradeSafetyLimitsV1.maximumSafeInteger,
            validDigest(value.policyIdentity.authenticatedEnvelopeDigest), ["formula", "cask"].contains(value.package.kind.rawValue), value.package.identity.utf8.count <= 229,
            matches(value.package.identity, identity), !value.targetVersion.isEmpty, value.targetVersion.utf8.count <= 8192, matches(value.upgradeRequirementId, uuid),
            value.deadlineAt.map({ $0 <= UpgradeSafetyLimitsV1.maximumUnixSeconds }) ?? true, value.deferralCount <= UpgradeSafetyLimitsV1.maximumDeferralCount,
            value.observedAt <= UpgradeSafetyLimitsV1.maximumUnixSeconds, validUnix(value.nextEvaluationAt), validUnix(value.notificationGraceStartedAt),
            validUnix(value.operationStartReceiptAcceptedAt), validDigest(value.statusDigest)
        else { return false }
        if value.sequence == 0 {
            guard value.previousStatusDigest == nil, value.state == .evaluating else { return false }
        } else {
            guard value.previousStatusDigest.map(validDigest) == true else { return false }
        }
        if value.deadlineAt == nil {
            guard value.deadlineDisposition == .notReached, value.state != .deadlineForced, value.state != .deadlineBlockedDetectionUnavailable else { return false }
        }
        let noObservation: Set<UpgradeSafetyStateV1> = [
            .evaluating, .detectionUnavailable, .deadlineBlockedDetectionUnavailable, .supersededPolicyChanged, .cancelledRequirementRemoved, .supersededOperationInvalidated,
        ]
        if noObservation.contains(value.state) {
            guard value.observedBlockingProcesses == nil, value.observedBlockingProcessCount == nil else { return false }
        } else {
            guard validObserved(value.observedBlockingProcesses, count: value.observedBlockingProcessCount) else { return false }
        }
        if value.state == .deferredBlockingProcess || value.state == .notificationGrace { guard !(value.observedBlockingProcesses?.isEmpty ?? true) else { return false } }
        let needsNext: Set<UpgradeSafetyStateV1> = [.deferredBlockingProcess, .notificationGrace, .detectionUnavailable, .deadlineBlockedDetectionUnavailable]
        if needsNext.contains(value.state) { guard let next = value.nextEvaluationAt, next > value.observedAt else { return false } } else if value.nextEvaluationAt != nil { return false }
        if value.state == .notificationGrace {
            guard let start = value.notificationGraceStartedAt, start == value.observedAt, value.nextEvaluationAt == start + UpgradeSafetyPolicyLimitsV2.notifyThenProceedGraceSeconds else {
                return false
            }
        }
        if value.state == .deferredBlockingProcess && value.notificationGraceStartedAt != nil || value.state == .deadlineForced && value.deadlineDisposition != .forced
            || value.state == .deadlineBlockedDetectionUnavailable && value.deadlineDisposition == .notReached
        {
            return false
        }
        guard (value.state == .started) == (value.operationStartReceiptAcceptedAt != nil), let expected = try? statusDigest(value).digest, expected == value.statusDigest else {
            return false
        }
        return true
    }

    public static func valid(_ value: UpgradeSafetyReceiptV1) -> Bool {
        guard value.schemaId == "urn:brewmdm:protocol:upgrade-safety-receipt:v1", value.protocolVersion == UpgradeSafetyLimitsV1.protocolVersion, matches(value.deferralId, uuid),
            value.sequence <= UpgradeSafetyLimitsV1.maximumStatusSequence, validDigest(value.statusDigest), UpgradeSafetyStateV1.allCases.contains(value.acceptedState),
            value.acceptedAt <= UpgradeSafetyLimitsV1.maximumUnixSeconds, validDigest(value.receiptDigest), let expected = try? receiptDigest(value).digest
        else { return false }
        return expected == value.receiptDigest
    }

    public static func statusDigest(_ value: UpgradeSafetyStatusV1) throws -> (preimage: Data, digest: String) {
        let null = NSNull()
        let processes: Any = value.observedBlockingProcesses?.map { ["kind": $0.kind, "value": $0.value] } ?? null
        let object: [String: Any] = [
            "schemaId": value.schemaId, "protocolVersion": value.protocolVersion, "deferralId": value.deferralId, "sequence": value.sequence,
            "previousStatusDigest": value.previousStatusDigest ?? null, "instanceId": value.instanceId, "deviceId": value.deviceId, "operationId": value.operationId,
            "deliveryAttemptId": value.deliveryAttemptId, "offerDigest": value.offerDigest,
            "policyIdentity": ["effectiveRevision": value.policyIdentity.effectiveRevision, "authenticatedEnvelopeDigest": value.policyIdentity.authenticatedEnvelopeDigest],
            "package": ["kind": value.package.kind.rawValue, "identity": value.package.identity], "targetVersion": value.targetVersion, "upgradeRequirementId": value.upgradeRequirementId,
            "deadlineAt": value.deadlineAt ?? null, "deadlineDisposition": value.deadlineDisposition.rawValue, "state": value.state.rawValue, "deferralCount": value.deferralCount,
            "observedBlockingProcesses": processes, "observedBlockingProcessCount": value.observedBlockingProcessCount ?? null, "observedAt": value.observedAt,
            "nextEvaluationAt": value.nextEvaluationAt ?? null, "notificationGraceStartedAt": value.notificationGraceStartedAt ?? null,
            "operationStartReceiptAcceptedAt": value.operationStartReceiptAcceptedAt ?? null,
        ]
        return try dictionaryDigest(object)
    }
    public static func receiptDigest(_ value: UpgradeSafetyReceiptV1) throws -> (preimage: Data, digest: String) { try recordDigest(value, omitting: "receiptDigest") }

    private static func recordDigest<T: Encodable>(_ value: T, omitting field: String) throws -> (Data, String) {
        let encoded = try JSONEncoder().encode(value)
        guard var object = try JSONSerialization.jsonObject(with: encoded) as? [String: Any] else { throw UpgradeSafetyProtocolError.invalidRecord }
        object.removeValue(forKey: field)
        return try dictionaryDigest(object)
    }
    private static func dictionaryDigest(_ object: [String: Any]) throws -> (Data, String) {
        let preimage = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
        return (preimage, Base64URL.encode(SHA256.hash(preimage)))
    }
    private static func exact(_ value: Any?, _ keys: Set<String>) -> Bool {
        guard let object = value as? [String: Any] else { return false }
        return Set(object.keys) == keys
    }
    private static func matches(_ value: String, _ expression: NSRegularExpression) -> Bool {
        expression.firstMatch(in: value, range: NSRange(value.startIndex..., in: value))?.range == NSRange(value.startIndex..., in: value)
    }
    private static func validDigest(_ value: String) -> Bool {
        matches(value, digest)
            && Data(base64Encoded: value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + "=")?.count == Int(UpgradeSafetyLimitsV1.digestBytes)
    }
    private static func validUnix(_ value: UInt64?) -> Bool { value.map({ $0 <= UpgradeSafetyLimitsV1.maximumUnixSeconds }) ?? true }
    private static func validObserved(_ values: [UpgradeSafetyObservedBlockingProcessV1]?, count: UInt64?) -> Bool {
        guard let values, let count, UInt64(values.count) == count, count <= 32 else { return false }
        var previous = ""
        for value in values {
            guard value.kind == "bundle-identifier", !value.value.isEmpty, value.value.utf8.count <= 255, matches(value.value, blocker), value.value > previous else { return false }
            previous = value.value
        }
        return true
    }
}
