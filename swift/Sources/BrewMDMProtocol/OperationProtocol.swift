import Foundation

public let operationDomainV1 = "brewmdm.operation"

public struct PolicyIdentityV1: Codable, Equatable, Sendable {
    public let effectiveRevision: UInt64
    public let authenticatedEnvelopeDigest: String
    public init(effectiveRevision: UInt64, authenticatedEnvelopeDigest: String) {
        self.effectiveRevision = effectiveRevision
        self.authenticatedEnvelopeDigest = authenticatedEnvelopeDigest
    }
}
public struct TargetBindingV1: Codable, Equatable, Sendable {
    public let endpointId: String
    public let deviceKeyId: String
    public let deviceKeyFingerprint: String
    public let authorityVersion: UInt64
    public init(endpointId: String, deviceKeyId: String, deviceKeyFingerprint: String, authorityVersion: UInt64) {
        self.endpointId = endpointId
        self.deviceKeyId = deviceKeyId
        self.deviceKeyFingerprint = deviceKeyFingerprint
        self.authorityVersion = authorityVersion
    }
}
public struct OperationTargetSnapshotEntryV1: Codable, Equatable, Sendable {
    public let targetBinding: TargetBindingV1
    public let policyIdentity: PolicyIdentityV1
    public init(targetBinding: TargetBindingV1, policyIdentity: PolicyIdentityV1) {
        self.targetBinding = targetBinding
        self.policyIdentity = policyIdentity
    }
}
public struct OperationTargetSnapshotV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let targets: [OperationTargetSnapshotEntryV1]
    public init(targets: [OperationTargetSnapshotEntryV1]) {
        schemaId = OperationSchemaIDsV1.operation_target_snapshot
        protocolVersion = 1
        self.targets = targets
    }
}
public enum OperationRequestCreatorV1: Codable, Equatable, Sendable {
    case consoleUser(userId: String)
    case deviceSelfService(deviceId: String, localUser: CatalogueLocalMacOSUserV1)

    private enum CodingKeys: String, CodingKey { case kind, userId, deviceId, localUser }

    public init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        switch try values.decode(String.self, forKey: .kind) {
        case "console-user":
            self = .consoleUser(userId: try values.decode(String.self, forKey: .userId))
        case "device-self-service":
            self = .deviceSelfService(
                deviceId: try values.decode(String.self, forKey: .deviceId),
                localUser: try values.decode(CatalogueLocalMacOSUserV1.self, forKey: .localUser)
            )
        default:
            throw OperationProtocolError.invalidProtocol
        }
    }

    public func encode(to encoder: Encoder) throws {
        var values = encoder.container(keyedBy: CodingKeys.self)
        switch self {
        case .consoleUser(let userId):
            try values.encode("console-user", forKey: .kind)
            try values.encode(userId, forKey: .userId)
        case .deviceSelfService(let deviceId, let localUser):
            try values.encode("device-self-service", forKey: .kind)
            try values.encode(deviceId, forKey: .deviceId)
            try values.encode(localUser, forKey: .localUser)
        }
    }
}
/// The operator's explicit answer to Homebrew's --greedy question. Homebrew
/// skips a cask whose application updates itself unless --greedy is given, and
/// nothing in this contract distinguishes a cask with real versioning from one
/// that updates itself. Both behaviours are legitimate fleet policy, so the
/// choice is carried rather than guessed, and there is deliberately no default.
public enum HomebrewCaskUpgradePolicyV1: String, Codable, Sendable {
    case skipSelfUpdating = "skip-self-updating"
    case includeSelfUpdating = "include-self-updating"
}
public func isCaskUpgradeV1(_ operation: HomebrewPolicyOperationV1, _ target: HomebrewPackageReferenceV1) -> Bool { target.kind == .cask && operation == .upgrade }
public struct OperationRequestV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let operation: HomebrewPolicyOperationV1
    public let target: HomebrewPackageReferenceV1
    public let caskUpgradePolicy: HomebrewCaskUpgradePolicyV1?
    public let targetSnapshotDigest: String
    public let creator: OperationRequestCreatorV1
    public let createdAt: UInt64
    public init(
        operationId: String, operation: HomebrewPolicyOperationV1, target: HomebrewPackageReferenceV1, caskUpgradePolicy: HomebrewCaskUpgradePolicyV1? = nil, targetSnapshotDigest: String,
        creator: OperationRequestCreatorV1, createdAt: UInt64
    ) {
        schemaId = OperationSchemaIDsV1.operation_request
        protocolVersion = 1
        self.operationId = operationId
        self.operation = operation
        self.target = target
        self.caskUpgradePolicy = caskUpgradePolicy
        self.targetSnapshotDigest = targetSnapshotDigest
        self.creator = creator
        self.createdAt = createdAt
    }
}
public struct CommandRequestV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let subcommand: String
    public let mutating: Bool
    public let target: HomebrewPackageReferenceV1?
    public let flags: [String]
    public let targetSnapshotDigest: String
    public let creator: OperationRequestCreatorV1
    public let createdAt: UInt64
    public init(
        operationId: String, subcommand: String, mutating: Bool, target: HomebrewPackageReferenceV1?, flags: [String], targetSnapshotDigest: String, creator: OperationRequestCreatorV1,
        createdAt: UInt64
    ) {
        schemaId = OperationSchemaIDsV1.command_request
        protocolVersion = 1
        self.operationId = operationId
        self.subcommand = subcommand
        self.mutating = mutating
        self.target = target
        self.flags = flags
        self.targetSnapshotDigest = targetSnapshotDigest
        self.creator = creator
        self.createdAt = createdAt
    }
    enum CodingKeys: String, CodingKey { case schemaId, protocolVersion, operationId, subcommand, mutating, target, flags, targetSnapshotDigest, creator, createdAt }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaId, forKey: .schemaId)
        try c.encode(protocolVersion, forKey: .protocolVersion)
        try c.encode(operationId, forKey: .operationId)
        try c.encode(subcommand, forKey: .subcommand)
        try c.encode(mutating, forKey: .mutating)
        if let target { try c.encode(target, forKey: .target) } else { try c.encodeNil(forKey: .target) }
        try c.encode(flags, forKey: .flags)
        try c.encode(targetSnapshotDigest, forKey: .targetSnapshotDigest)
        try c.encode(creator, forKey: .creator)
        try c.encode(createdAt, forKey: .createdAt)
    }
}
public struct OperationOfferDraftV1: Equatable, Sendable {
    public let operationId: String
    public let deliveryAttemptId: String
    public let requestDigest: String
    public let targetBinding: TargetBindingV1
    public let operation: HomebrewPolicyOperationV1
    public let target: HomebrewPackageReferenceV1
    public let caskUpgradePolicy: HomebrewCaskUpgradePolicyV1?
    public let policyIdentity: PolicyIdentityV1
    public let offeredAt: UInt64
    public let leaseExpiresAt: UInt64
    public init(
        operationId: String, deliveryAttemptId: String, requestDigest: String, targetBinding: TargetBindingV1, operation: HomebrewPolicyOperationV1, target: HomebrewPackageReferenceV1,
        caskUpgradePolicy: HomebrewCaskUpgradePolicyV1? = nil, policyIdentity: PolicyIdentityV1, offeredAt: UInt64, leaseExpiresAt: UInt64
    ) {
        self.operationId = operationId
        self.deliveryAttemptId = deliveryAttemptId
        self.requestDigest = requestDigest
        self.targetBinding = targetBinding
        self.operation = operation
        self.target = target
        self.caskUpgradePolicy = caskUpgradePolicy
        self.policyIdentity = policyIdentity
        self.offeredAt = offeredAt
        self.leaseExpiresAt = leaseExpiresAt
    }
}
public struct OperationOfferV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let requestDigest: String
    public let targetBinding: TargetBindingV1
    public let operation: HomebrewPolicyOperationV1
    public let target: HomebrewPackageReferenceV1
    public let caskUpgradePolicy: HomebrewCaskUpgradePolicyV1?
    public let policyIdentity: PolicyIdentityV1
    public let offeredAt: UInt64
    public let leaseExpiresAt: UInt64
    public let offerDigest: String
    fileprivate init(draft: OperationOfferDraftV1, offerDigest: String) {
        schemaId = OperationSchemaIDsV1.operation_offer
        protocolVersion = 1
        operationId = draft.operationId
        deliveryAttemptId = draft.deliveryAttemptId
        requestDigest = draft.requestDigest
        targetBinding = draft.targetBinding
        operation = draft.operation
        target = draft.target
        caskUpgradePolicy = draft.caskUpgradePolicy
        policyIdentity = draft.policyIdentity
        offeredAt = draft.offeredAt
        leaseExpiresAt = draft.leaseExpiresAt
        self.offerDigest = offerDigest
    }
}
public struct CommandOfferV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let requestDigest: String
    public let targetBinding: TargetBindingV1
    public let subcommand: String
    public let mutating: Bool
    public let target: HomebrewPackageReferenceV1?
    public let flags: [String]
    public let policyIdentity: PolicyIdentityV1
    public let offeredAt: UInt64
    public let leaseExpiresAt: UInt64
    public let offerDigest: String
    public init(
        operationId: String, deliveryAttemptId: String, requestDigest: String, targetBinding: TargetBindingV1, subcommand: String, mutating: Bool, target: HomebrewPackageReferenceV1?,
        flags: [String], policyIdentity: PolicyIdentityV1, offeredAt: UInt64, leaseExpiresAt: UInt64, offerDigest: String
    ) {
        schemaId = OperationSchemaIDsV1.command_offer
        protocolVersion = 1
        self.operationId = operationId
        self.deliveryAttemptId = deliveryAttemptId
        self.requestDigest = requestDigest
        self.targetBinding = targetBinding
        self.subcommand = subcommand
        self.mutating = mutating
        self.target = target
        self.flags = flags
        self.policyIdentity = policyIdentity
        self.offeredAt = offeredAt
        self.leaseExpiresAt = leaseExpiresAt
        self.offerDigest = offerDigest
    }
    enum CodingKeys: String, CodingKey {
        case schemaId, protocolVersion, operationId, deliveryAttemptId, requestDigest, targetBinding, subcommand, mutating, target, flags, policyIdentity, offeredAt, leaseExpiresAt,
            offerDigest
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaId, forKey: .schemaId)
        try c.encode(protocolVersion, forKey: .protocolVersion)
        try c.encode(operationId, forKey: .operationId)
        try c.encode(deliveryAttemptId, forKey: .deliveryAttemptId)
        try c.encode(requestDigest, forKey: .requestDigest)
        try c.encode(targetBinding, forKey: .targetBinding)
        try c.encode(subcommand, forKey: .subcommand)
        try c.encode(mutating, forKey: .mutating)
        if let target { try c.encode(target, forKey: .target) } else { try c.encodeNil(forKey: .target) }
        try c.encode(flags, forKey: .flags)
        try c.encode(policyIdentity, forKey: .policyIdentity)
        try c.encode(offeredAt, forKey: .offeredAt)
        try c.encode(leaseExpiresAt, forKey: .leaseExpiresAt)
        try c.encode(offerDigest, forKey: .offerDigest)
    }
}
public struct CommandOfferDraftV1: Equatable, Sendable {
    public let operationId: String
    public let deliveryAttemptId: String
    public let requestDigest: String
    public let targetBinding: TargetBindingV1
    public let subcommand: String
    public let mutating: Bool
    public let target: HomebrewPackageReferenceV1?
    public let flags: [String]
    public let policyIdentity: PolicyIdentityV1
    public let offeredAt: UInt64
    public let leaseExpiresAt: UInt64
    public init(
        operationId: String, deliveryAttemptId: String, requestDigest: String, targetBinding: TargetBindingV1, subcommand: String, mutating: Bool, target: HomebrewPackageReferenceV1?,
        flags: [String], policyIdentity: PolicyIdentityV1, offeredAt: UInt64, leaseExpiresAt: UInt64
    ) {
        self.operationId = operationId
        self.deliveryAttemptId = deliveryAttemptId
        self.requestDigest = requestDigest
        self.targetBinding = targetBinding
        self.subcommand = subcommand
        self.mutating = mutating
        self.target = target
        self.flags = flags
        self.policyIdentity = policyIdentity
        self.offeredAt = offeredAt
        self.leaseExpiresAt = leaseExpiresAt
    }
}
public struct OperationAcknowledgementRequestV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let journalDigest: String
    public let acknowledgedAt: UInt64
    public init(operationId: String, deliveryAttemptId: String, offerDigest: String, journalDigest: String, acknowledgedAt: UInt64) {
        schemaId = OperationSchemaIDsV1.operation_acknowledgement_request
        protocolVersion = 1
        self.operationId = operationId
        self.deliveryAttemptId = deliveryAttemptId
        self.offerDigest = offerDigest
        self.journalDigest = journalDigest
        self.acknowledgedAt = acknowledgedAt
    }
}
public struct OperationAcknowledgementReceiptV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let journalDigest: String
    public let state: String
    public let acceptedAt: UInt64
}
public struct OperationStartRequestV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let journalDigest: String
    public let policyIdentity: PolicyIdentityV1
    public let preStateDigest: String
    public let requestedAt: UInt64
    public init(operationId: String, deliveryAttemptId: String, offerDigest: String, journalDigest: String, policyIdentity: PolicyIdentityV1, preStateDigest: String, requestedAt: UInt64) {
        schemaId = OperationSchemaIDsV1.operation_start_request
        protocolVersion = 1
        self.operationId = operationId
        self.deliveryAttemptId = deliveryAttemptId
        self.offerDigest = offerDigest
        self.journalDigest = journalDigest
        self.policyIdentity = policyIdentity
        self.preStateDigest = preStateDigest
        self.requestedAt = requestedAt
    }
}
public struct OperationStartReceiptV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let state: String
    public let policyIdentity: PolicyIdentityV1
    public let acceptedAt: UInt64
}
public struct OperationOutputChunkV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let ordinal: UInt64
    public let payloadDigest: String
    public let payload: String
    public init(operationId: String, deliveryAttemptId: String, offerDigest: String, ordinal: UInt64, payloadDigest: String, payload: String) {
        schemaId = OperationSchemaIDsV1.operation_output_chunk
        protocolVersion = 1
        self.operationId = operationId
        self.deliveryAttemptId = deliveryAttemptId
        self.offerDigest = offerDigest
        self.ordinal = ordinal
        self.payloadDigest = payloadDigest
        self.payload = payload
    }
}
public struct OperationOutputChunkReceiptV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let ordinal: UInt64
    public let payloadDigest: String
    public let acceptedAt: UInt64
}
public struct OperationOutputManifestV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let disposition: String
    public let chunkDigests: [String]
    public let aggregateDigest: String
    public let redactedBytes: UInt64
    public let truncated: Bool
    public init(disposition: String, chunkDigests: [String], aggregateDigest: String, redactedBytes: UInt64, truncated: Bool) {
        schemaId = OperationSchemaIDsV1.operation_output_manifest
        protocolVersion = 1
        self.disposition = disposition
        self.chunkDigests = chunkDigests
        self.aggregateDigest = aggregateDigest
        self.redactedBytes = redactedBytes
        self.truncated = truncated
    }
}
public struct OperationOutputSummaryV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let stdoutCategories: [String]
    public let stderrCategories: [String]
    public let termination: String
    public init(stdoutCategories: [String], stderrCategories: [String], termination: String) {
        schemaId = OperationSchemaIDsV1.operation_output_summary
        protocolVersion = 1
        self.stdoutCategories = stdoutCategories
        self.stderrCategories = stderrCategories
        self.termination = termination
    }
}
public struct CommandResultV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let journalDigest: String
    public let exitStatus: UInt64
    public let outputManifest: OperationOutputManifestV1
    public let completedAt: UInt64
    public init(
        operationId: String, deliveryAttemptId: String, offerDigest: String, journalDigest: String, exitStatus: UInt64, outputManifest: OperationOutputManifestV1, completedAt: UInt64
    ) {
        schemaId = OperationSchemaIDsV1.command_result
        protocolVersion = CommandLimitsV1.protocolVersion
        self.operationId = operationId
        self.deliveryAttemptId = deliveryAttemptId
        self.offerDigest = offerDigest
        self.journalDigest = journalDigest
        self.exitStatus = exitStatus
        self.outputManifest = outputManifest
        self.completedAt = completedAt
    }
}
public struct CommandResultReceiptV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let outputManifestDigest: String
    public let targetState: String
    public let acceptedAt: UInt64
}
public struct OperationResultV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let journalDigest: String
    public let postStateDigest: String?
    public let containmentReportDigest: String
    public let outputManifest: OperationOutputManifestV1
    public let completedAt: UInt64
    public init(
        operationId: String, deliveryAttemptId: String, offerDigest: String, journalDigest: String, postStateDigest: String?, containmentReportDigest: String,
        outputManifest: OperationOutputManifestV1, completedAt: UInt64
    ) {
        schemaId = OperationSchemaIDsV1.operation_result
        protocolVersion = 1
        self.operationId = operationId
        self.deliveryAttemptId = deliveryAttemptId
        self.offerDigest = offerDigest
        self.journalDigest = journalDigest
        self.postStateDigest = postStateDigest
        self.containmentReportDigest = containmentReportDigest
        self.outputManifest = outputManifest
        self.completedAt = completedAt
    }
    enum CodingKeys: String, CodingKey {
        case schemaId, protocolVersion, operationId, deliveryAttemptId, offerDigest, journalDigest, postStateDigest, containmentReportDigest, outputManifest, completedAt
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaId, forKey: .schemaId)
        try c.encode(protocolVersion, forKey: .protocolVersion)
        try c.encode(operationId, forKey: .operationId)
        try c.encode(deliveryAttemptId, forKey: .deliveryAttemptId)
        try c.encode(offerDigest, forKey: .offerDigest)
        try c.encode(journalDigest, forKey: .journalDigest)
        if let postStateDigest { try c.encode(postStateDigest, forKey: .postStateDigest) } else { try c.encodeNil(forKey: .postStateDigest) }
        try c.encode(containmentReportDigest, forKey: .containmentReportDigest)
        try c.encode(outputManifest, forKey: .outputManifest)
        try c.encode(completedAt, forKey: .completedAt)
    }
}
public struct OperationResultReceiptV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let containmentReportDigest: String
    public let outputManifestDigest: String
    public let targetState: String
    public let acceptedAt: UInt64
}
public struct OperationFailureRequestV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let journalDigest: String
    public let stage: String
    public let failureReason: String
    public let failedAt: UInt64
}
public struct OperationFailureReceiptV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let journalDigest: String
    public let stage: String
    public let failureReason: String
    public let targetState: String
    public let acceptedAt: UInt64
}
public struct OperationJournalRecordV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt64
    public let operationId: String
    public let deliveryAttemptId: String
    public let offerDigest: String
    public let targetBinding: TargetBindingV1
    public let phase: String
    public let policyIdentity: PolicyIdentityV1
    public let preStateDigest: String?
    public let startReceiptDigest: String?
    public let containmentReportDigest: String?
    public let resultDigest: String?
    public let terminalDisposition: String?
    public let failureReason: String?
    public let outputCaptureStarted: Bool
    public let nextOutputOrdinal: UInt64
    public let updatedAt: UInt64
    enum CodingKeys: String, CodingKey {
        case schemaId, protocolVersion, operationId, deliveryAttemptId, offerDigest, targetBinding, phase, policyIdentity, preStateDigest, startReceiptDigest, containmentReportDigest,
            resultDigest, terminalDisposition, failureReason, outputCaptureStarted, nextOutputOrdinal, updatedAt
    }
    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaId, forKey: .schemaId)
        try c.encode(protocolVersion, forKey: .protocolVersion)
        try c.encode(operationId, forKey: .operationId)
        try c.encode(deliveryAttemptId, forKey: .deliveryAttemptId)
        try c.encode(offerDigest, forKey: .offerDigest)
        try c.encode(targetBinding, forKey: .targetBinding)
        try c.encode(phase, forKey: .phase)
        try c.encode(policyIdentity, forKey: .policyIdentity)
        for (key, value) in [
            (CodingKeys.preStateDigest, preStateDigest), (.startReceiptDigest, startReceiptDigest), (.containmentReportDigest, containmentReportDigest), (.resultDigest, resultDigest),
            (.terminalDisposition, terminalDisposition), (.failureReason, failureReason),
        ] { if let value { try c.encode(value, forKey: key) } else { try c.encodeNil(forKey: key) } }
        try c.encode(outputCaptureStarted, forKey: .outputCaptureStarted)
        try c.encode(nextOutputOrdinal, forKey: .nextOutputOrdinal)
        try c.encode(updatedAt, forKey: .updatedAt)
    }
}
public enum OperationMessageV1: Sendable {
    case targetSnapshot(OperationTargetSnapshotV1)
    case request(OperationRequestV1)
    case commandRequest(CommandRequestV1)
    case offer(OperationOfferV1)
    case commandOffer(CommandOfferV1)
    case acknowledgementRequest(OperationAcknowledgementRequestV1)
    case acknowledgementReceipt(OperationAcknowledgementReceiptV1)
    case startRequest(OperationStartRequestV1)
    case startReceipt(OperationStartReceiptV1)
    case outputChunk(OperationOutputChunkV1)
    case outputChunkReceipt(OperationOutputChunkReceiptV1)
    case outputManifest(OperationOutputManifestV1)
    case outputSummary(OperationOutputSummaryV1)
    case commandResult(CommandResultV1)
    case commandResultReceipt(CommandResultReceiptV1)
    case result(OperationResultV1)
    case resultReceipt(OperationResultReceiptV1)
    case failureRequest(OperationFailureRequestV1)
    case failureReceipt(OperationFailureReceiptV1)
    case journalRecord(OperationJournalRecordV1)
    fileprivate var schemaId: String {
        switch self {
        case .targetSnapshot: return OperationSchemaIDsV1.operation_target_snapshot
        case .request: return OperationSchemaIDsV1.operation_request
        case .commandRequest: return OperationSchemaIDsV1.command_request
        case .offer: return OperationSchemaIDsV1.operation_offer
        case .commandOffer: return OperationSchemaIDsV1.command_offer
        case .acknowledgementRequest: return OperationSchemaIDsV1.operation_acknowledgement_request
        case .acknowledgementReceipt: return OperationSchemaIDsV1.operation_acknowledgement_receipt
        case .startRequest: return OperationSchemaIDsV1.operation_start_request
        case .startReceipt: return OperationSchemaIDsV1.operation_start_receipt
        case .outputChunk: return OperationSchemaIDsV1.operation_output_chunk
        case .outputChunkReceipt: return OperationSchemaIDsV1.operation_output_chunk_receipt
        case .outputManifest: return OperationSchemaIDsV1.operation_output_manifest
        case .outputSummary: return OperationSchemaIDsV1.operation_output_summary
        case .commandResult: return OperationSchemaIDsV1.command_result
        case .commandResultReceipt: return OperationSchemaIDsV1.command_result_receipt
        case .result: return OperationSchemaIDsV1.operation_result
        case .resultReceipt: return OperationSchemaIDsV1.operation_result_receipt
        case .failureRequest: return OperationSchemaIDsV1.operation_failure_request
        case .failureReceipt: return OperationSchemaIDsV1.operation_failure_receipt
        case .journalRecord: return OperationSchemaIDsV1.operation_journal_record
        }
    }
    fileprivate func encoded() throws -> Data {
        switch self {
        case .targetSnapshot(let v): return try JSONEncoder().encode(v)
        case .request(let v): return try JSONEncoder().encode(v)
        case .commandRequest(let v): return try JSONEncoder().encode(v)
        case .offer(let v): return try JSONEncoder().encode(v)
        case .commandOffer(let v): return try JSONEncoder().encode(v)
        case .acknowledgementRequest(let v): return try JSONEncoder().encode(v)
        case .acknowledgementReceipt(let v): return try JSONEncoder().encode(v)
        case .startRequest(let v): return try JSONEncoder().encode(v)
        case .startReceipt(let v): return try JSONEncoder().encode(v)
        case .outputChunk(let v): return try JSONEncoder().encode(v)
        case .outputChunkReceipt(let v): return try JSONEncoder().encode(v)
        case .outputManifest(let v): return try JSONEncoder().encode(v)
        case .outputSummary(let v): return try buildOperationOutputSummaryBytesV1(v)
        case .commandResult(let v): return try JSONEncoder().encode(v)
        case .commandResultReceipt(let v): return try JSONEncoder().encode(v)
        case .result(let v): return try JSONEncoder().encode(v)
        case .resultReceipt(let v): return try JSONEncoder().encode(v)
        case .failureRequest(let v): return try JSONEncoder().encode(v)
        case .failureReceipt(let v): return try JSONEncoder().encode(v)
        case .journalRecord(let v): return try JSONEncoder().encode(v)
        }
    }
}

public enum OperationProtocolError: Error { case invalidProtocol }
private let operationJSONNumberMemberNamesV1 = Set(
    [
        "protocolVersion", "authorityVersion", "effectiveRevision", "uid", "auditSessionId",
        "createdAt", "offeredAt", "leaseExpiresAt", "acknowledgedAt", "requestedAt",
        "acceptedAt", "failedAt", "ordinal", "redactedBytes", "completedAt", "exitStatus",
        "nextOutputOrdinal", "updatedAt",
    ].map { Data($0.utf8) })
public func buildOperationBytesV1(_ message: OperationMessageV1) throws -> Data {
    let raw = try message.encoded()
    _ = try decodeOperationMessageV1(raw, schema: message.schemaId)
    guard let object = try JSONSerialization.jsonObject(with: raw) as? [String: Any] else { throw OperationProtocolError.invalidProtocol }
    let canonical = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    return try frameOperationV1([Data(operationDomainV1.utf8), Data(message.schemaId.utf8), canonical], frameLengthBytes: operationFrameLengthBytesV1(message.schemaId))
}
public func hashOperationV1(_ message: OperationMessageV1) throws -> Data { Data(SHA256.hash(try buildOperationBytesV1(message))) }
public func buildOperationOfferV1(_ draft: OperationOfferDraftV1) throws -> OperationOfferV1 {
    let digest = try hashOperationOfferV1(draft)
    let offer = OperationOfferV1(draft: draft, offerDigest: Base64URL.encode(Array(digest)))
    guard verifyOperationOfferDigestV1(offer) else { throw OperationProtocolError.invalidProtocol }
    return offer
}
public func hashOperationOfferV1(_ draft: OperationOfferDraftV1) throws -> Data {
    try validateOperationOfferDraftV1(draft)
    let object: [String: Any] = [
        "schemaId": OperationSchemaIDsV1.operation_offer, "protocolVersion": CommandLimitsV1.protocolVersion, "operationId": draft.operationId, "deliveryAttemptId": draft.deliveryAttemptId,
        "requestDigest": draft.requestDigest,
        "targetBinding": [
            "endpointId": draft.targetBinding.endpointId, "deviceKeyId": draft.targetBinding.deviceKeyId, "deviceKeyFingerprint": draft.targetBinding.deviceKeyFingerprint,
            "authorityVersion": draft.targetBinding.authorityVersion,
        ], "operation": draft.operation.rawValue, "target": ["kind": draft.target.kind.rawValue, "identity": draft.target.identity],
        "policyIdentity": ["effectiveRevision": draft.policyIdentity.effectiveRevision, "authenticatedEnvelopeDigest": draft.policyIdentity.authenticatedEnvelopeDigest],
        "offeredAt": draft.offeredAt, "leaseExpiresAt": draft.leaseExpiresAt,
    ]
    var preimage = object
    if let policy = draft.caskUpgradePolicy { preimage["caskUpgradePolicy"] = policy.rawValue }
    let canonical = try JSONSerialization.data(withJSONObject: preimage, options: [.sortedKeys, .withoutEscapingSlashes])
    return Data(
        SHA256.hash(try frameOperationV1([Data(operationDomainV1.utf8), Data(OperationSchemaIDsV1.operation_offer.utf8), canonical], frameLengthBytes: CommandLimitsV1.frameLengthBytes)))
}
public func verifyOperationOfferDigestV1(_ offer: OperationOfferV1) -> Bool {
    guard offer.schemaId == OperationSchemaIDsV1.operation_offer, offer.protocolVersion == CommandLimitsV1.protocolVersion, isOperationDigestV1(offer.offerDigest),
        let digest = try? hashOperationOfferV1(
            OperationOfferDraftV1(
                operationId: offer.operationId, deliveryAttemptId: offer.deliveryAttemptId, requestDigest: offer.requestDigest, targetBinding: offer.targetBinding,
                operation: offer.operation, target: offer.target, caskUpgradePolicy: offer.caskUpgradePolicy, policyIdentity: offer.policyIdentity, offeredAt: offer.offeredAt,
                leaseExpiresAt: offer.leaseExpiresAt))
    else { return false }
    return Base64URL.encode(Array(digest)) == offer.offerDigest
}
public func buildCommandOfferV1(_ draft: CommandOfferDraftV1) throws -> CommandOfferV1 {
    let digest = try hashCommandOfferV1(draft)
    let offer = CommandOfferV1(
        operationId: draft.operationId, deliveryAttemptId: draft.deliveryAttemptId, requestDigest: draft.requestDigest, targetBinding: draft.targetBinding, subcommand: draft.subcommand,
        mutating: draft.mutating, target: draft.target, flags: draft.flags, policyIdentity: draft.policyIdentity, offeredAt: draft.offeredAt, leaseExpiresAt: draft.leaseExpiresAt,
        offerDigest: Base64URL.encode(Array(digest)))
    guard verifyCommandOfferDigestV1(offer) else { throw OperationProtocolError.invalidProtocol }
    return offer
}
public func hashCommandOfferV1(_ draft: CommandOfferDraftV1) throws -> Data {
    let placeholder = CommandOfferV1(
        operationId: draft.operationId, deliveryAttemptId: draft.deliveryAttemptId, requestDigest: draft.requestDigest, targetBinding: draft.targetBinding, subcommand: draft.subcommand,
        mutating: draft.mutating, target: draft.target, flags: draft.flags, policyIdentity: draft.policyIdentity, offeredAt: draft.offeredAt, leaseExpiresAt: draft.leaseExpiresAt,
        offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
    let encoded = try JSONEncoder().encode(placeholder)
    _ =
        try decodeOperationStrictV1(
            encoded, schema: OperationSchemaIDsV1.command_offer,
            keys: [
                "schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "requestDigest", "targetBinding", "subcommand", "mutating", "target", "flags", "policyIdentity",
                "offeredAt", "leaseExpiresAt", "offerDigest",
            ]) as CommandOfferV1
    guard var object = try JSONSerialization.jsonObject(with: encoded) as? [String: Any] else { throw OperationProtocolError.invalidProtocol }
    object.removeValue(forKey: "offerDigest")
    let canonical = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    return Data(
        SHA256.hash(try frameOperationV1([Data(operationDomainV1.utf8), Data(OperationSchemaIDsV1.command_offer.utf8), canonical], frameLengthBytes: CommandLimitsV1.frameLengthBytes)))
}
public func verifyCommandOfferDigestV1(_ offer: CommandOfferV1) -> Bool {
    guard offer.schemaId == OperationSchemaIDsV1.command_offer, offer.protocolVersion == CommandLimitsV1.protocolVersion, isOperationDigestV1(offer.offerDigest),
        let digest = try? hashCommandOfferV1(
            CommandOfferDraftV1(
                operationId: offer.operationId, deliveryAttemptId: offer.deliveryAttemptId, requestDigest: offer.requestDigest, targetBinding: offer.targetBinding,
                subcommand: offer.subcommand, mutating: offer.mutating, target: offer.target, flags: offer.flags, policyIdentity: offer.policyIdentity, offeredAt: offer.offeredAt,
                leaseExpiresAt: offer.leaseExpiresAt))
    else { return false }
    return Base64URL.encode(Array(digest)) == offer.offerDigest
}
private func validateOperationOfferDraftV1(_ draft: OperationOfferDraftV1) throws {
    guard [.install, .upgrade, .uninstall].contains(draft.operation), isOperationUUIDV1(draft.operationId), isOperationUUIDV1(draft.deliveryAttemptId),
        isOperationDigestV1(draft.requestDigest), isOperationUUIDV1(draft.targetBinding.endpointId), isOperationUUIDV1(draft.targetBinding.deviceKeyId),
        isOperationDigestV1(draft.targetBinding.deviceKeyFingerprint), operationIntegerV1(draft.targetBinding.authorityVersion) != nil,
        isOperationDigestV1(draft.policyIdentity.authenticatedEnvelopeDigest), operationIntegerV1(draft.policyIdentity.effectiveRevision) != nil,
        draft.target.identity.utf8.count <= CommandLimitsV1.packageIdentityUtf8Bytes,
        fullyMatches(draft.target.identity, "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$"),
        draft.target.kind != .cask || draft.operation == .upgrade || draft.operation == .uninstall,
        isCaskUpgradeV1(draft.operation, draft.target) ? draft.caskUpgradePolicy != nil : draft.caskUpgradePolicy == nil, operationIntegerV1(draft.offeredAt) != nil,
        operationIntegerV1(draft.leaseExpiresAt) != nil, draft.leaseExpiresAt > draft.offeredAt, draft.leaseExpiresAt - draft.offeredAt <= OperationTransportLimitsV1.offerLeaseSeconds
    else { throw OperationProtocolError.invalidProtocol }
}
public func verifyOperationOutputManifestV1(
    _ manifest: OperationOutputManifestV1, chunks: [OperationOutputChunkV1], expectedOperationId: String, expectedDeliveryAttemptId: String, expectedOfferDigest: String
) -> Bool {
    guard let manifestData = try? JSONEncoder().encode(manifest), (try? decodeOperationOutputManifestV1(manifestData)) != nil, isOperationUUIDV1(expectedOperationId),
        isOperationUUIDV1(expectedDeliveryAttemptId), isOperationDigestV1(expectedOfferDigest)
    else { return false }
    if manifest.disposition == "not-captured" { return chunks.isEmpty }
    guard chunks.count == 1, manifest.chunkDigests.count == 1, let chunk = chunks.first, chunk.operationId == expectedOperationId, chunk.deliveryAttemptId == expectedDeliveryAttemptId,
        chunk.offerDigest == expectedOfferDigest, chunk.ordinal == 0, chunk.payloadDigest == manifest.chunkDigests[0], let chunkData = try? JSONEncoder().encode(chunk),
        (try? decodeOperationOutputChunkV1(chunkData)) != nil, let payload = operationPayloadV1(chunk.payload), (try? decodeOperationOutputSummaryV1(payload)) != nil
    else { return false }
    let digest = Base64URL.encode(SHA256.hash(payload))
    return chunk.payloadDigest == digest && manifest.aggregateDigest == digest && manifest.redactedBytes == UInt64(payload.count)
}
public func buildOperationOutputSummaryBytesV1(_ summary: OperationOutputSummaryV1) throws -> Data {
    let encoded = try JSONEncoder().encode(summary)
    guard let object = try JSONSerialization.jsonObject(with: encoded) as? [String: Any] else { throw OperationProtocolError.invalidProtocol }
    let canonical = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    _ = try decodeOperationOutputSummaryV1(canonical)
    return canonical
}
public func decodeOperationOutputSummaryV1(_ data: Data) throws -> OperationOutputSummaryV1 {
    try StrictJSONPreflight.validate(
        data, maximumBytes: Int(OperationOutputLimitsV1.ingressBytes), maximumNestingDepth: Int(OperationOutputLimitsV1.nestingDepth),
        maximumNodes: Int(OperationOutputLimitsV1.aggregateJsonNodes), jsonNumberMemberNames: operationJSONNumberMemberNamesV1)
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw OperationProtocolError.invalidProtocol }
    try validateOperationOutputSummaryV1(object)
    let canonical = try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    guard canonical == data else { throw OperationProtocolError.invalidProtocol }
    return try JSONDecoder().decode(OperationOutputSummaryV1.self, from: data)
}
public func decodeOperationTargetSnapshotV1(_ data: Data) throws -> OperationTargetSnapshotV1 {
    try decodeOperationStrictV1(data, schema: OperationSchemaIDsV1.operation_target_snapshot, keys: ["schemaId", "protocolVersion", "targets"])
}
public func decodeOperationRequestV1(_ data: Data) throws -> OperationRequestV1 {
    try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_request, keys: ["schemaId", "protocolVersion", "operationId", "operation", "target", "targetSnapshotDigest", "creator", "createdAt"])
}
public func decodeCommandRequestV1(_ data: Data) throws -> CommandRequestV1 {
    try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.command_request,
        keys: ["schemaId", "protocolVersion", "operationId", "subcommand", "mutating", "target", "flags", "targetSnapshotDigest", "creator", "createdAt"])
}
public func decodeOperationOfferV1(_ data: Data) throws -> OperationOfferV1 {
    let value: OperationOfferV1 = try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_offer,
        keys: [
            "schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "requestDigest", "targetBinding", "operation", "target", "policyIdentity", "offeredAt", "leaseExpiresAt",
            "offerDigest",
        ])
    guard value.leaseExpiresAt > value.offeredAt, verifyOperationOfferDigestV1(value) else { throw OperationProtocolError.invalidProtocol }
    return value
}
public func decodeCommandOfferV1(_ data: Data) throws -> CommandOfferV1 {
    let value: CommandOfferV1 = try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.command_offer,
        keys: [
            "schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "requestDigest", "targetBinding", "subcommand", "mutating", "target", "flags", "policyIdentity", "offeredAt",
            "leaseExpiresAt", "offerDigest",
        ])
    guard value.leaseExpiresAt > value.offeredAt, verifyCommandOfferDigestV1(value) else { throw OperationProtocolError.invalidProtocol }
    return value
}
public func decodeOperationAcknowledgementRequestV1(_ data: Data) throws -> OperationAcknowledgementRequestV1 {
    try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_acknowledgement_request,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "acknowledgedAt"])
}
public func decodeOperationAcknowledgementReceiptV1(_ data: Data) throws -> OperationAcknowledgementReceiptV1 {
    let value: OperationAcknowledgementReceiptV1 = try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_acknowledgement_receipt,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "state", "acceptedAt"])
    guard value.state == "acknowledged" else { throw OperationProtocolError.invalidProtocol }
    return value
}
public func decodeOperationStartRequestV1(_ data: Data) throws -> OperationStartRequestV1 {
    try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_start_request,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "policyIdentity", "preStateDigest", "requestedAt"])
}
public func decodeOperationStartReceiptV1(_ data: Data) throws -> OperationStartReceiptV1 {
    let value: OperationStartReceiptV1 = try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_start_receipt,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "state", "policyIdentity", "acceptedAt"])
    guard value.state == "running" else { throw OperationProtocolError.invalidProtocol }
    return value
}
public func decodeOperationOutputChunkV1(_ data: Data) throws -> OperationOutputChunkV1 {
    try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_output_chunk,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "ordinal", "payloadDigest", "payload"])
}
public func decodeOperationOutputChunkReceiptV1(_ data: Data) throws -> OperationOutputChunkReceiptV1 {
    try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_output_chunk_receipt,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "ordinal", "payloadDigest", "acceptedAt"])
}
public func decodeOperationOutputManifestV1(_ data: Data) throws -> OperationOutputManifestV1 {
    try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_output_manifest, keys: ["schemaId", "protocolVersion", "disposition", "chunkDigests", "aggregateDigest", "redactedBytes", "truncated"])
}
public func decodeCommandResultV1(_ data: Data) throws -> CommandResultV1 {
    let value: CommandResultV1 = try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.command_result,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "exitStatus", "outputManifest", "completedAt"])
    guard value.exitStatus <= CommandLimitsV1.exitStatusMaximum else { throw OperationProtocolError.invalidProtocol }
    return value
}
public func decodeCommandResultReceiptV1(_ data: Data) throws -> CommandResultReceiptV1 {
    let value: CommandResultReceiptV1 = try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.command_result_receipt,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "outputManifestDigest", "targetState", "acceptedAt"])
    guard value.targetState == "succeeded" || value.targetState == "failed" else { throw OperationProtocolError.invalidProtocol }
    return value
}
public func decodeOperationResultV1(_ data: Data) throws -> OperationResultV1 {
    try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_result,
        keys: [
            "schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "postStateDigest", "containmentReportDigest", "outputManifest", "completedAt",
        ])
}
public func decodeOperationResultReceiptV1(_ data: Data) throws -> OperationResultReceiptV1 {
    let value: OperationResultReceiptV1 = try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_result_receipt,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "containmentReportDigest", "outputManifestDigest", "targetState", "acceptedAt"])
    guard value.targetState == "succeeded" || value.targetState == "failed" else { throw OperationProtocolError.invalidProtocol }
    return value
}
public func decodeOperationFailureRequestV1(_ data: Data) throws -> OperationFailureRequestV1 {
    let value: OperationFailureRequestV1 = try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_failure_request,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "stage", "failureReason", "failedAt"])
    guard validOperationFailureV1(value.stage, value.failureReason) else { throw OperationProtocolError.invalidProtocol }
    return value
}
public func decodeOperationFailureReceiptV1(_ data: Data) throws -> OperationFailureReceiptV1 {
    let value: OperationFailureReceiptV1 = try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_failure_receipt,
        keys: ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "journalDigest", "stage", "failureReason", "targetState", "acceptedAt"])
    guard value.targetState == "failed", validOperationFailureV1(value.stage, value.failureReason) else { throw OperationProtocolError.invalidProtocol }
    return value
}
public func decodeOperationJournalRecordV1(_ data: Data) throws -> OperationJournalRecordV1 {
    try decodeOperationStrictV1(
        data, schema: OperationSchemaIDsV1.operation_journal_record,
        keys: [
            "schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "targetBinding", "phase", "policyIdentity", "preStateDigest", "startReceiptDigest",
            "containmentReportDigest", "resultDigest", "terminalDisposition", "failureReason", "outputCaptureStarted", "nextOutputOrdinal", "updatedAt",
        ])
}
public func decodeOperationMessageV1(_ data: Data, schema: String? = nil) throws -> OperationMessageV1 {
    try StrictJSONPreflight.validate(
        data, maximumBytes: Int(OperationTransportLimitsV1.messageIngressBytes), maximumNestingDepth: Int(CommandLimitsV1.nestingDepth), maximumNodes: Int(CommandLimitsV1.aggregateJsonNodes)
    )
    let root = try JSONSerialization.jsonObject(with: data) as? [String: Any]
    let found = try schema ?? root?["schemaId"] as? String ?? { throw OperationProtocolError.invalidProtocol }()
    switch found {
    case OperationSchemaIDsV1.operation_target_snapshot: return .targetSnapshot(try decodeOperationTargetSnapshotV1(data))
    case OperationSchemaIDsV1.operation_request: return .request(try decodeOperationRequestV1(data))
    case OperationSchemaIDsV1.command_request: return .commandRequest(try decodeCommandRequestV1(data))
    case OperationSchemaIDsV1.operation_offer: return .offer(try decodeOperationOfferV1(data))
    case OperationSchemaIDsV1.command_offer: return .commandOffer(try decodeCommandOfferV1(data))
    case OperationSchemaIDsV1.operation_acknowledgement_request: return .acknowledgementRequest(try decodeOperationAcknowledgementRequestV1(data))
    case OperationSchemaIDsV1.operation_acknowledgement_receipt: return .acknowledgementReceipt(try decodeOperationAcknowledgementReceiptV1(data))
    case OperationSchemaIDsV1.operation_start_request: return .startRequest(try decodeOperationStartRequestV1(data))
    case OperationSchemaIDsV1.operation_start_receipt: return .startReceipt(try decodeOperationStartReceiptV1(data))
    case OperationSchemaIDsV1.operation_output_chunk: return .outputChunk(try decodeOperationOutputChunkV1(data))
    case OperationSchemaIDsV1.operation_output_chunk_receipt: return .outputChunkReceipt(try decodeOperationOutputChunkReceiptV1(data))
    case OperationSchemaIDsV1.operation_output_manifest: return .outputManifest(try decodeOperationOutputManifestV1(data))
    case OperationSchemaIDsV1.operation_output_summary: return .outputSummary(try decodeOperationOutputSummaryV1(data))
    case OperationSchemaIDsV1.command_result: return .commandResult(try decodeCommandResultV1(data))
    case OperationSchemaIDsV1.command_result_receipt: return .commandResultReceipt(try decodeCommandResultReceiptV1(data))
    case OperationSchemaIDsV1.operation_result: return .result(try decodeOperationResultV1(data))
    case OperationSchemaIDsV1.operation_result_receipt: return .resultReceipt(try decodeOperationResultReceiptV1(data))
    case OperationSchemaIDsV1.operation_failure_request: return .failureRequest(try decodeOperationFailureRequestV1(data))
    case OperationSchemaIDsV1.operation_failure_receipt: return .failureReceipt(try decodeOperationFailureReceiptV1(data))
    case OperationSchemaIDsV1.operation_journal_record: return .journalRecord(try decodeOperationJournalRecordV1(data))
    default: throw OperationProtocolError.invalidProtocol
    }
}
private func decodeOperationStrictV1<T: Decodable>(_ data: Data, schema: String, keys: [String]) throws -> T {
    let isOutput = operationOutputSchemaV1(schema)
    let isOffer = schema == OperationSchemaIDsV1.operation_offer || schema == OperationSchemaIDsV1.command_offer
    try StrictJSONPreflight.validate(
        data, maximumBytes: Int(isOutput ? OperationOutputLimitsV1.ingressBytes : isOffer ? OperationTransportLimitsV1.offerIngressBytes : CommandLimitsV1.ingressBytes),
        maximumNestingDepth: Int(isOutput ? OperationOutputLimitsV1.nestingDepth : CommandLimitsV1.nestingDepth),
        maximumNodes: Int(isOutput ? OperationOutputLimitsV1.aggregateJsonNodes : CommandLimitsV1.aggregateJsonNodes), jsonNumberMemberNames: operationJSONNumberMemberNamesV1)
    guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw OperationProtocolError.invalidProtocol }
    var expected = keys
    if schema == OperationSchemaIDsV1.operation_request || schema == OperationSchemaIDsV1.operation_offer, (object["target"] as? [String: Any])?["kind"] as? String == "cask",
        object["operation"] as? String == "upgrade"
    {
        expected.append("caskUpgradePolicy")
    }
    guard Set(object.keys) == Set(expected), object["schemaId"] as? String == schema, operationIntegerV1(object["protocolVersion"]) == CommandLimitsV1.protocolVersion else {
        throw OperationProtocolError.invalidProtocol
    }
    try validateOperationNestedV1(object)
    return try JSONDecoder().decode(T.self, from: data)
}
private func validateOperationNestedV1(_ object: [String: Any]) throws {
    for name in [
        "createdAt", "offeredAt", "leaseExpiresAt", "acknowledgedAt", "requestedAt", "acceptedAt", "failedAt", "ordinal", "redactedBytes", "completedAt", "exitStatus", "nextOutputOrdinal",
        "updatedAt",
    ] where object[name] != nil { guard operationIntegerV1(object[name]) != nil else { throw OperationProtocolError.invalidProtocol } }
    for name in ["operationId", "deliveryAttemptId"] where object[name] != nil { guard isOperationUUIDV1(object[name] as? String) else { throw OperationProtocolError.invalidProtocol } }
    if object["creator"] != nil { try validateOperationRequestCreatorV1(object["creator"]) }
    for name in [
        "targetSnapshotDigest", "requestDigest", "offerDigest", "journalDigest", "preStateDigest", "postStateDigest", "containmentReportDigest", "resultDigest", "startReceiptDigest",
        "outputManifestDigest", "payloadDigest", "aggregateDigest",
    ] where object[name] != nil && !(object[name] is NSNull) { guard isOperationDigestV1(object[name] as? String) else { throw OperationProtocolError.invalidProtocol } }
    for name in ["target", "targetBinding", "policyIdentity"] {
        if let nested = object[name] as? [String: Any] {
            let keys: Set<String> =
                name == "target"
                ? ["kind", "identity"]
                : name == "targetBinding" ? ["endpointId", "deviceKeyId", "deviceKeyFingerprint", "authorityVersion"] : ["effectiveRevision", "authenticatedEnvelopeDigest"]
            guard Set(nested.keys) == keys else { throw OperationProtocolError.invalidProtocol }
            if name == "target" {
                guard ["formula", "cask"].contains(nested["kind"] as? String ?? ""), let targetIdentity = nested["identity"] as? String,
                    targetIdentity.utf8.count <= CommandLimitsV1.packageIdentityUtf8Bytes,
                    fullyMatches(targetIdentity, "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$")
                else { throw OperationProtocolError.invalidProtocol }
            }
            if name == "targetBinding" {
                guard isOperationUUIDV1(nested["endpointId"] as? String), isOperationUUIDV1(nested["deviceKeyId"] as? String), isOperationDigestV1(nested["deviceKeyFingerprint"] as? String),
                    operationIntegerV1(nested["authorityVersion"]) != nil
                else { throw OperationProtocolError.invalidProtocol }
            }
            if name == "policyIdentity" {
                guard isOperationDigestV1(nested["authenticatedEnvelopeDigest"] as? String), operationIntegerV1(nested["effectiveRevision"]) != nil else {
                    throw OperationProtocolError.invalidProtocol
                }
            }
        }
    }
    let schema = object["schemaId"] as? String
    if let operation = object["operation"] as? String { guard ["install", "upgrade", "uninstall"].contains(operation) else { throw OperationProtocolError.invalidProtocol } }
    if let target = object["target"] as? [String: Any], target["kind"] as? String == "cask" {
        guard ["upgrade", "uninstall"].contains(object["operation"] as? String ?? "") else { throw OperationProtocolError.invalidProtocol }
    }
    if object["caskUpgradePolicy"] != nil {
        guard let policy = object["caskUpgradePolicy"] as? String, HomebrewCaskUpgradePolicyV1(rawValue: policy) != nil else { throw OperationProtocolError.invalidProtocol }
    }
    if schema == OperationSchemaIDsV1.command_request || schema == OperationSchemaIDsV1.command_offer {
        let commands: [String: Bool] = [
            "config": false, "deps": false, "doctor": false, "info": false, "leaves": false, "list": false, "outdated": false, "search": false, "tap-info": false, "uses": false,
            "cleanup": true, "link": true, "unlink": true, "pin": true, "unpin": true, "update": true,
        ]
        guard let subcommand = object["subcommand"] as? String, let mutating = object["mutating"] as? Bool, commands[subcommand] == mutating, let flags = object["flags"] as? [Any],
            flags.isEmpty, !["info", "deps", "uses"].contains(subcommand) || !(object["target"] is NSNull)
        else { throw OperationProtocolError.invalidProtocol }
    }
    if schema == OperationSchemaIDsV1.operation_target_snapshot {
        guard let targets = object["targets"] as? [[String: Any]], !targets.isEmpty, targets.count <= CommandLimitsV1.operationTargets else { throw OperationProtocolError.invalidProtocol }
        var previous = ""
        for entry in targets {
            guard Set(entry.keys) == Set(["targetBinding", "policyIdentity"]), let target = entry["targetBinding"] as? [String: Any], let policy = entry["policyIdentity"] as? [String: Any],
                Set(target.keys) == Set(["endpointId", "deviceKeyId", "deviceKeyFingerprint", "authorityVersion"]),
                Set(policy.keys) == Set(["effectiveRevision", "authenticatedEnvelopeDigest"]), let endpoint = target["endpointId"] as? String, isOperationUUIDV1(endpoint),
                endpoint > previous, isOperationUUIDV1(target["deviceKeyId"] as? String), isOperationDigestV1(target["deviceKeyFingerprint"] as? String),
                operationIntegerV1(target["authorityVersion"]) != nil, operationIntegerV1(policy["effectiveRevision"]) != nil,
                isOperationDigestV1(policy["authenticatedEnvelopeDigest"] as? String)
            else { throw OperationProtocolError.invalidProtocol }
            previous = endpoint
        }
    }
    if schema == OperationSchemaIDsV1.operation_offer {
        guard let offered = operationIntegerV1(object["offeredAt"]), let expires = operationIntegerV1(object["leaseExpiresAt"]), expires > offered,
            expires - offered <= OperationTransportLimitsV1.offerLeaseSeconds
        else { throw OperationProtocolError.invalidProtocol }
    }
    if schema == OperationSchemaIDsV1.operation_output_chunk {
        guard let payload = operationPayloadV1(object["payload"] as? String), let digest = object["payloadDigest"] as? String, Base64URL.encode(SHA256.hash(payload)) == digest,
            operationIntegerV1(object["ordinal"]) == 0, payload.count <= OperationOutputLimitsV1.chunkBytes, (try? decodeOperationOutputSummaryV1(payload)) != nil
        else { throw OperationProtocolError.invalidProtocol }
    }
    if schema == OperationSchemaIDsV1.operation_output_chunk_receipt {
        guard operationIntegerV1(object["ordinal"]).map({ $0 < OperationOutputLimitsV1.chunkCount }) == true else { throw OperationProtocolError.invalidProtocol }
    }
    if schema == OperationSchemaIDsV1.operation_output_manifest { try validateOperationManifestV1(object) }
    if let manifest = object["outputManifest"] as? [String: Any] { try validateOperationManifestV1(manifest) }
    if schema == OperationSchemaIDsV1.operation_journal_record {
        let phase = object["phase"] as? String
        let fields = ["preStateDigest", "startReceiptDigest", "containmentReportDigest", "resultDigest"]
        let present = fields.map { !(object[$0] is NSNull) }
        guard let next = operationIntegerV1(object["nextOutputOrdinal"]), let outputCaptureStarted = object["outputCaptureStarted"] as? Bool, next <= OperationOutputLimitsV1.chunkCount,
            present[1] || next == 0, outputCaptureStarted || next == 0, !outputCaptureStarted || present[1]
        else { throw OperationProtocolError.invalidProtocol }
        if phase != "terminal" {
            let required: [String: [Bool]] = ["received": [false, false, false, false], "preflight-accepted": [true, false, false, false], "start-accepted": [true, true, false, false]]
            guard let needs = phase.flatMap({ required[$0] }), present == needs, (phase != "received" && phase != "preflight-accepted") || next == 0,
                (phase != "received" && phase != "preflight-accepted") || !outputCaptureStarted, object["terminalDisposition"] is NSNull, object["failureReason"] is NSNull
            else { throw OperationProtocolError.invalidProtocol }
            return
        }
        guard let disposition = object["terminalDisposition"] as? String, ["prelaunch-failed", "post-start-failed", "report-pending", "result-pending", "completed"].contains(disposition)
        else { throw OperationProtocolError.invalidProtocol }
        let failure = object["failureReason"] as? String
        if !(object["failureReason"] is NSNull)
            && ![
                "target-authority-changed", "policy-refresh-unavailable", "policy-changed", "authoritative-state-unavailable", "report-construction-or-reservation-unavailable",
                "mirror-admission-refused", "mirror-admission-unavailable",
            ].contains(failure ?? "")
        {
            throw OperationProtocolError.invalidProtocol
        }
        switch disposition {
        case "prelaunch-failed": guard failure != nil, !present[1], !present[2], !present[3], !outputCaptureStarted, next == 0 else { throw OperationProtocolError.invalidProtocol }
        case "post-start-failed":
            guard failure != nil, !["mirror-admission-refused", "mirror-admission-unavailable"].contains(failure ?? ""), present[0], present[1], !present[3] else {
                throw OperationProtocolError.invalidProtocol
            }
        case "report-pending": guard failure == nil, present[2], !present[3] else { throw OperationProtocolError.invalidProtocol }
        case "result-pending", "completed": guard failure == nil, present[0], present[2], present[3] else { throw OperationProtocolError.invalidProtocol }
        default: throw OperationProtocolError.invalidProtocol
        }
    }
}
private func validateOperationRequestCreatorV1(_ value: Any?) throws {
    guard let creator = value as? [String: Any], let kind = creator["kind"] as? String else { throw OperationProtocolError.invalidProtocol }
    switch kind {
    case "console-user":
        guard Set(creator.keys) == Set(["kind", "userId"]), isOperationUUIDV1(creator["userId"] as? String) else { throw OperationProtocolError.invalidProtocol }
    case "device-self-service":
        guard Set(creator.keys) == Set(["kind", "deviceId", "localUser"]), isOperationUUIDV1(creator["deviceId"] as? String), let localUser = creator["localUser"] as? [String: Any],
            Set(localUser.keys) == Set(["kind", "uid", "auditSessionId"]), localUser["kind"] as? String == "local-macos-user", let uid = operationIntegerV1(localUser["uid"]),
            let auditSessionId = operationIntegerV1(localUser["auditSessionId"]), uid >= CatalogueLimitsV1.localUserUIDMinimum, uid <= CatalogueLimitsV1.localUserUIDMaximum,
            auditSessionId >= CatalogueLimitsV1.localUserAuditSessionIDMinimum, auditSessionId <= CatalogueLimitsV1.localUserAuditSessionIDMaximum
        else { throw OperationProtocolError.invalidProtocol }
    default:
        throw OperationProtocolError.invalidProtocol
    }
}
private func validateOperationManifestV1(_ manifest: [String: Any]) throws {
    guard Set(manifest.keys) == Set(["schemaId", "protocolVersion", "disposition", "chunkDigests", "aggregateDigest", "redactedBytes", "truncated"]),
        manifest["schemaId"] as? String == OperationSchemaIDsV1.operation_output_manifest, operationIntegerV1(manifest["protocolVersion"]) == 1,
        isOperationDigestV1(manifest["aggregateDigest"] as? String), let disposition = manifest["disposition"] as? String, ["not-captured", "captured", "truncated"].contains(disposition),
        let chunks = manifest["chunkDigests"] as? [String], let bytes = operationIntegerV1(manifest["redactedBytes"]), bytes <= OperationOutputLimitsV1.totalBytes,
        let truncated = manifest["truncated"] as? Bool
    else { throw OperationProtocolError.invalidProtocol }
    guard chunks.allSatisfy(isOperationDigestV1) else { throw OperationProtocolError.invalidProtocol }
    guard disposition != "not-captured" || (chunks.isEmpty && bytes == 0 && !truncated && manifest["aggregateDigest"] as? String == Base64URL.encode(SHA256.hash(Data()))) else {
        throw OperationProtocolError.invalidProtocol
    }
    guard disposition == "not-captured" || chunks.count == 1 else { throw OperationProtocolError.invalidProtocol }
    guard disposition != "captured" || !truncated else { throw OperationProtocolError.invalidProtocol }
    guard disposition != "truncated" || truncated else { throw OperationProtocolError.invalidProtocol }
}
private func validateOperationOutputSummaryV1(_ summary: [String: Any]) throws {
    guard Set(summary.keys) == Set(["schemaId", "protocolVersion", "stdoutCategories", "stderrCategories", "termination"]),
        summary["schemaId"] as? String == OperationSchemaIDsV1.operation_output_summary, operationIntegerV1(summary["protocolVersion"]) == 1,
        let stdout = summary["stdoutCategories"] as? [String], let stderr = summary["stderrCategories"] as? [String], let termination = summary["termination"] as? String
    else { throw OperationProtocolError.invalidProtocol }
    let categories = Set(OperationOutputSummaryVocabularyV1.categories)
    guard stdout.allSatisfy(categories.contains), stderr.allSatisfy(categories.contains), stdout == stdout.sorted(), stderr == stderr.sorted(), Set(stdout).count == stdout.count,
        Set(stderr).count == stderr.count, ["succeeded", "exited-nonzero", "terminated", "timed-out", "cancelled", "io-failed"].contains(termination)
    else { throw OperationProtocolError.invalidProtocol }
}
private func operationIntegerV1(_ value: Any?) -> UInt64? {
    guard let number = value as? NSNumber, number.doubleValue >= 0, number.doubleValue.rounded(.towardZero) == number.doubleValue,
        number.doubleValue <= Double(CommandLimitsV1.maximumSafeInteger)
    else { return nil }
    return number.uint64Value
}
private func operationPayloadV1(_ value: String?) -> Data? {
    guard let value, fullyMatches(value, "^[A-Za-z0-9_-]*$"), value.utf8.count % 4 != 1 else { return nil }
    let encoded = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/") + String(repeating: "=", count: (4 - value.utf8.count % 4) % 4)
    guard let decoded = Data(base64Encoded: encoded), Base64URL.encode(Array(decoded)) == value else { return nil }
    return decoded
}
private func validOperationFailureV1(_ stage: String, _ reason: String) -> Bool {
    if stage == "prelaunch" {
        return ["target-authority-changed", "policy-refresh-unavailable", "policy-changed", "authoritative-state-unavailable", "mirror-admission-refused", "mirror-admission-unavailable"]
            .contains(reason)
    }
    return stage == "post-start" && ["target-authority-changed", "policy-changed", "authoritative-state-unavailable", "report-construction-or-reservation-unavailable"].contains(reason)
}
private func isOperationUUIDV1(_ value: String?) -> Bool {
    guard let value else { return false }
    return fullyMatches(value, "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
}
private func isOperationDigestV1(_ value: String?) -> Bool {
    guard let value else { return false }
    return (try? DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(value, expectedByteCount: Int(CommandLimitsV1.digestBytes))) != nil
}
private func operationOutputSchemaV1(_ schemaId: String) -> Bool {
    schemaId == OperationSchemaIDsV1.operation_output_chunk || schemaId == OperationSchemaIDsV1.operation_output_chunk_receipt || schemaId == OperationSchemaIDsV1.operation_output_manifest
        || schemaId == OperationSchemaIDsV1.operation_output_summary
}
private func operationFrameLengthBytesV1(_ schemaId: String) -> UInt64 { operationOutputSchemaV1(schemaId) ? OperationOutputLimitsV1.frameLengthBytes : CommandLimitsV1.frameLengthBytes }
private func frameOperationV1(_ values: [Data], frameLengthBytes: UInt64) throws -> Data {
    guard frameLengthBytes > 0 && frameLengthBytes <= 8 else { throw OperationProtocolError.invalidProtocol }
    let maximum = frameLengthBytes == 8 ? UInt64.max : (UInt64(1) << (frameLengthBytes * 8)) - 1
    var result = Data()
    for value in values {
        guard UInt64(value.count) <= maximum else { throw OperationProtocolError.invalidProtocol }
        var length = UInt64(value.count)
        var prefix = Data(repeating: 0, count: Int(frameLengthBytes))
        for index in prefix.indices.reversed() {
            prefix[index] = UInt8(truncatingIfNeeded: length)
            length >>= 8
        }
        result.append(prefix)
        result.append(value)
    }
    return result
}
