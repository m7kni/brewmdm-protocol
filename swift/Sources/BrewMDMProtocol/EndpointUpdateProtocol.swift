import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum EndpointUpdateProtocolError: Error, Equatable, Sendable {
    case invalidEnvelope
    case invalidSignature
}

public enum EndpointUpdateProtocolV1 {
    public static let manifestDomain = "brewmdm.endpoint-update-manifest"
    public static let rollbackDomain = "brewmdm.rollback-directive"

    public static func manifestSignedBytes(_ value: EndpointUpdateManifestV1) throws -> Data {
        guard validManifest(value, signature: false) else { throw EndpointUpdateProtocolError.invalidEnvelope }
        return try frame([
            Data(manifestDomain.utf8), Data([UInt8(EndpointUpdateLimitsV1.protocolVersion)]), try uuid(value.manifestId), Data(value.projectTrustRootId.utf8),
            Data(value.packageIdentifier.utf8), Data(value.developerTeamIdentifier.utf8), Data(value.releaseVersion.utf8), unsigned(value.packageSizeBytes), try digest(value.packageSha256),
            Data(value.compatibility.minimumAgentVersion.utf8), Data(value.compatibility.maximumAgentVersion.utf8), Data(value.compatibility.minimumMacOSVersion.utf8),
            Data(value.compatibility.maximumMacOSVersion.utf8), Data(value.channel.rawValue.utf8), Data(value.rolloutRing.rawValue.utf8), unsigned(value.rollbackFloor),
            unsigned(value.issuedAt), unsigned(value.expiresAt),
        ])
    }

    public static func rollbackDirectiveSignedBytes(_ value: RollbackDirectiveV1) throws -> Data {
        guard validRollback(value, signature: false) else { throw EndpointUpdateProtocolError.invalidEnvelope }
        return try frame([
            Data(rollbackDomain.utf8), Data([UInt8(EndpointUpdateLimitsV1.protocolVersion)]), try uuid(value.directiveId), Data(value.rollbackTrustRootId.utf8),
            try digest(value.fromManifestDigest), try digest(value.toManifestDigest), unsigned(value.rollbackFloor), unsigned(value.issuedAt), unsigned(value.expiresAt),
        ])
    }

    public static func manifestDigest(_ value: EndpointUpdateManifestV1) throws -> String {
        DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(Data(SHA256.hash(try manifestSignedBytes(value))))
    }

    public static func decodeManifest(_ data: Data) throws -> EndpointUpdateManifestV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(EndpointUpdateLimitsV1.outerIngressBytes), maximumNestingDepth: Int(EndpointUpdateLimitsV1.nestingDepth),
                maximumNodes: Int(EndpointUpdateLimitsV1.aggregateJsonNodes))
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                exactKeys(
                    object,
                    [
                        "schemaId", "protocolVersion", "manifestId", "projectTrustRootId", "packageIdentifier", "developerTeamIdentifier", "releaseVersion", "packageSizeBytes",
                        "packageSha256", "compatibility", "channel", "rolloutRing", "rollbackFloor", "issuedAt", "expiresAt", "signature",
                    ]), let compatibility = object["compatibility"] as? [String: Any],
                exactKeys(compatibility, ["minimumAgentVersion", "maximumAgentVersion", "minimumMacOSVersion", "maximumMacOSVersion"]),
                let channel = EndpointUpdateChannelV1(rawValue: text(object["channel"])), let rolloutRing = EndpointUpdateRolloutRingV1(rawValue: text(object["rolloutRing"]))
            else { throw EndpointUpdateProtocolError.invalidEnvelope }
            let value = EndpointUpdateManifestV1(
                schemaId: text(object["schemaId"]), protocolVersion: integer(object["protocolVersion"]), manifestId: text(object["manifestId"]),
                projectTrustRootId: text(object["projectTrustRootId"]), packageIdentifier: text(object["packageIdentifier"]),
                developerTeamIdentifier: text(object["developerTeamIdentifier"]), releaseVersion: text(object["releaseVersion"]), packageSizeBytes: integer(object["packageSizeBytes"]),
                packageSha256: text(object["packageSha256"]),
                compatibility: EndpointUpdateCompatibilityV1(
                    minimumAgentVersion: text(compatibility["minimumAgentVersion"]), maximumAgentVersion: text(compatibility["maximumAgentVersion"]),
                    minimumMacOSVersion: text(compatibility["minimumMacOSVersion"]), maximumMacOSVersion: text(compatibility["maximumMacOSVersion"])), channel: channel,
                rolloutRing: rolloutRing, rollbackFloor: integer(object["rollbackFloor"]), issuedAt: integer(object["issuedAt"]), expiresAt: integer(object["expiresAt"]),
                signature: text(object["signature"]))
            guard validManifest(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
            return value
        } catch { throw EndpointUpdateProtocolError.invalidEnvelope }
    }

    public static func decodeRollbackDirective(_ data: Data) throws -> RollbackDirectiveV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(EndpointUpdateLimitsV1.outerIngressBytes), maximumNestingDepth: Int(EndpointUpdateLimitsV1.nestingDepth),
                maximumNodes: Int(EndpointUpdateLimitsV1.aggregateJsonNodes))
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                exactKeys(
                    object,
                    ["schemaId", "protocolVersion", "directiveId", "rollbackTrustRootId", "fromManifestDigest", "toManifestDigest", "rollbackFloor", "issuedAt", "expiresAt", "signature"])
            else { throw EndpointUpdateProtocolError.invalidEnvelope }
            let value = RollbackDirectiveV1(
                schemaId: text(object["schemaId"]), protocolVersion: integer(object["protocolVersion"]), directiveId: text(object["directiveId"]),
                rollbackTrustRootId: text(object["rollbackTrustRootId"]), fromManifestDigest: text(object["fromManifestDigest"]), toManifestDigest: text(object["toManifestDigest"]),
                rollbackFloor: integer(object["rollbackFloor"]), issuedAt: integer(object["issuedAt"]), expiresAt: integer(object["expiresAt"]), signature: text(object["signature"]))
            guard validRollback(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
            return value
        } catch { throw EndpointUpdateProtocolError.invalidEnvelope }
    }

    public static func decodeRollout(_ data: Data) throws -> EndpointUpdateRolloutV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(EndpointUpdateLimitsV1.outerIngressBytes), maximumNestingDepth: Int(EndpointUpdateLimitsV1.nestingDepth),
                maximumNodes: Int(EndpointUpdateLimitsV1.aggregateJsonNodes))
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                exactKeys(object, ["schemaId", "protocolVersion", "releaseId", "releaseVersion", "manifests", "rings", "promotionHistory"]),
                let manifests = object["manifests"] as? [String: Any], exactKeys(manifests, ["canary", "early", "broad"]), let rings = object["rings"] as? [String: Any],
                exactKeys(rings, ["canary", "early", "broad"]), let history = object["promotionHistory"] as? [Any]
            else { throw EndpointUpdateProtocolError.invalidEnvelope }
            func manifest(_ ring: String) throws -> EndpointUpdateRolloutManifestV1 {
                guard let reference = manifests[ring] as? [String: Any], exactKeys(reference, ["manifestId", "manifestDigest"]) else { throw EndpointUpdateProtocolError.invalidEnvelope }
                return EndpointUpdateRolloutManifestV1(manifestId: text(reference["manifestId"]), manifestDigest: text(reference["manifestDigest"]))
            }
            func state(_ ring: String) throws -> EndpointUpdateRolloutStateV1 {
                guard let value = EndpointUpdateRolloutStateV1(rawValue: text(rings[ring])) else { throw EndpointUpdateProtocolError.invalidEnvelope }
                return value
            }
            let entries = try history.map { raw -> EndpointUpdateRolloutPromotionHistoryEntryV1 in
                guard let entry = raw as? [String: Any], exactKeys(entry, ["ring", "fromState", "toState", "reason", "actorUserId", "occurredAt"]),
                    let ring = EndpointUpdateRolloutRingV1(rawValue: text(entry["ring"])), let fromState = EndpointUpdateRolloutStateV1(rawValue: text(entry["fromState"])),
                    let toState = EndpointUpdateRolloutStateV1(rawValue: text(entry["toState"])), let reason = EndpointUpdateRolloutPromotionReasonV1(rawValue: text(entry["reason"]))
                else { throw EndpointUpdateProtocolError.invalidEnvelope }
                let actorUserId: String?
                if entry["actorUserId"] is NSNull {
                    actorUserId = nil
                } else if let actor = entry["actorUserId"] as? String {
                    actorUserId = actor
                } else {
                    throw EndpointUpdateProtocolError.invalidEnvelope
                }
                return EndpointUpdateRolloutPromotionHistoryEntryV1(
                    ring: ring, fromState: fromState, toState: toState, reason: reason, actorUserId: actorUserId, occurredAt: text(entry["occurredAt"]))
            }
            let value = EndpointUpdateRolloutV1(
                schemaId: text(object["schemaId"]), protocolVersion: integer(object["protocolVersion"]), releaseId: text(object["releaseId"]), releaseVersion: text(object["releaseVersion"]),
                manifests: EndpointUpdateRolloutManifestsV1(canary: try manifest("canary"), early: try manifest("early"), broad: try manifest("broad")),
                rings: EndpointUpdateRolloutRingsV1(canary: try state("canary"), early: try state("early"), broad: try state("broad")), promotionHistory: entries)
            guard validRollout(value) else { throw EndpointUpdateProtocolError.invalidEnvelope }
            return value
        } catch { throw EndpointUpdateProtocolError.invalidEnvelope }
    }

    public static func decodeResolveResponse(_ data: Data) throws -> EndpointUpdateResolveResponseV1 {
        do {
            let object = try deliveryObject(data, keys: ["assignment", "rollbackAssignment", "pollAfterSeconds"])
            let assignment: EndpointUpdateAssignmentV1?
            if object["assignment"] is NSNull {
                assignment = nil
            } else {
                guard let raw = object["assignment"] as? [String: Any], exactKeys(raw, ["manifest"]), let manifest = raw["manifest"] as? [String: Any] else {
                    throw EndpointUpdateProtocolError.invalidEnvelope
                }
                assignment = EndpointUpdateAssignmentV1(manifest: try decodeManifest(JSONSerialization.data(withJSONObject: manifest)))
            }
            let rollbackAssignment: EndpointUpdateRollbackAssignmentV1?
            if object["rollbackAssignment"] is NSNull {
                rollbackAssignment = nil
            } else {
                guard let raw = object["rollbackAssignment"] as? [String: Any], exactKeys(raw, ["directive", "destinationManifest"]), let directive = raw["directive"] as? [String: Any],
                    let destination = raw["destinationManifest"] as? [String: Any]
                else { throw EndpointUpdateProtocolError.invalidEnvelope }
                rollbackAssignment = EndpointUpdateRollbackAssignmentV1(
                    directive: try decodeRollbackDirective(JSONSerialization.data(withJSONObject: directive)),
                    destinationManifest: try decodeManifest(JSONSerialization.data(withJSONObject: destination)))
            }
            let pollAfterSeconds = integer(object["pollAfterSeconds"])
            guard pollAfterSeconds == EndpointUpdateRolloutLimitsV1.assignmentPollIntervalFloorSeconds,
                (assignment == nil && rollbackAssignment == nil) || (assignment != nil && rollbackAssignment == nil) || (assignment == nil && rollbackAssignment != nil)
            else { throw EndpointUpdateProtocolError.invalidEnvelope }
            return EndpointUpdateResolveResponseV1(assignment: assignment, rollbackAssignment: rollbackAssignment, pollAfterSeconds: pollAfterSeconds)
        } catch { throw EndpointUpdateProtocolError.invalidEnvelope }
    }

    public static func decodeStageRequest(_ data: Data) throws -> EndpointUpdateStageRequestV1 {
        do {
            let object = try deliveryObject(data, keys: ["manifestId"])
            let value = EndpointUpdateStageRequestV1(manifestId: text(object["manifestId"]))
            guard validUUID(value.manifestId) else { throw EndpointUpdateProtocolError.invalidEnvelope }
            return value
        } catch { throw EndpointUpdateProtocolError.invalidEnvelope }
    }

    /// A pre-terminal refusal: an assignment the endpoint is repeatedly declining,
    /// which without this report is indistinguishable from one it has not
    /// attempted. See `docs/protocol-batch-2026-08-10.md`.
    public static func decodeRefusalRequest(_ data: Data) throws -> EndpointUpdateRefusalRequestV1 {
        do {
            let object = try deliveryObject(data, keys: ["manifestId", "stage", "cause"])
            guard let stage = EndpointUpdateFailureStageV1(rawValue: text(object["stage"])),
                let cause = EndpointUpdateFailureCauseV1(rawValue: text(object["cause"]))
            else { throw EndpointUpdateProtocolError.invalidEnvelope }
            let value = EndpointUpdateRefusalRequestV1(manifestId: text(object["manifestId"]), stage: stage, cause: cause)
            guard validUUID(value.manifestId) else { throw EndpointUpdateProtocolError.invalidEnvelope }
            return value
        } catch { throw EndpointUpdateProtocolError.invalidEnvelope }
    }

    public static func decodeTerminalOutcomeRequest(_ data: Data) throws -> EndpointUpdateTerminalOutcomeRequestV1 {
        do {
            let object = try deliveryObject(data, keys: ["manifestId", "outcome", "failure"])
            guard let outcome = EndpointUpdateTerminalOutcomeV1(rawValue: text(object["outcome"])) else { throw EndpointUpdateProtocolError.invalidEnvelope }
            // An `applied` carrying a failure, or a `failed` carrying none, reads as
            // attributed when it is not -- worse than the boolean this replaces.
            var failure: EndpointUpdateFailureV1?
            if object["failure"] is NSNull {
                guard outcome == .applied else { throw EndpointUpdateProtocolError.invalidEnvelope }
            } else {
                guard outcome == .failed,
                    let raw = object["failure"] as? [String: Any],
                    exactKeys(raw, ["stage", "cause"]),
                    let stage = EndpointUpdateFailureStageV1(rawValue: text(raw["stage"])),
                    let cause = EndpointUpdateFailureCauseV1(rawValue: text(raw["cause"]))
                else { throw EndpointUpdateProtocolError.invalidEnvelope }
                failure = EndpointUpdateFailureV1(stage: stage, cause: cause)
            }
            let value = EndpointUpdateTerminalOutcomeRequestV1(manifestId: text(object["manifestId"]), outcome: outcome, failure: failure)
            guard validUUID(value.manifestId) else { throw EndpointUpdateProtocolError.invalidEnvelope }
            return value
        } catch { throw EndpointUpdateProtocolError.invalidEnvelope }
    }

    public static func verifyManifest(_ value: EndpointUpdateManifestV1) throws -> Bool {
        guard validManifest(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
        guard let root = projectReleaseRoot(value.projectTrustRootId, eligibility: "production")
        else { return false }
        return try verify(signature: value.signature, signedBytes: manifestSignedBytes(value), publicKey: root.publicKey)
    }

    public static func verifyRollbackDirective(_ value: RollbackDirectiveV1) throws -> Bool {
        guard validRollback(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
        guard let root = rollbackRoot(value.rollbackTrustRootId, eligibility: "production")
        else { return false }
        return try verify(signature: value.signature, signedBytes: rollbackDirectiveSignedBytes(value), publicKey: root.publicKey)
    }

    private static func projectReleaseRoot(_ id: String, eligibility: String? = nil) -> EndpointUpdateTrustRootV1? {
        EndpointUpdateTrustRootsV1.projectReleaseRoots.first {
            $0.id == id && (eligibility == nil || $0.eligibility == eligibility)
        }
    }

    private static func rollbackRoot(_ id: String, eligibility: String? = nil) -> EndpointUpdateTrustRootV1? {
        EndpointUpdateTrustRootsV1.rollbackRoots.first {
            $0.id == id && (eligibility == nil || $0.eligibility == eligibility)
        }
    }

    private static func deliveryObject(_ data: Data, keys: [String]) throws -> [String: Any] {
        try StrictJSONPreflight.validate(
            data, maximumBytes: Int(EndpointUpdateLimitsV1.outerIngressBytes), maximumNestingDepth: Int(EndpointUpdateLimitsV1.nestingDepth),
            maximumNodes: Int(EndpointUpdateLimitsV1.aggregateJsonNodes), canonicalUnsignedIntegerMemberNames: [Data("pollAfterSeconds".utf8)])
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any], exactKeys(object, keys) else { throw EndpointUpdateProtocolError.invalidEnvelope }
        return object
    }

    private static func validManifest(_ value: EndpointUpdateManifestV1, signature: Bool) -> Bool {
        value.schemaId == "urn:brewmdm:protocol:endpoint-update-manifest:v1"
            && value.protocolVersion == EndpointUpdateLimitsV1.protocolVersion
            && validUUID(value.manifestId)
            && projectReleaseRoot(value.projectTrustRootId) != nil
            && valid(value.packageIdentifier, pattern: "^[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+$", maximum: EndpointUpdateLimitsV1.packageIdentifierUtf8Bytes)
            && valid(value.developerTeamIdentifier, pattern: "^[A-Z0-9]{10}$", maximum: EndpointUpdateLimitsV1.developerTeamIdentifierAsciiBytes)
            && validVersion(value.releaseVersion, maximum: EndpointUpdateLimitsV1.releaseVersionUtf8Bytes)
            && value.packageSizeBytes >= EndpointUpdateLimitsV1.minimumPackageSizeBytes
            && value.packageSizeBytes <= EndpointUpdateLimitsV1.maximumPackageSizeBytes
            && validDigest(value.packageSha256)
            && validVersion(value.compatibility.minimumAgentVersion, maximum: EndpointUpdateLimitsV1.compatibilityVersionUtf8Bytes)
            && validVersion(value.compatibility.maximumAgentVersion, maximum: EndpointUpdateLimitsV1.compatibilityVersionUtf8Bytes)
            && validVersion(value.compatibility.minimumMacOSVersion, maximum: EndpointUpdateLimitsV1.compatibilityVersionUtf8Bytes)
            && validVersion(value.compatibility.maximumMacOSVersion, maximum: EndpointUpdateLimitsV1.compatibilityVersionUtf8Bytes)
            && (value.channel == .stable || value.channel == .beta)
            && value.expiresAt > value.issuedAt && value.expiresAt - value.issuedAt <= UInt64(EndpointUpdateLimitsV1.manifestValiditySeconds)
            && value.expiresAt <= EndpointUpdateLimitsV1.maximumSafeInteger
            && value.rollbackFloor <= EndpointUpdateLimitsV1.maximumSafeInteger
            && validRolloutRing(value.rolloutRing)
            && (!signature || validSignature(value.signature))
    }

    private static func validRollback(_ value: RollbackDirectiveV1, signature: Bool) -> Bool {
        value.schemaId == "urn:brewmdm:protocol:rollback-directive:v1"
            && value.protocolVersion == EndpointUpdateLimitsV1.protocolVersion
            && validUUID(value.directiveId) && rollbackRoot(value.rollbackTrustRootId) != nil && validDigest(value.fromManifestDigest) && validDigest(value.toManifestDigest)
            && value.fromManifestDigest != value.toManifestDigest && value.expiresAt > value.issuedAt
            && value.expiresAt - value.issuedAt <= UInt64(EndpointUpdateLimitsV1.manifestValiditySeconds)
            && value.expiresAt <= EndpointUpdateLimitsV1.maximumSafeInteger && value.rollbackFloor <= EndpointUpdateLimitsV1.maximumSafeInteger
            && (!signature || validSignature(value.signature))
    }

    private static func validRollout(_ value: EndpointUpdateRolloutV1) -> Bool {
        value.schemaId == "urn:brewmdm:protocol:endpoint-update-rollout:v1"
            && value.protocolVersion == EndpointUpdateLimitsV1.protocolVersion
            && validUUID(value.releaseId)
            && validVersion(value.releaseVersion, maximum: EndpointUpdateLimitsV1.releaseVersionUtf8Bytes)
            && validRolloutManifest(value.manifests.canary)
            && validRolloutManifest(value.manifests.early)
            && validRolloutManifest(value.manifests.broad)
            && validRolloutState(value.rings.canary)
            && validRolloutState(value.rings.early)
            && validRolloutState(value.rings.broad)
            && value.promotionHistory.count <= EndpointUpdateRolloutLimitsV1.promotionHistoryEntriesMaximum
            && value.promotionHistory.allSatisfy(validPromotionHistoryEntry)
    }

    private static func validRolloutManifest(_ value: EndpointUpdateRolloutManifestV1) -> Bool {
        validUUID(value.manifestId) && validDigest(value.manifestDigest)
    }

    private static func validPromotionHistoryEntry(_ value: EndpointUpdateRolloutPromotionHistoryEntryV1) -> Bool {
        validRolloutRing(value.ring)
            && validRolloutState(value.fromState)
            && validRolloutState(value.toState)
            && (value.reason == .manualPromotion || value.reason == .manualHalt || value.reason == .automaticFailureThreshold)
            && (value.actorUserId == nil || validUUID(value.actorUserId!))
            && validRFC3339(value.occurredAt)
    }

    private static func validRolloutRing(_ value: EndpointUpdateRolloutRingV1) -> Bool {
        value == .canary || value == .early || value == .broad
    }

    private static func validRolloutState(_ value: EndpointUpdateRolloutStateV1) -> Bool {
        value == .pending || value == .active || value == .halted || value == .complete
    }

    private static func validRFC3339(_ value: String) -> Bool {
        guard valid(value, pattern: "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})", maximum: Int.max) else { return false }
        return ISO8601DateFormatter().date(from: value) != nil
    }

    private static func validUUID(_ value: String) -> Bool {
        valid(value, pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", maximum: EndpointUpdateLimitsV1.uuidTextBytes)
    }
    private static func exactKeys(_ object: [String: Any], _ expected: [String]) -> Bool { Set(object.keys) == Set(expected) }
    private static func text(_ value: Any?) -> String { value as? String ?? "" }
    private static func integer(_ value: Any?) -> UInt64 {
        guard let number = value as? NSNumber, String(cString: number.objCType) != "c", number.doubleValue.rounded() == number.doubleValue, number.doubleValue >= 0,
            number.doubleValue <= Double(EndpointUpdateLimitsV1.maximumSafeInteger)
        else { return UInt64.max }
        return number.uint64Value
    }
    private static func validVersion(_ value: String, maximum: Int) -> Bool { valid(value, pattern: "^[0-9A-Za-z][0-9A-Za-z.+_-]*$", maximum: maximum) }
    private static func valid(_ value: String, pattern: String, maximum: Int) -> Bool { value.lengthOfBytes(using: .utf8) <= maximum && fullyMatches(value, pattern) }
    private static func validDigest(_ value: String) -> Bool {
        (try? DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(value, expectedByteCount: EndpointUpdateLimitsV1.digestBytes)) != nil
    }
    private static func validSignature(_ value: String) -> Bool { (try? DeviceAuthenticationProtocolV1.validateP1363Signature(value)) != nil }
    private static func digest(_ value: String) throws -> Data { try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(value, expectedByteCount: EndpointUpdateLimitsV1.digestBytes) }
    private static func uuid(_ value: String) throws -> Data {
        guard validUUID(value) else { throw EndpointUpdateProtocolError.invalidEnvelope }
        var text = value
        text.removeAll { $0 == "-" }
        guard let data = Data(hex: text), data.count == EndpointUpdateLimitsV1.uuidBytes else { throw EndpointUpdateProtocolError.invalidEnvelope }
        return data
    }
    private static func unsigned(_ value: UInt64) -> Data {
        var number = value.bigEndian
        return Data(bytes: &number, count: EndpointUpdateLimitsV1.unsignedIntegerFrameBytes)
    }
    private static func frame(_ parts: [Data]) throws -> Data {
        guard parts.count == EndpointUpdateLimitsV1.endpointUpdateManifestSignedFrames || parts.count == EndpointUpdateLimitsV1.rollbackDirectiveSignedFrames else {
            throw EndpointUpdateProtocolError.invalidEnvelope
        }
        var output = Data()
        for part in parts {
            guard part.count <= UInt16.max else { throw EndpointUpdateProtocolError.invalidEnvelope }
            var count = UInt16(part.count).bigEndian
            output.append(Data(bytes: &count, count: 2))
            output.append(part)
        }
        return output
    }
    private static func verify(signature: String, signedBytes: Data, publicKey: String) throws -> Bool {
        let keyData = try DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey)
        let key = try P256.Signing.PublicKey(x963Representation: keyData)
        let p1363 = try P256.Signing.ECDSASignature(rawRepresentation: DeviceAuthenticationProtocolV1.validateP1363Signature(signature))
        return key.isValidSignature(p1363, for: signedBytes)
    }
}

extension Data {
    fileprivate init?(hex: String) {
        guard hex.count.isMultiple(of: 2) else { return nil }
        var value = Data()
        var index = hex.startIndex
        while index < hex.endIndex {
            let end = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<end], radix: 16) else { return nil }
            value.append(byte)
            index = end
        }
        self = value
    }
}
