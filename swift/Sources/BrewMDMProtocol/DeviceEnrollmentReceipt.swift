import Foundation

/// What a client already holds when a completion arrives. Fill it from the claim and the challenge
/// the client signed, never from the response.
///
/// `placement` has one exception. For a pre-authorised claim the token fixes the placement and no
/// earlier message tells the client, so take it from the decoded receipt. That comparison then always
/// passes and proves nothing: the placement is only what the server reports, so a client decides nothing
/// from it. The server takes it from the token's own record. All other checks still hold.
public struct DeviceEnrollmentHeldClaimV2: Equatable, Sendable {
    public let claimId: String
    public let deviceName: String
    public let placement: String?
    public let commitment: DeviceEnrollmentCommitmentSignedEnvelopeV2

    public init(
        claimId: String, deviceName: String, placement: String?,
        commitment: DeviceEnrollmentCommitmentSignedEnvelopeV2
    ) {
        self.claimId = claimId
        self.deviceName = deviceName
        self.placement = placement
        self.commitment = commitment
    }
}

/// The answer to a completed commitment v2 claim. `sessionToken` is present only when the state is
/// `issued`. A replay returns the stored receipt and never a second credential.
public struct DeviceEnrollmentCompletionV2: Equatable, Sendable {
    public let credentialState: DeviceEnrollmentCredentialStateV2
    public let receipt: DeviceEnrollmentReceiptV2
    public let sessionToken: String?
}

public enum DeviceEnrollmentReceiptProtocolV2 {
    private typealias Shared = DeviceEnrollmentCommitmentProtocolV1
    private typealias Limits = DeviceEnrollmentCommitmentV1Limits
    private typealias AuthLimits = DeviceAuthenticationV2Limits

    /// Validates a stored receipt. It does not match the receipt to a claim.
    public static func decodeReceipt(_ data: Data) throws -> DeviceEnrollmentReceiptV2 {
        do {
            return try decodeFields(object(data))
        } catch { throw invalid() }
    }

    /// Validates a completion response. Select this revision from the held claim, not from the shape
    /// of the response, and then call `requireMatch` before using it.
    public static func decodeCompletion(_ data: Data) throws -> DeviceEnrollmentCompletionV2 {
        do {
            let value = try object(data)
            guard let text = value["credentialState"] as? String,
                let state = DeviceEnrollmentCredentialStateV2(rawValue: text),
                let receiptObject = value["receipt"] as? [String: Any]
            else { throw invalid() }
            try exactKeys(value, ["credentialState", "receipt"] + (state == .issued ? ["session"] : []))
            let receipt = try decodeFields(receiptObject)
            guard state == .issued else {
                return DeviceEnrollmentCompletionV2(credentialState: state, receipt: receipt, sessionToken: nil)
            }
            guard let sessionObject = value["session"] as? [String: Any] else { throw invalid() }
            try exactKeys(sessionObject, DeviceEnrollmentReceiptV2.sessionMembers)
            let session = try JSONDecoder().decode(
                SessionFields.self, from: JSONSerialization.data(withJSONObject: sessionObject)
            )
            guard same(session.messageType, "device-session"), same(session.authorizationScheme, "Bearer"),
                session.protocolVersion == AuthLimits.protocolVersion,
                session.issuedAt == receipt.enrolledAt,
                session.idleExpiresAt == receipt.sessionIdleExpiresAt,
                session.expiresAt == receipt.sessionAbsoluteExpiresAt
            else { throw invalid() }
            _ = try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
                session.sessionToken, expectedByteCount: AuthLimits.credentialBytes
            )
            return DeviceEnrollmentCompletionV2(
                credentialState: state, receipt: receipt, sessionToken: session.sessionToken
            )
        } catch { throw invalid() }
    }

    /// Refuses a receipt that does not repeat the held claim and the commitment signed for it. Run it
    /// on a first answer and on every replay, before writing a local binding or using a credential.
    public static func requireMatch(
        held: DeviceEnrollmentHeldClaimV2, receipt: DeviceEnrollmentReceiptV2
    ) throws {
        do {
            try validate(receipt)
            _ = try DeviceEnrollmentCommitmentProtocolV2.buildSignedBytes(held.commitment)
            let signed = held.commitment.signedFields
            guard same(receipt.claimId, held.claimId), same(receipt.instanceId, signed.instanceId),
                same(receipt.deviceId, signed.deviceId), same(receipt.keyId, signed.keyId),
                same(receipt.deviceName, held.deviceName), same(receipt.placement, held.placement),
                receipt.deviceAuthorityVersion == signed.deviceAuthorityVersion,
                receipt.expectedPolicyKeyEpoch == signed.expectedPolicyKeyEpoch
            else { throw invalid() }
            try DeviceEnrollmentCommitmentProtocolV2.requireEqualCustody(
                claimPlatform: signed.platform, claimCustody: held.commitment.deviceIdentityCustody,
                triples: [
                    DeviceCustodyTripleV2(
                        platform: signed.platform,
                        deviceIdentityCustody: held.commitment.deviceIdentityCustody,
                        homebrewPrefix: signed.homebrewPrefix
                    ),
                    DeviceCustodyTripleV2(
                        platform: receipt.platform, deviceIdentityCustody: receipt.deviceIdentityCustody,
                        homebrewPrefix: receipt.homebrewPrefix
                    ),
                ]
            )
        } catch { throw invalid() }
    }

    private static func object(_ data: Data) throws -> [String: Any] {
        // Check the original bytes before Foundation can merge member names or coerce numbers.
        try V4JSON.preflight(
            data, bytes: Int(Limits.ingressBytes), depth: Int(Limits.nestingDepth),
            nodes: Int(Limits.aggregateJsonNodes),
            unsigned: [
                "protocolVersion", "deviceAuthorityVersion", "enrolledAt", "sessionIdleExpiresAt",
                "sessionAbsoluteExpiresAt", "issuedAt", "idleExpiresAt", "expiresAt",
            ],
            nullableUnsigned: ["expectedPolicyKeyEpoch"]
        )
        guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw invalid() }
        return value
    }

    private static func decodeFields(_ object: [String: Any]) throws -> DeviceEnrollmentReceiptV2 {
        try exactKeys(object, DeviceEnrollmentReceiptV2.members)
        let value = try JSONDecoder().decode(
            DeviceEnrollmentReceiptV2.self, from: JSONSerialization.data(withJSONObject: object)
        )
        try validate(value)
        return value
    }

    private static func validate(_ value: DeviceEnrollmentReceiptV2) throws {
        let idle = UInt64(AuthLimits.deviceSessionIdleLifetimeSeconds)
        let absolute = UInt64(AuthLimits.deviceSessionAbsoluteLifetimeSeconds)
        guard value.protocolVersion == DeviceEnrollmentReceiptV2.currentProtocolVersion,
            isText(value.deviceName, maximumBytes: AuthLimits.deviceNameUtf8Bytes),
            value.placement.map({ isText($0, maximumBytes: AuthLimits.placementUtf8Bytes) }) ?? true,
            value.sessionAbsoluteExpiresAt <= Limits.maximumUnixSeconds,
            value.enrolledAt <= value.sessionAbsoluteExpiresAt,
            value.sessionIdleExpiresAt == value.enrolledAt + idle,
            value.sessionAbsoluteExpiresAt == value.enrolledAt + absolute
        else { throw invalid() }
        for id in [value.instanceId, value.claimId, value.deviceId, value.keyId, value.sessionId] {
            _ = try Shared.uuid(id)
        }
        try Shared.positive(value.deviceAuthorityVersion)
        if let epoch = value.expectedPolicyKeyEpoch { try Shared.positive(epoch) }
        try DeviceEnrollmentCommitmentProtocolV2.requireEqualCustody(
            claimPlatform: value.platform, claimCustody: value.deviceIdentityCustody,
            triples: [
                DeviceCustodyTripleV2(
                    platform: value.platform, deviceIdentityCustody: value.deviceIdentityCustody,
                    homebrewPrefix: value.homebrewPrefix
                )
            ]
        )
    }

    private static func exactKeys(_ value: [String: Any], _ keys: [String]) throws {
        guard Set(value.keys) == Set(keys) else { throw invalid() }
    }

    private static func isText(_ value: String, maximumBytes: Int) -> Bool {
        !value.isEmpty && value.utf8.count <= maximumBytes
            && value.unicodeScalars.allSatisfy { !($0.value <= 0x1F || (0x7F...0x9F).contains($0.value)) }
    }

    /// Compares bytes. `String` equality would also accept canonically equivalent text.
    private static func same(_ left: String, _ right: String) -> Bool { left.utf8.elementsEqual(right.utf8) }

    private static func same(_ left: String?, _ right: String?) -> Bool {
        guard let left, let right else { return left == nil && right == nil }
        return left.utf8.elementsEqual(right.utf8)
    }

    private static func invalid() -> DeviceEnrollmentCommitmentProtocolError { .invalidProtocol }

    private struct SessionFields: Decodable {
        let messageType: String
        let protocolVersion: Int
        let authorizationScheme: String
        let sessionToken: String
        let issuedAt: UInt64
        let idleExpiresAt: UInt64
        let expiresAt: UInt64
    }
}
