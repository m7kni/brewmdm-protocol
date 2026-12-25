import Foundation

/// The two closed reader tiers in the tap and group projection packet. Ordinary readers use
/// their existing codecs. A tier or a decoded candidate is not proof of an authenticated session.
public enum D8ReaderTier: Equatable, Sendable {
    case privateTapTrust
    case groupLockProjection

    public var candidateSchemaId: String {
        switch self {
        case .privateTapTrust: d8CandidateSchemaIdV7
        case .groupLockProjection: d8CandidateSchemaIdV8
        }
    }

    /// Validate the complete reader set accepted for this tier, not session authority.
    public func validate(_ capabilities: [String]) throws {
        try validateClaim(capabilities)
        if self == .privateTapTrust && !capabilities.contains(managedScriptsReaderCapabilityV2) {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
    }

    fileprivate func validateClaim(_ capabilities: [String]) throws {
        guard capabilities.count <= DeviceAuthenticationV2Limits.maximumReaderCapabilities else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        let input = capabilities.map { Data($0.utf8) }
        switch self {
        case .privateTapTrust:
            let vocabulary = d8PrivateTapVocabulary.map { Data($0.utf8) }
            guard vocabulary.filter(input.contains) == input, input.contains(Data(d8TapReader.utf8))
            else { throw DeviceAuthenticationProtocolError.invalidTransport }
        case .groupLockProjection:
            guard input == d8ProjectionSet.map({ Data($0.utf8) })
            else { throw DeviceAuthenticationProtocolError.invalidTransport }
        }
    }
}

extension D8ReaderCandidate {
    public init(tier: D8ReaderTier, deviceId: String, keyId: String, readerCapabilities: [String]) {
        self.init(
            schemaId: tier.candidateSchemaId, deviceId: deviceId, keyId: keyId,
            readerCapabilities: readerCapabilities)
    }
}

/// Codec for closed capability claims. Require the tier's complete set again at admission.
public enum D8ReaderCandidateCodec {
    public static func decode(_ data: Data, tier: D8ReaderTier) throws -> D8ReaderCandidate {
        do {
            try V4JSON.preflight(
                data, bytes: Int(DeviceAuthenticationV2Limits.authenticationIngressBytes),
                depth: Int(DeviceAuthenticationV2Limits.nestingDepth),
                nodes: Int(DeviceAuthenticationV2Limits.aggregateJsonNodes), plainMemberNames: true)
            try V4JSON.Shape.object([
                "schemaId": .leaf, "deviceId": .leaf, "keyId": .leaf, "readerCapabilities": .array(.leaf),
            ]).validate(JSONSerialization.jsonObject(with: data))
            let value = try JSONDecoder().decode(D8ReaderCandidate.self, from: data)
            guard value.schemaId.utf8.elementsEqual(tier.candidateSchemaId.utf8) else {
                throw DeviceAuthenticationProtocolError.invalidTransport
            }
            try tier.validateClaim(value.readerCapabilities)
            for id in [value.deviceId, value.keyId] {
                _ = try V4JSON.uuid(id, byteCount: Int(DeviceAuthenticationV2Limits.uuidBytes))
            }
            return value
        } catch { throw DeviceAuthenticationProtocolError.invalidTransport }
    }

    public static func encode(_ value: D8ReaderCandidate, tier: D8ReaderTier) throws -> Data {
        let bytes = try V4JSON.canonical(V4JSON.object(value))
        _ = try decode(bytes, tier: tier)
        return bytes
    }

    /// Proof v2 commits to the exact validated request bytes, including whitespace.
    public static func bodyDigest(_ data: Data, tier: D8ReaderTier) throws -> String {
        _ = try decode(data, tier: tier)
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
            Data(BrewMDMCryptoSHA256.hash(data: data)))
    }

    /// The ordered, tag-free set cache key is not a proof or authorisation.
    public static func setDigest(_ capabilities: [String], tier: D8ReaderTier) throws -> String {
        try tier.validateClaim(capabilities)
        let bytes = try V4JSON.frame(
            ([ReaderCapabilitiesProtocolV1.domain] + capabilities).map { Data($0.utf8) },
            lengthBytes: Int(DeviceAuthenticationV2Limits.frameLengthBytes))
        return BrewMDMCryptoSHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }
}
