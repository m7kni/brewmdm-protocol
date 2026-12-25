import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public struct DeviceEnrollmentCommitmentSignedEnvelopeV1: Codable, Equatable, Sendable {
    public var protocolVersion: UInt8 = UInt8(DeviceEnrollmentCommitmentV1Limits.protocolVersion)
    public var instanceId: String
    public var proofKind: String
    public var challenge: String
    public var challengeId: String
    public var deviceId: String
    public var keyId: String
    public var deviceAuthorityVersion: UInt64
    public var expectedPolicyKeyEpoch: UInt64?
    public var platform: String
    public var homebrewPrefix: String
    public var method: String
    public var registeredRoute: String
    public var issuedAt: UInt64
    public var expiresAt: UInt64
    public var bodyDigest: String

    public init(
        instanceId: String, challenge: String, challengeId: String, deviceId: String, keyId: String, deviceAuthorityVersion: UInt64, expectedPolicyKeyEpoch: UInt64?, platform: String,
        homebrewPrefix: String, issuedAt: UInt64, expiresAt: UInt64, bodyDigest: String
    ) {
        self.instanceId = instanceId
        proofKind = DeviceEnrollmentCommitmentProtocolV1.proofKind
        self.challenge = challenge
        self.challengeId = challengeId
        self.deviceId = deviceId
        self.keyId = keyId
        self.deviceAuthorityVersion = deviceAuthorityVersion
        self.expectedPolicyKeyEpoch = expectedPolicyKeyEpoch
        self.platform = platform
        self.homebrewPrefix = homebrewPrefix
        method = DeviceEnrollmentCommitmentProtocolV1.method
        registeredRoute = DeviceEnrollmentCommitmentProtocolV1.registeredRoute
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.bodyDigest = bodyDigest
    }
}

public struct DeviceEnrollmentPlatformPrefixProposalV1: Codable, Equatable, Sendable {
    public static let schemaID = "urn:brewmdm:protocol:device-enrollment-platform-prefix-proposal:v1"
    public let platform: String
    public let homebrewPrefix: String

    public init(platform: String, homebrewPrefix: String) {
        self.platform = platform
        self.homebrewPrefix = homebrewPrefix
    }
}

public enum DeviceEnrollmentCommitmentProtocolError: Error, Equatable { case invalidProtocol }

public enum DeviceEnrollmentCommitmentProtocolV1 {
    public static let domain = "brewmdm.device-enrollment-commitment"
    public static let proofKind = "enrollment-commitment"
    public static let method = "POST"
    public static let registeredRoute = "/agent/v1/enrollment/complete"

    public static func buildSignedBytes(_ value: DeviceEnrollmentCommitmentSignedEnvelopeV1) throws -> Data {
        try validate(value)
        return try frame(envelopeFrames(value))
    }

    fileprivate static func envelopeFrames(_ value: DeviceEnrollmentCommitmentSignedEnvelopeV1) throws -> [Data] {
        [
            Data(domain.utf8), Data([value.protocolVersion]), try uuid(value.instanceId), Data(value.proofKind.utf8),
            try fixed(value.challenge, DeviceEnrollmentCommitmentV1Limits.challengeBytes), try uuid(value.challengeId), try uuid(value.deviceId), try uuid(value.keyId),
            try integer(value.deviceAuthorityVersion), try value.expectedPolicyKeyEpoch.map(integer) ?? Data(), Data(value.platform.utf8), Data(value.homebrewPrefix.utf8),
            Data(value.method.utf8), Data(value.registeredRoute.utf8), try integer(value.issuedAt), try integer(value.expiresAt),
            try fixed(value.bodyDigest, DeviceEnrollmentCommitmentV1Limits.digestBytes),
        ]
    }

    public static func parseSignedBytes(_ data: Data) throws -> DeviceEnrollmentCommitmentSignedEnvelopeV1 {
        let values = try parseFrames(data)
        guard values.count == Int(DeviceEnrollmentCommitmentV1Limits.signedFrames), String(data: values[0], encoding: .ascii) == domain,
            values[1] == Data([UInt8(DeviceEnrollmentCommitmentV1Limits.protocolVersion)])
        else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        let value = try envelopeFromFrames(values)
        try validate(value)
        return value
    }

    fileprivate static func envelopeFromFrames(_ values: [Data]) throws -> DeviceEnrollmentCommitmentSignedEnvelopeV1 {
        var value = DeviceEnrollmentCommitmentSignedEnvelopeV1(
            instanceId: try uuidText(values[2]), challenge: try encodedFixed(values[4], DeviceEnrollmentCommitmentV1Limits.challengeBytes), challengeId: try uuidText(values[5]),
            deviceId: try uuidText(values[6]), keyId: try uuidText(values[7]), deviceAuthorityVersion: try readInteger(values[8]),
            expectedPolicyKeyEpoch: values[9].isEmpty ? nil : try readInteger(values[9]), platform: try utf8(values[10]), homebrewPrefix: try utf8(values[11]),
            issuedAt: try readInteger(values[14]), expiresAt: try readInteger(values[15]), bodyDigest: try encodedFixed(values[16], DeviceEnrollmentCommitmentV1Limits.digestBytes))
        guard String(data: values[3], encoding: .ascii) == proofKind, String(data: values[12], encoding: .ascii) == method, String(data: values[13], encoding: .ascii) == registeredRoute
        else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        guard let version = values[1].first else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        value.protocolVersion = version
        return value
    }

    public static func verifySignature(publicKey: String, signature: String, envelope: DeviceEnrollmentCommitmentSignedEnvelopeV1) throws -> Bool {
        try verifyFramedSignature(publicKey: publicKey, signature: signature, preimage: buildSignedBytes(envelope))
    }

    static func verifyFramedSignature(publicKey: String, signature: String, preimage: @autoclosure () throws -> Data) throws -> Bool {
        let key = try P256.Signing.PublicKey(x963Representation: DeviceAuthenticationProtocolV2.validateP256PublicKey(publicKey))
        let raw = try DeviceAuthenticationProtocolV2.validateP1363Signature(signature)
        let value = try P256.Signing.ECDSASignature(rawRepresentation: raw)
        return key.isValidSignature(value, for: try preimage())
    }

    public static func decodeChallengeTransport(_ data: Data) throws -> [String: Any] { try decode(data, challenge: true) }
    public static func decodeSubmissionTransport(_ data: Data) throws -> [String: Any] { try decode(data, challenge: false) }
    public static func decodePlatformPrefixProposal(_ data: Data) throws -> DeviceEnrollmentPlatformPrefixProposalV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes), maximumNestingDepth: Int(DeviceEnrollmentCommitmentV1Limits.nestingDepth),
                maximumNodes: Int(DeviceEnrollmentCommitmentV1Limits.aggregateJsonNodes))
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any], Set(object.keys) == Set(["platform", "homebrewPrefix"]) else {
                throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
            }
            let value = DeviceEnrollmentPlatformPrefixProposalV1(platform: text(object, "platform"), homebrewPrefix: text(object, "homebrewPrefix"))
            try validatePlatformPrefix(value.platform, value.homebrewPrefix)
            return value
        } catch { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
    }

    private static func decode(_ data: Data, challenge: Bool) throws -> [String: Any] {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes), maximumNestingDepth: Int(DeviceEnrollmentCommitmentV1Limits.nestingDepth),
                maximumNodes: Int(DeviceEnrollmentCommitmentV1Limits.aggregateJsonNodes))
            guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
            let keys =
                challenge
                ? [
                    "messageType", "protocolVersion", "instanceId", "proofKind", "challenge", "challengeId", "deviceId", "keyId", "deviceAuthorityVersion", "expectedPolicyKeyEpoch",
                    "platform", "homebrewPrefix", "method", "registeredRoute", "issuedAt", "expiresAt", "bodyDigest",
                ]
                : [
                    "messageType", "protocolVersion", "challenge", "challengeId", "deviceId", "keyId", "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "platform", "homebrewPrefix",
                    "bodyDigest", "signature",
                ]
            guard Set(value.keys) == Set(keys), number(value, "protocolVersion") == DeviceEnrollmentCommitmentV1Limits.protocolVersion else {
                throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
            }
            if challenge {
                guard value["messageType"] as? String == "enrollment-commitment-challenge" else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
                _ = try buildSignedBytes(envelope(value))
            } else {
                guard value["messageType"] as? String == "enrollment-commitment-submission" else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
                for key in ["challengeId", "deviceId", "keyId"] { _ = try uuid(text(value, key)) }
                _ = try fixed(text(value, "challenge"), DeviceEnrollmentCommitmentV1Limits.challengeBytes)
                _ = try fixed(text(value, "bodyDigest"), DeviceEnrollmentCommitmentV1Limits.digestBytes)
                try positive(number(value, "deviceAuthorityVersion"))
                if !(value["expectedPolicyKeyEpoch"] is NSNull) { try positive(number(value, "expectedPolicyKeyEpoch")) }
                try validatePlatformPrefix(text(value, "platform"), text(value, "homebrewPrefix"))
                _ = try DeviceAuthenticationProtocolV2.validateP1363Signature(text(value, "signature"))
            }
            return value
        } catch { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
    }
    fileprivate static func envelope(_ value: [String: Any]) throws -> DeviceEnrollmentCommitmentSignedEnvelopeV1 {
        let epoch = value["expectedPolicyKeyEpoch"] is NSNull ? nil : number(value, "expectedPolicyKeyEpoch")
        let result = DeviceEnrollmentCommitmentSignedEnvelopeV1(
            instanceId: text(value, "instanceId"), challenge: text(value, "challenge"), challengeId: text(value, "challengeId"), deviceId: text(value, "deviceId"),
            keyId: text(value, "keyId"), deviceAuthorityVersion: number(value, "deviceAuthorityVersion"), expectedPolicyKeyEpoch: epoch, platform: text(value, "platform"),
            homebrewPrefix: text(value, "homebrewPrefix"), issuedAt: number(value, "issuedAt"), expiresAt: number(value, "expiresAt"), bodyDigest: text(value, "bodyDigest"))
        guard text(value, "proofKind") == proofKind, text(value, "method") == method, text(value, "registeredRoute") == registeredRoute else {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
        return result
    }
    private static func validate(_ value: DeviceEnrollmentCommitmentSignedEnvelopeV1) throws {
        guard value.protocolVersion == UInt8(DeviceEnrollmentCommitmentV1Limits.protocolVersion) else {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
        try validateCommonFields(value)
        try validatePlatformPrefix(value.platform, value.homebrewPrefix)
    }

    fileprivate static func validateCommonFields(_ value: DeviceEnrollmentCommitmentSignedEnvelopeV1) throws {
        guard value.proofKind == proofKind, value.method == method, value.registeredRoute == registeredRoute, value.issuedAt >= DeviceEnrollmentCommitmentV1Limits.minimumUnixSeconds,
            value.expiresAt > value.issuedAt, value.expiresAt <= DeviceEnrollmentCommitmentV1Limits.maximumUnixSeconds
        else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        try positive(value.deviceAuthorityVersion)
        if let epoch = value.expectedPolicyKeyEpoch { try positive(epoch) }
        _ = try uuid(value.instanceId)
        _ = try uuid(value.challengeId)
        _ = try uuid(value.deviceId)
        _ = try uuid(value.keyId)
        _ = try fixed(value.challenge, DeviceEnrollmentCommitmentV1Limits.challengeBytes)
        _ = try fixed(value.bodyDigest, DeviceEnrollmentCommitmentV1Limits.digestBytes)
    }
    private static func validatePlatformPrefix(_ platform: String, _ prefix: String) throws {
        guard platform == "macos" || platform == "linux", !(platform == "macos" && prefix != "/opt/homebrew"), !(platform == "linux" && prefix == "/opt/homebrew"),
            prefix.utf8.count <= Int(DeviceEnrollmentCommitmentV1Limits.homebrewPrefixUtf8Bytes), prefix.count >= 2, prefix.first == "/", prefix.last != "/", !prefix.contains("//")
        else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        for component in prefix.dropFirst().split(separator: "/", omittingEmptySubsequences: false) {
            guard !component.isEmpty, component != ".", component != "..",
                !component.unicodeScalars.contains(where: { $0.value == 0 || $0.value < 0x20 || ($0.value >= 0x7f && $0.value <= 0x9f) })
            else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        }
    }
    static func positive(_ value: UInt64) throws {
        guard value >= DeviceEnrollmentCommitmentV1Limits.minimumPositiveInteger, value <= DeviceEnrollmentCommitmentV1Limits.maximumSafeInteger else {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
    }
    private static func text(_ value: [String: Any], _ key: String) -> String { value[key] as? String ?? "" }
    private static func number(_ value: [String: Any], _ key: String) -> UInt64 {
        guard let number = value[key] as? NSNumber, String(cString: number.objCType) != "c" else { return .max }
        return number.uint64Value
    }
    static func fixed(_ value: String, _ size: UInt64) throws -> Data { try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(value, expectedByteCount: Int(size)) }
    static func encodedFixed(_ value: Data, _ size: UInt64) throws -> String {
        guard value.count == Int(size) else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(value)
    }
    static func utf8(_ value: Data) throws -> String {
        guard let result = String(data: value, encoding: .utf8) else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        return result
    }
    static func uuid(_ value: String) throws -> Data {
        let pattern = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
        guard fullyMatches(value, pattern) else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        return try Data(hex: value.replacingOccurrences(of: "-", with: ""))
    }
    static func uuidText(_ data: Data) throws -> String {
        guard data.count == Int(DeviceEnrollmentCommitmentV1Limits.uuidBytes) else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        let h = data.map { String(format: "%02x", $0) }.joined()
        return "\(h.prefix(8))-\(h.dropFirst(8).prefix(4))-\(h.dropFirst(12).prefix(4))-\(h.dropFirst(16).prefix(4))-\(h.dropFirst(20))"
    }
    static func integer(_ value: UInt64) throws -> Data {
        var output = Data(repeating: 0, count: Int(DeviceEnrollmentCommitmentV1Limits.unsignedIntegerFrameBytes))
        var value = value
        for index in output.indices.reversed() {
            output[index] = UInt8(truncatingIfNeeded: value)
            value >>= 8
        }
        guard value == 0 else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        return output
    }
    static func readInteger(_ data: Data) throws -> UInt64 {
        guard data.count == Int(DeviceEnrollmentCommitmentV1Limits.unsignedIntegerFrameBytes) else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        let value = data.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard value <= DeviceEnrollmentCommitmentV1Limits.maximumSafeInteger else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        return value
    }
    static func frame(_ values: [Data]) throws -> Data {
        var output = Data()
        for value in values {
            var length = value.count
            var encoded = Data(repeating: 0, count: Int(DeviceEnrollmentCommitmentV1Limits.frameLengthBytes))
            for index in encoded.indices.reversed() {
                encoded[index] = UInt8(truncatingIfNeeded: length)
                length >>= 8
            }
            guard length == 0 else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
            output.append(encoded)
            output.append(value)
        }
        return output
    }
    static func parseFrames(_ data: Data, maximumCount: Int = Int(DeviceEnrollmentCommitmentV1Limits.signedFrames)) throws -> [Data] {
        var output: [Data] = []
        var offset = data.startIndex
        let header = Int(DeviceEnrollmentCommitmentV1Limits.frameLengthBytes)
        while offset < data.endIndex {
            guard output.count < maximumCount, offset + header <= data.endIndex else {
                throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
            }
            let length = data[offset..<offset + header].reduce(0) { $0 * 256 + Int($1) }
            offset += header
            guard offset + length <= data.endIndex else {
                throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
            }
            output.append(data[offset..<offset + length])
            offset += length
        }
        return output
    }
}

/// The six UUIDs carried by the paired proposal. The encoder supplies its three fixed literals.
public struct DeviceEnrollmentReaderPairProposalV1: Equatable, Sendable {
    public static let schemaID = "urn:brewmdm:protocol:device-enrollment-reader-pair-proposal:v1"
    public let authenticationGeneration: String
    public let claimId: String
    public let deviceId: String
    public let enrolmentId: String
    public let instanceId: String
    public let keyId: String

    public init(
        authenticationGeneration: String, claimId: String, deviceId: String,
        enrolmentId: String, instanceId: String, keyId: String
    ) {
        self.authenticationGeneration = authenticationGeneration
        self.claimId = claimId
        self.deviceId = deviceId
        self.enrolmentId = enrolmentId
        self.instanceId = instanceId
        self.keyId = keyId
    }
}

extension DeviceEnrollmentCommitmentProtocolV1 {
    private static let readerPairPlatform = "macos"
    private static let readerPairHomebrewPrefix = "/opt/homebrew"
    private static let readerPairMemberNames = Set(
        [
            "authenticationGeneration", "claimId", "deviceId", "enrolmentId", "homebrewPrefix",
            "instanceId", "keyId", "platform", "schemaId",
        ].map { Data($0.utf8) })

    /// Encode the one byte representation of a paired proposal.
    public static func encodePairedProposal(_ value: DeviceEnrollmentReaderPairProposalV1) throws -> Data {
        for id in [
            value.authenticationGeneration, value.claimId, value.deviceId,
            value.enrolmentId, value.instanceId, value.keyId,
        ] {
            guard id != "00000000-0000-0000-0000-000000000000" else {
                throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
            }
            _ = try uuid(id)
        }
        try validatePlatformPrefix(readerPairPlatform, readerPairHomebrewPrefix)
        // Interpolate only validated ASCII UUIDs and fixed literals in wire order.
        let raw = Data(
            (#"{"authenticationGeneration":"\#(value.authenticationGeneration)","claimId":"\#(value.claimId)","deviceId":"\#(value.deviceId)","enrolmentId":"\#(value.enrolmentId)","#
                + #""homebrewPrefix":"\#(readerPairHomebrewPrefix)","instanceId":"\#(value.instanceId)","keyId":"\#(value.keyId)","#
                + #""platform":"\#(readerPairPlatform)","schemaId":"\#(DeviceEnrollmentReaderPairProposalV1.schemaID)"}"#).utf8)
        guard raw.count <= Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes) else {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
        return raw
    }

    /// Accept only exact canonical paired bytes, without falling back to either ordinary revision.
    public static func decodePairedProposal(_ raw: Data) throws -> DeviceEnrollmentReaderPairProposalV1 {
        do {
            try StrictJSONPreflight.validate(
                raw, maximumBytes: Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes),
                maximumNestingDepth: Int(DeviceEnrollmentCommitmentV1Limits.nestingDepth),
                maximumNodes: Int(DeviceEnrollmentCommitmentV1Limits.aggregateJsonNodes),
                exactRootObjectMemberNames: readerPairMemberNames
            )
            guard let fields = try JSONSerialization.jsonObject(with: raw) as? [String: String],
                let generation = fields["authenticationGeneration"], let claimId = fields["claimId"],
                let deviceId = fields["deviceId"], let enrolmentId = fields["enrolmentId"],
                let instanceId = fields["instanceId"], let keyId = fields["keyId"]
            else {
                throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
            }
            let value = DeviceEnrollmentReaderPairProposalV1(
                authenticationGeneration: generation, claimId: claimId, deviceId: deviceId,
                enrolmentId: enrolmentId, instanceId: instanceId, keyId: keyId
            )
            guard try encodePairedProposal(value) == raw else {
                throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
            }
            return value
        } catch {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
    }

    /// Validate the proposal and hash the original bytes.
    public static func pairedProposalDigest(_ raw: Data) throws -> String {
        _ = try decodePairedProposal(raw)
        return hashPairedProposal(raw)
    }

    private static func hashPairedProposal(_ raw: Data) -> String {
        DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(Data(BrewMDMCryptoSHA256.hash(data: raw)))
    }

    /// Compare independently held UUIDs and the v1 signed envelope in an explicitly paired context.
    /// This does not check a signature, a live challenge, staging, installation or authority.
    public static func matchPairedCommitment(
        _ raw: Data, envelope: DeviceEnrollmentCommitmentSignedEnvelopeV1,
        expected: DeviceEnrollmentReaderPairProposalV1
    ) throws {
        let value = try decodePairedProposal(raw)
        guard value == expected, envelope.expectedPolicyKeyEpoch != nil,
            envelope.instanceId == value.instanceId, envelope.deviceId == value.deviceId,
            envelope.keyId == value.keyId, envelope.platform == readerPairPlatform,
            envelope.homebrewPrefix == readerPairHomebrewPrefix,
            envelope.bodyDigest == hashPairedProposal(raw)
        else {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
        do {
            try validate(envelope)
        } catch {
            throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol
        }
    }
}

/// The custody declaration is bound by a signature, not independently attested.
public struct DeviceEnrollmentCommitmentSignedEnvelopeV2: Equatable, Sendable {
    /// The fields common to both revisions, with `protocolVersion` set to v2.
    public let signedFields: DeviceEnrollmentCommitmentSignedEnvelopeV1
    public let deviceIdentityCustody: String

    public init(signedFields: DeviceEnrollmentCommitmentSignedEnvelopeV1, deviceIdentityCustody: String) {
        self.signedFields = signedFields
        self.deviceIdentityCustody = deviceIdentityCustody
    }
}

public enum DeviceEnrollmentCommitmentProtocolV2 {
    private typealias Shared = DeviceEnrollmentCommitmentProtocolV1
    private typealias Limits = DeviceEnrollmentCommitmentV2Limits
    private static let custodyFrameIndex = 11
    private static let commonKeys: Set<String> = [
        "messageType", "protocolVersion", "challenge", "challengeId", "deviceId", "keyId",
        "deviceAuthorityVersion", "expectedPolicyKeyEpoch", "platform", "deviceIdentityCustody",
        "homebrewPrefix", "bodyDigest",
    ]

    public static func buildSignedBytes(_ value: DeviceEnrollmentCommitmentSignedEnvelopeV2) throws -> Data {
        let fields = value.signedFields
        guard fields.protocolVersion == Limits.protocolVersion else { throw invalid() }
        try validateTriple(fields.platform, value.deviceIdentityCustody, fields.homebrewPrefix)
        try Shared.validateCommonFields(fields)
        var frames = try Shared.envelopeFrames(fields)
        frames.insert(Data(value.deviceIdentityCustody.utf8), at: custodyFrameIndex)
        return try Shared.frame(frames)
    }

    /// Parse only the v2 commitment layout; never retry as the predecessor.
    public static func parseSignedBytes(_ data: Data) throws -> DeviceEnrollmentCommitmentSignedEnvelopeV2 {
        var frames = try Shared.parseFrames(data, maximumCount: Limits.signedFrames)
        guard frames.count == Limits.signedFrames, frames[0] == Data(Shared.domain.utf8),
            frames[1] == Data([Limits.protocolVersion])
        else { throw invalid() }
        let custody = try Shared.utf8(frames.remove(at: custodyFrameIndex))
        let envelope = DeviceEnrollmentCommitmentSignedEnvelopeV2(
            signedFields: try Shared.envelopeFromFrames(frames), deviceIdentityCustody: custody
        )
        guard try buildSignedBytes(envelope) == data else { throw invalid() }
        return envelope
    }

    public static func verifySignature(publicKey: String, signature: String, envelope: DeviceEnrollmentCommitmentSignedEnvelopeV2) throws -> Bool {
        try Shared.verifyFramedSignature(publicKey: publicKey, signature: signature, preimage: buildSignedBytes(envelope))
    }

    public static func decodeChallengeTransport(_ data: Data) throws -> DeviceEnrollmentCommitmentSignedEnvelopeV2 {
        let fields = try decode(data, challenge: true)
        guard let custody = fields["deviceIdentityCustody"] as? String else { throw invalid() }
        do {
            let envelope = DeviceEnrollmentCommitmentSignedEnvelopeV2(
                signedFields: try JSONDecoder().decode(DeviceEnrollmentCommitmentSignedEnvelopeV1.self, from: data),
                deviceIdentityCustody: custody
            )
            _ = try buildSignedBytes(envelope)
            return envelope
        } catch { throw invalid() }
    }

    public static func decodeSubmissionTransport(_ data: Data) throws -> [String: Any] {
        let value = try decode(data, challenge: false)
        do {
            let fields = try JSONDecoder().decode(SubmissionFields.self, from: data)
            guard fields.protocolVersion == Limits.protocolVersion else { throw invalid() }
            try validateTriple(fields.platform, fields.deviceIdentityCustody, fields.homebrewPrefix)
            for identifier in [fields.challengeId, fields.deviceId, fields.keyId] { _ = try Shared.uuid(identifier) }
            _ = try Shared.fixed(fields.challenge, DeviceEnrollmentCommitmentV1Limits.challengeBytes)
            _ = try Shared.fixed(fields.bodyDigest, DeviceEnrollmentCommitmentV1Limits.digestBytes)
            try Shared.positive(fields.deviceAuthorityVersion)
            if let epoch = fields.expectedPolicyKeyEpoch { try Shared.positive(epoch) }
            _ = try DeviceAuthenticationProtocolV2.validateP1363Signature(fields.signature)
            return value
        } catch { throw invalid() }
    }

    private static func decode(_ data: Data, challenge: Bool) throws -> [String: Any] {
        do {
            let keys = commonKeys.union(challenge ? ["instanceId", "proofKind", "method", "registeredRoute", "issuedAt", "expiresAt"] : ["signature"])
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes),
                maximumNestingDepth: Int(DeviceEnrollmentCommitmentV1Limits.nestingDepth),
                maximumNodes: Int(DeviceEnrollmentCommitmentV1Limits.aggregateJsonNodes),
                canonicalUnsignedIntegersEverywhere: true,
                exactRootObjectMemberNames: Set(keys.map { Data($0.utf8) })
            )
            let type = challenge ? "enrollment-commitment-challenge" : "enrollment-commitment-submission"
            guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                value["messageType"] as? String == type
            else { throw invalid() }
            return value
        } catch { throw invalid() }
    }

    private static func validateTriple(_ platform: String, _ custody: String, _ prefix: String) throws {
        guard custody.utf8.count <= Limits.deviceIdentityCustodyUtf8Bytes,
            prefix.utf8.count <= Int(DeviceEnrollmentCommitmentV1Limits.homebrewPrefixUtf8Bytes),
            matchesCommitmentV2Row(platform, custody, prefix)
        else { throw invalid() }
    }

    private static func invalid() -> DeviceEnrollmentCommitmentProtocolError { .invalidProtocol }

    private struct SubmissionFields: Decodable {
        let protocolVersion: UInt8
        let challenge: String
        let challengeId: String
        let deviceId: String
        let keyId: String
        let deviceAuthorityVersion: UInt64
        let expectedPolicyKeyEpoch: UInt64?
        let platform: String
        let deviceIdentityCustody: String
        let homebrewPrefix: String
        let bodyDigest: String
        let signature: String
    }
}

extension Data {
    fileprivate init(hex: String) throws {
        guard hex.count.isMultiple(of: 2) else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
        self.init()
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
            append(byte)
            index = next
        }
    }
}
