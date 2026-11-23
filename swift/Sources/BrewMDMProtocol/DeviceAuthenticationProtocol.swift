#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public enum DeviceAuthenticationProofKindV1: String, Sendable {
    case enrollmentKeyPossession = "enrollment-key-possession"
    case deviceSession = "device-session"
}

public struct DeviceAuthenticationSignedEnvelopeV1: Equatable, Sendable {
    public let protocolVersion: UInt8 = 1
    public var proofKind: DeviceAuthenticationProofKindV1
    public var challenge: String
    public var challengeId: String
    public var deviceId: String
    public var keyId: String
    public var method: String
    public var registeredRoute: String
    public var issuedAt: UInt64
    public var expiresAt: UInt64
    public var bodyDigest: String

    public init(
        proofKind: DeviceAuthenticationProofKindV1,
        challenge: String,
        challengeId: String,
        deviceId: String,
        keyId: String,
        method: String,
        registeredRoute: String,
        issuedAt: UInt64,
        expiresAt: UInt64,
        bodyDigest: String
    ) {
        self.proofKind = proofKind
        self.challenge = challenge
        self.challengeId = challengeId
        self.deviceId = deviceId
        self.keyId = keyId
        self.method = method
        self.registeredRoute = registeredRoute
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.bodyDigest = bodyDigest
    }
}

public enum DeviceAuthenticationProtocolError: String, Error, Sendable {
    case invalidBase64URL = "invalid-base64url"
    case invalidPublicKey = "invalid-public-key"
    case invalidSignature = "invalid-signature"
    case invalidEnvelope = "invalid-envelope"
    case invalidJSON = "invalid-json"
    case duplicateKey = "duplicate-key"
    case limitExceeded = "limit-exceeded"
    case invalidTransport = "invalid-transport"
}

public enum DeviceAuthenticationProtocolV1 {
    public static let domain = "brewmdm.device-authentication"

    private static let maximumUnixSeconds: UInt64 = 253_402_300_799
    private static let p256Order = try! Data(
        strictHex: "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551"
    )
    private static let p256LowSMaximum = try! Data(
        strictHex: "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8"
    )

    public static func encodeCanonicalBase64URL(_ bytes: Data) -> String {
        bytes.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    public static func decodeCanonicalBase64URL(
        _ value: String,
        expectedByteCount: Int
    ) throws -> Data {
        guard !value.isEmpty, value.utf8.allSatisfy(isBase64URLByte) else {
            throw DeviceAuthenticationProtocolError.invalidBase64URL
        }
        let remainder = value.utf8.count % 4
        guard remainder != 1 else {
            throw DeviceAuthenticationProtocolError.invalidBase64URL
        }
        let translated = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
            + String(repeating: "=", count: (4 - remainder) % 4)
        guard let decoded = Data(base64Encoded: translated),
              decoded.count == expectedByteCount,
              encodeCanonicalBase64URL(decoded) == value
        else {
            throw DeviceAuthenticationProtocolError.invalidBase64URL
        }
        return decoded
    }

    @discardableResult
    public static func validateP256PublicKey(_ value: String) throws -> Data {
        let bytes = try decodeCanonicalBase64URL(value, expectedByteCount: 65)
        guard bytes.first == 0x04 else {
            throw DeviceAuthenticationProtocolError.invalidPublicKey
        }
        do {
            _ = try P256.Signing.PublicKey(x963Representation: bytes)
        } catch {
            throw DeviceAuthenticationProtocolError.invalidPublicKey
        }
        return bytes
    }

    @discardableResult
    public static func validateP1363Signature(_ value: String) throws -> Data {
        let bytes = try decodeCanonicalBase64URL(value, expectedByteCount: 64)
        let r = bytes.prefix(32)
        let s = bytes.suffix(32)
        guard !isZero(r), compareUnsigned(r, p256Order) < 0,
              !isZero(s), compareUnsigned(s, p256Order) < 0,
              compareUnsigned(s, p256LowSMaximum) <= 0
        else {
            throw DeviceAuthenticationProtocolError.invalidSignature
        }
        return bytes
    }

    public static func normalizeP1363Signature(_ value: String) throws -> String {
        var bytes = try decodeCanonicalBase64URL(value, expectedByteCount: 64)
        let r = bytes.prefix(32)
        let s = bytes.suffix(32)
        guard !isZero(r), compareUnsigned(r, p256Order) < 0,
              !isZero(s), compareUnsigned(s, p256Order) < 0
        else {
            throw DeviceAuthenticationProtocolError.invalidSignature
        }
        if compareUnsigned(s, p256LowSMaximum) > 0 {
            bytes.replaceSubrange(32..<64, with: subtractUnsigned(p256Order, Data(s)))
        }
        let encoded = encodeCanonicalBase64URL(bytes)
        _ = try validateP1363Signature(encoded)
        return encoded
    }

    public static func buildSignedBytes(
        _ envelope: DeviceAuthenticationSignedEnvelopeV1
    ) throws -> Data {
        try validate(envelope)
        let frames = try [
            Data(domain.utf8),
            Data([1]),
            Data(envelope.proofKind.rawValue.utf8),
            decodeCanonicalBase64URL(envelope.challenge, expectedByteCount: 32),
            decodeUUID(envelope.challengeId),
            decodeUUID(envelope.deviceId),
            decodeUUID(envelope.keyId),
            Data(envelope.method.utf8),
            Data(envelope.registeredRoute.utf8),
            encodeUnsigned64(envelope.issuedAt),
            encodeUnsigned64(envelope.expiresAt),
            decodeCanonicalBase64URL(envelope.bodyDigest, expectedByteCount: 32),
        ]
        var output = Data()
        output.reserveCapacity(frames.reduce(0) { $0 + 2 + $1.count })
        for frame in frames {
            guard frame.count <= Int(UInt16.max) else {
                throw DeviceAuthenticationProtocolError.invalidEnvelope
            }
            output.append(UInt8(frame.count >> 8))
            output.append(UInt8(frame.count & 0xFF))
            output.append(frame)
        }
        return output
    }

    public static func parseSignedBytes(_ bytes: Data) throws -> DeviceAuthenticationSignedEnvelopeV1 {
        var reader = FrameReader(data: bytes)
        let domainFrame = try reader.next()
        let version = try reader.next()
        let proofKindFrame = try reader.next()
        let challenge = try reader.next()
        let challengeId = try reader.next()
        let deviceId = try reader.next()
        let keyId = try reader.next()
        let methodFrame = try reader.next()
        let routeFrame = try reader.next()
        let issuedAt = try reader.next()
        let expiresAt = try reader.next()
        let bodyDigest = try reader.next()
        guard reader.isAtEnd,
              try decodeASCII(domainFrame) == domain,
              version == Data([1]),
              let proofKind = DeviceAuthenticationProofKindV1(
                  rawValue: try decodeASCII(proofKindFrame)
              )
        else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }

        let envelope = DeviceAuthenticationSignedEnvelopeV1(
            proofKind: proofKind,
            challenge: try encodeFixed(challenge, byteCount: 32),
            challengeId: try encodeUUID(challengeId),
            deviceId: try encodeUUID(deviceId),
            keyId: try encodeUUID(keyId),
            method: try decodeASCII(methodFrame),
            registeredRoute: try decodeASCII(routeFrame),
            issuedAt: try decodeUnsigned64(issuedAt),
            expiresAt: try decodeUnsigned64(expiresAt),
            bodyDigest: try encodeFixed(bodyDigest, byteCount: 32)
        )
        try validate(envelope)
        return envelope
    }

    public static func isFresh(
        _ envelope: DeviceAuthenticationSignedEnvelopeV1,
        serverUnixSeconds: UInt64
    ) throws -> Bool {
        try validate(envelope)
        guard serverUnixSeconds <= maximumUnixSeconds else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        return serverUnixSeconds >= envelope.issuedAt && serverUnixSeconds < envelope.expiresAt
    }

    public static func verifySignature(
        publicKey: String,
        signature: String,
        envelope: DeviceAuthenticationSignedEnvelopeV1
    ) throws -> Bool {
        do {
            let keyBytes = try validateP256PublicKey(publicKey)
            let signatureBytes = try validateP1363Signature(signature)
            let key = try P256.Signing.PublicKey(x963Representation: keyBytes)
            let p1363 = try P256.Signing.ECDSASignature(rawRepresentation: signatureBytes)
            let signedBytes = try buildSignedBytes(envelope)
            return key.isValidSignature(p1363, for: signedBytes)
        } catch DeviceAuthenticationProtocolError.invalidEnvelope {
            return false
        }
    }

    public static func decodeEnrollmentTransport(_ data: Data) throws -> [String: Any] {
        let value = try decodeTransportJSON(data, maximumBytes: DeviceAuthenticationLimitsV1.enrollmentIngressBytes)
        try validateEnrollmentTransport(value)
        return value
    }

    public static func decodeAuthenticationTransport(_ data: Data) throws -> [String: Any] {
        let value = try decodeTransportJSON(data, maximumBytes: DeviceAuthenticationLimitsV1.authenticationIngressBytes)
        try validateAuthenticationTransport(value)
        return value
    }

    private static func validate(_ envelope: DeviceAuthenticationSignedEnvelopeV1) throws {
        _ = try decodeCanonicalBase64URL(envelope.challenge, expectedByteCount: 32)
        _ = try decodeUUID(envelope.challengeId)
        _ = try decodeUUID(envelope.deviceId)
        _ = try decodeUUID(envelope.keyId)
        let methodBytes = Array(envelope.method.utf8)
        guard !methodBytes.isEmpty, methodBytes.count <= 16,
              methodBytes.allSatisfy({ $0 >= 0x41 && $0 <= 0x5A })
        else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        let routeBytes = Array(envelope.registeredRoute.utf8)
        guard !routeBytes.isEmpty, routeBytes.count <= 128, routeBytes.first == 0x2F,
              routeBytes.dropFirst().allSatisfy(isRouteByte),
              envelope.issuedAt <= maximumUnixSeconds,
              envelope.expiresAt <= maximumUnixSeconds,
              envelope.expiresAt > envelope.issuedAt
        else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        let registeredRoute = envelope.proofKind == .enrollmentKeyPossession
            ? "/agent/v1/enrollment/complete" : "/agent/v1/authentication/session"
        guard envelope.method == "POST", envelope.registeredRoute == registeredRoute else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        _ = try decodeCanonicalBase64URL(envelope.bodyDigest, expectedByteCount: 32)
    }

    private static func decodeTransportJSON(
        _ data: Data,
        maximumBytes: Int
    ) throws -> [String: Any] {
        guard data.count <= maximumBytes else {
            throw DeviceAuthenticationProtocolError.limitExceeded
        }
        guard String(data: data, encoding: .utf8) != nil else {
            throw DeviceAuthenticationProtocolError.invalidJSON
        }
        var preflight = DeviceJSONPreflight(bytes: Array(data))
        try preflight.parseDocument()
        let decoded: Any
        do {
            decoded = try JSONSerialization.jsonObject(with: data)
        } catch {
            throw DeviceAuthenticationProtocolError.invalidJSON
        }
        guard let object = decoded as? [String: Any] else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        return object
    }

    private static func validateEnrollmentTransport(_ value: [String: Any]) throws {
        let type = try text(value, "messageType", maximumBytes: 64)
        guard integer(value, "protocolVersion") == 1 else { throw invalidTransport() }
        switch type {
        case "interactive-claim-initiation":
            try exactKeys(value, ["messageType", "protocolVersion", "proposedDeviceName", "proposedPlacement", "publicKey"])
            _ = try text(value, "proposedDeviceName", maximumBytes: 128)
            try nullableText(value, "proposedPlacement", maximumBytes: 256)
            _ = try validateP256PublicKey(text(value, "publicKey", maximumBytes: 87))
        case "interactive-claim-created":
            try exactKeys(value, ["messageType", "protocolVersion", "claimId", "claimSecret", "locatorCode", "verificationUri", "expiresAt"] + enrollmentProofKeys(expiry: "challengeExpiresAt"))
            try uuid(value, "claimId")
            _ = try decodeCanonicalBase64URL(text(value, "claimSecret", maximumBytes: 43), expectedByteCount: 32)
            guard try fullyMatches(text(value, "locatorCode", maximumBytes: 8), "^[0-9A-HJKMNP-TV-Z]{8}$") else { throw invalidTransport() }
            let verificationURI = try text(value, "verificationUri", maximumBytes: 2048)
            guard verificationURI.hasPrefix("https://"),
                  verificationURI.utf8.count > 8,
                  verificationURI.unicodeScalars.allSatisfy({
                      $0.value > 0x20 && !(0x7F...0x9F).contains($0.value)
                  })
            else { throw invalidTransport() }
            _ = try unix(value, "expiresAt")
            try validateEnrollmentProof(value, expiry: "challengeExpiresAt")
        case "claim-consumption-challenge":
            try exactKeys(value, ["messageType", "protocolVersion", "claimId"] + enrollmentProofKeys(expiry: "challengeExpiresAt"))
            try uuid(value, "claimId")
            try validateEnrollmentProof(value, expiry: "challengeExpiresAt")
        case "interactive-claim-status":
            try exactKeys(value, ["messageType", "protocolVersion", "claimId", "status", "expiresAt"])
            try uuid(value, "claimId")
            guard ["pending", "approved", "rejected", "expired", "consumed"].contains(try text(value, "status", maximumBytes: 16)) else { throw invalidTransport() }
            _ = try unix(value, "expiresAt")
        case "owner-approval-projection":
            try exactKeys(value, ["messageType", "protocolVersion", "claimId", "locatorCode", "organizationId", "deviceId", "keyId", "keyFingerprint", "approvedDeviceName", "approvedPlacement", "expiresAt"])
            for key in ["claimId", "organizationId", "deviceId", "keyId"] { try uuid(value, key) }
            _ = try decodeCanonicalBase64URL(text(value, "keyFingerprint", maximumBytes: 43), expectedByteCount: 32)
            guard try fullyMatches(text(value, "locatorCode", maximumBytes: 8), "^[0-9A-HJKMNP-TV-Z]{8}$") else { throw invalidTransport() }
            _ = try text(value, "approvedDeviceName", maximumBytes: 128)
            try nullableText(value, "approvedPlacement", maximumBytes: 256)
            _ = try unix(value, "expiresAt")
        case "enrollment-completion":
            try exactKeys(value, ["messageType", "protocolVersion", "claimId", "claimSecret", "challengeId", "deviceId", "keyId", "signature"])
            for key in ["claimId", "challengeId", "deviceId", "keyId"] { try uuid(value, key) }
            _ = try decodeCanonicalBase64URL(text(value, "claimSecret", maximumBytes: 43), expectedByteCount: 32)
            _ = try validateP1363Signature(text(value, "signature", maximumBytes: 86))
        default:
            throw invalidTransport()
        }
    }

    private static func validateAuthenticationTransport(_ value: [String: Any]) throws {
        let type = try text(value, "messageType", maximumBytes: 64)
        guard integer(value, "protocolVersion") == 1 else { throw invalidTransport() }
        switch type {
        case "proof-challenge":
            try exactKeys(value, ["messageType", "protocolVersion", "proofKind", "challenge", "challengeId", "deviceId", "keyId", "method", "registeredRoute", "issuedAt", "expiresAt", "bodyDigest"])
            try validateProof(value, expiry: "expiresAt")
        case "proof-submission":
            try exactKeys(value, ["messageType", "protocolVersion", "challengeId", "deviceId", "keyId", "signature", "bodyDigest"])
            for key in ["challengeId", "deviceId", "keyId"] { try uuid(value, key) }
            _ = try validateP1363Signature(text(value, "signature", maximumBytes: 86))
            _ = try decodeCanonicalBase64URL(text(value, "bodyDigest", maximumBytes: 43), expectedByteCount: 32)
        case "device-session":
            try exactKeys(value, ["messageType", "protocolVersion", "authorizationScheme", "sessionToken", "issuedAt", "idleExpiresAt", "expiresAt"])
            guard value["authorizationScheme"] as? String == "Bearer" else { throw invalidTransport() }
            _ = try decodeCanonicalBase64URL(text(value, "sessionToken", maximumBytes: 43), expectedByteCount: 32)
            for key in ["issuedAt", "idleExpiresAt", "expiresAt"] { _ = try unix(value, key) }
        default:
            throw invalidTransport()
        }
    }

    private static func enrollmentProofKeys(expiry: String) -> [String] {
        ["proofKind", "challenge", "challengeId", "deviceId", "keyId", "method", "registeredRoute", "issuedAt", expiry, "bodyDigest"]
    }

    private static func validateEnrollmentProof(_ value: [String: Any], expiry: String) throws {
        guard value["proofKind"] as? String == DeviceAuthenticationProofKindV1.enrollmentKeyPossession.rawValue,
              value["method"] as? String == "POST",
              value["registeredRoute"] as? String == "/agent/v1/enrollment/complete"
        else { throw invalidTransport() }
        try validateProof(value, expiry: expiry)
    }

    private static func validateProof(_ value: [String: Any], expiry: String) throws {
        guard let kind = DeviceAuthenticationProofKindV1(rawValue: try text(value, "proofKind", maximumBytes: 25)) else { throw invalidTransport() }
        let envelope = DeviceAuthenticationSignedEnvelopeV1(
            proofKind: kind,
            challenge: try text(value, "challenge", maximumBytes: 43),
            challengeId: try text(value, "challengeId", maximumBytes: 36),
            deviceId: try text(value, "deviceId", maximumBytes: 36),
            keyId: try text(value, "keyId", maximumBytes: 36),
            method: try text(value, "method", maximumBytes: 16),
            registeredRoute: try text(value, "registeredRoute", maximumBytes: 128),
            issuedAt: try unix(value, "issuedAt"),
            expiresAt: try unix(value, expiry),
            bodyDigest: try text(value, "bodyDigest", maximumBytes: 43)
        )
        _ = try buildSignedBytes(envelope)
    }

    private static func exactKeys(_ value: [String: Any], _ expected: [String]) throws {
        guard Set(value.keys) == Set(expected) else { throw invalidTransport() }
    }

    private static func text(_ value: [String: Any], _ key: String, maximumBytes: Int) throws -> String {
        guard let field = value[key] as? String, !field.isEmpty,
              field.utf8.count <= maximumBytes,
              field.unicodeScalars.allSatisfy({ !($0.value <= 0x1F || (0x7F...0x9F).contains($0.value)) })
        else { throw invalidTransport() }
        return field
    }

    private static func nullableText(_ value: [String: Any], _ key: String, maximumBytes: Int) throws {
        if !(value[key] is NSNull) { _ = try text(value, key, maximumBytes: maximumBytes) }
    }

    private static func uuid(_ value: [String: Any], _ key: String) throws {
        _ = try decodeUUID(text(value, key, maximumBytes: 36))
    }

    private static func integer(_ value: [String: Any], _ key: String) -> Int? {
        guard let number = value[key] as? NSNumber,
              String(cString: number.objCType) != "c",
              number.doubleValue.rounded() == number.doubleValue
        else { return nil }
        return number.intValue
    }

    private static func unix(_ value: [String: Any], _ key: String) throws -> UInt64 {
        guard let number = value[key] as? NSNumber,
              String(cString: number.objCType) != "c",
              number.doubleValue.rounded() == number.doubleValue,
              number.doubleValue >= 0,
              number.doubleValue <= Double(maximumUnixSeconds)
        else { throw invalidTransport() }
        return number.uint64Value
    }

    private static func invalidTransport() -> DeviceAuthenticationProtocolError {
        .invalidTransport
    }

    private static func decodeUUID(_ value: String) throws -> Data {
        let bytes = Array(value.utf8)
        guard bytes.count == 36,
              [8, 13, 18, 23].allSatisfy({ bytes[$0] == 0x2D }),
              bytes.enumerated().allSatisfy({ index, byte in
                  [8, 13, 18, 23].contains(index) || isLowerHexByte(byte)
              })
        else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        return try Data(strictHex: value.replacingOccurrences(of: "-", with: ""))
    }

    private static func encodeUUID(_ bytes: Data) throws -> String {
        guard bytes.count == 16 else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        let hex = bytes.map { String(format: "%02x", $0) }.joined()
        return [
            String(hex.prefix(8)),
            String(hex.dropFirst(8).prefix(4)),
            String(hex.dropFirst(12).prefix(4)),
            String(hex.dropFirst(16).prefix(4)),
            String(hex.dropFirst(20)),
        ].joined(separator: "-")
    }

    private static func encodeUnsigned64(_ value: UInt64) -> Data {
        Data(stride(from: 56, through: 0, by: -8).map { shift in
            UInt8((value >> UInt64(shift)) & 0xFF)
        })
    }

    private static func decodeUnsigned64(_ bytes: Data) throws -> UInt64 {
        guard bytes.count == 8 else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        let value = bytes.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
        guard value <= maximumUnixSeconds else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        return value
    }

    private static func encodeFixed(_ bytes: Data, byteCount: Int) throws -> String {
        guard bytes.count == byteCount else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        return encodeCanonicalBase64URL(bytes)
    }

    private static func decodeASCII(_ bytes: Data) throws -> String {
        guard !bytes.isEmpty, bytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7E }),
              let value = String(data: bytes, encoding: .ascii)
        else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        return value
    }

    private static func isBase64URLByte(_ byte: UInt8) -> Bool {
        (byte >= 0x41 && byte <= 0x5A)
            || (byte >= 0x61 && byte <= 0x7A)
            || (byte >= 0x30 && byte <= 0x39)
            || byte == 0x2D || byte == 0x5F
    }

    private static func isLowerHexByte(_ byte: UInt8) -> Bool {
        (byte >= 0x30 && byte <= 0x39) || (byte >= 0x61 && byte <= 0x66)
    }

    private static func isRouteByte(_ byte: UInt8) -> Bool {
        (byte >= 0x61 && byte <= 0x7A)
            || (byte >= 0x30 && byte <= 0x39)
            || [0x2E, 0x5F, 0x7E, 0x2F, 0x7B, 0x7D, 0x2D].contains(byte)
    }

    private static func isZero<T: DataProtocol>(_ bytes: T) -> Bool {
        bytes.allSatisfy { $0 == 0 }
    }

    private static func compareUnsigned<L: DataProtocol, R: DataProtocol>(
        _ left: L,
        _ right: R
    ) -> Int {
        for (leftByte, rightByte) in zip(left, right) where leftByte != rightByte {
            return leftByte < rightByte ? -1 : 1
        }
        return left.count == right.count ? 0 : (left.count < right.count ? -1 : 1)
    }

    private static func subtractUnsigned(_ left: Data, _ right: Data) -> Data {
        var result = Array(left)
        let rightBytes = Array(right)
        var borrow = 0
        for index in stride(from: result.count - 1, through: 0, by: -1) {
            let difference = Int(result[index]) - Int(rightBytes[index]) - borrow
            if difference < 0 {
                result[index] = UInt8(difference + 256)
                borrow = 1
            } else {
                result[index] = UInt8(difference)
                borrow = 0
            }
        }
        precondition(borrow == 0)
        return Data(result)
    }
}

private struct FrameReader {
    let data: Data
    private(set) var offset = 0
    var isAtEnd: Bool { offset == data.count }

    mutating func next() throws -> Data {
        guard offset + 2 <= data.count else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        let length = Int(data[offset]) << 8 | Int(data[offset + 1])
        offset += 2
        guard offset + length <= data.count else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        defer { offset += length }
        return data.subdata(in: offset..<(offset + length))
    }
}

private extension Data {
    init(strictHex value: String) throws {
        guard value.count.isMultiple(of: 2) else {
            throw DeviceAuthenticationProtocolError.invalidEnvelope
        }
        self.init()
        reserveCapacity(value.count / 2)
        var index = value.startIndex
        while index < value.endIndex {
            let next = value.index(index, offsetBy: 2)
            guard let byte = UInt8(value[index..<next], radix: 16) else {
                throw DeviceAuthenticationProtocolError.invalidEnvelope
            }
            append(byte)
            index = next
        }
    }
}

private struct DeviceJSONPreflight {
    let bytes: [UInt8]
    var position = 0
    var aggregateNodes = 0

    mutating func parseDocument() throws {
        space()
        try value(containerDepth: 0)
        space()
        guard position == bytes.count else { throw invalid() }
    }

    private mutating func value(containerDepth: Int) throws {
        guard aggregateNodes < DeviceAuthenticationLimitsV1.aggregateJsonNodes else {
            throw DeviceAuthenticationProtocolError.limitExceeded
        }
        aggregateNodes += 1
        guard let current else { throw invalid() }
        switch current {
        case 0x7B:
            let nextDepth = containerDepth + 1
            guard nextDepth <= DeviceAuthenticationLimitsV1.nestingDepth else {
                throw DeviceAuthenticationProtocolError.limitExceeded
            }
            try object(containerDepth: nextDepth)
        case 0x5B:
            let nextDepth = containerDepth + 1
            guard nextDepth <= DeviceAuthenticationLimitsV1.nestingDepth else {
                throw DeviceAuthenticationProtocolError.limitExceeded
            }
            try array(containerDepth: nextDepth)
        case 0x22: _ = try string()
        case 0x74: try literal([0x74, 0x72, 0x75, 0x65])
        case 0x66: try literal([0x66, 0x61, 0x6C, 0x73, 0x65])
        case 0x6E: try literal([0x6E, 0x75, 0x6C, 0x6C])
        case 0x2D, 0x30...0x39: try number()
        default: throw invalid()
        }
    }

    private mutating func object(containerDepth: Int) throws {
        position += 1
        space()
        if take(0x7D) { return }
        var keys = Set<Data>()
        while true {
            let key = try string()
            guard keys.insert(key).inserted else {
                throw DeviceAuthenticationProtocolError.duplicateKey
            }
            space()
            guard take(0x3A) else { throw invalid() }
            space()
            try value(containerDepth: containerDepth)
            space()
            if take(0x7D) { return }
            guard take(0x2C) else { throw invalid() }
            space()
        }
    }

    private mutating func array(containerDepth: Int) throws {
        position += 1
        space()
        if take(0x5D) { return }
        while true {
            try value(containerDepth: containerDepth)
            space()
            if take(0x5D) { return }
            guard take(0x2C) else { throw invalid() }
            space()
        }
    }

    private mutating func string() throws -> Data {
        guard take(0x22) else { throw invalid() }
        var result: [UInt8] = []
        while let byte = current {
            position += 1
            switch byte {
            case 0x22: return Data(result)
            case 0x00...0x1F: throw invalid()
            case 0x5C:
                guard let escaped = current else { throw invalid() }
                position += 1
                switch escaped {
                case 0x22, 0x2F, 0x5C: result.append(escaped)
                case 0x62: result.append(0x08)
                case 0x66: result.append(0x0C)
                case 0x6E: result.append(0x0A)
                case 0x72: result.append(0x0D)
                case 0x74: result.append(0x09)
                case 0x75: try unicodeEscape(into: &result)
                default: throw invalid()
                }
            default: result.append(byte)
            }
        }
        throw invalid()
    }

    private mutating func unicodeEscape(into result: inout [UInt8]) throws {
        let first = try hexQuad()
        let scalar: UInt32
        if (0xD800...0xDBFF).contains(first) {
            guard take(0x5C), take(0x75) else { throw invalid() }
            let second = try hexQuad()
            guard (0xDC00...0xDFFF).contains(second) else { throw invalid() }
            scalar = 0x10000 + ((first - 0xD800) << 10) + second - 0xDC00
        } else {
            guard !(0xDC00...0xDFFF).contains(first) else { throw invalid() }
            scalar = first
        }
        guard let unicode = UnicodeScalar(scalar) else { throw invalid() }
        result.append(contentsOf: String(unicode).utf8)
    }

    private mutating func hexQuad() throws -> UInt32 {
        var value: UInt32 = 0
        for _ in 0..<4 {
            guard let byte = current else { throw invalid() }
            let digit: UInt32
            switch byte {
            case 0x30...0x39: digit = UInt32(byte - 0x30)
            case 0x41...0x46: digit = UInt32(byte - 0x41 + 10)
            case 0x61...0x66: digit = UInt32(byte - 0x61 + 10)
            default: throw invalid()
            }
            position += 1
            value = (value << 4) | digit
        }
        return value
    }

    private mutating func number() throws {
        let start = position
        if take(0x2D), current == nil { throw invalid() }
        if take(0x30) {
            if let current, (0x30...0x39).contains(current) { throw invalid() }
        } else {
            guard let firstDigit = current, (0x31...0x39).contains(firstDigit) else { throw invalid() }
            position += 1
            while let digit = current, (0x30...0x39).contains(digit) { position += 1 }
        }
        if take(0x2E) {
            guard let firstDigit = current, (0x30...0x39).contains(firstDigit) else { throw invalid() }
            while let digit = current, (0x30...0x39).contains(digit) { position += 1 }
        }
        if current == 0x65 || current == 0x45 {
            position += 1
            if current == 0x2B || current == 0x2D { position += 1 }
            guard let firstDigit = current, (0x30...0x39).contains(firstDigit) else { throw invalid() }
            while let digit = current, (0x30...0x39).contains(digit) { position += 1 }
        }
        guard position > start else { throw invalid() }
    }

    private mutating func literal(_ expected: [UInt8]) throws {
        guard position + expected.count <= bytes.count,
              Array(bytes[position..<(position + expected.count)]) == expected
        else { throw invalid() }
        position += expected.count
    }

    private mutating func space() {
        while let current, [0x20, 0x09, 0x0A, 0x0D].contains(current) { position += 1 }
    }

    private mutating func take(_ byte: UInt8) -> Bool {
        guard current == byte else { return false }
        position += 1
        return true
    }

    private var current: UInt8? { position < bytes.count ? bytes[position] : nil }
    private func invalid() -> DeviceAuthenticationProtocolError { .invalidJSON }
}
