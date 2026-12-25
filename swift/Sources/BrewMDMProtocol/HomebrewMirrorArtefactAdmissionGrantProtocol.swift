import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum HomebrewMirrorArtefactAdmissionGrantProtocolError: String, Error, Equatable, Sendable {
    case invalidEnvelope = "invalid-envelope"
    case invalidSignature = "invalid-signature"
    case invalidTrust = "invalid-trust"
    case expired = "expired"
    case futureIssued = "future-issued"
}

/// Strict decoder, encoder, 23-frame binary preimage builder and offline low-S
/// ES256 verifier for `homebrew-mirror-artefact-admission-grant:v1` (protocol
/// batch 2026-12-13).
public enum HomebrewMirrorArtefactAdmissionGrantProtocolV1 {
    private static let integerMembers: [String] = [
        "protocolVersion",
        "assignmentRevision",
        "signingKeyEpoch",
        "issuedAt",
        "expiresAt",
    ]

    // MARK: Decoding

    public static func decode(_ data: Data) throws -> HomebrewMirrorArtefactAdmissionGrantV1 {
        do {
            try preflight(data)
            let value = try JSONDecoder().decode(HomebrewMirrorArtefactAdmissionGrantV1.self, from: data)
            guard valid(value) else {
                throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
            }
            return value
        } catch {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
    }

    // MARK: Encoding

    public static func encode(_ value: HomebrewMirrorArtefactAdmissionGrantV1) throws -> Data {
        guard valid(value) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        let data = try encodeObject(
            HomebrewMirrorArtefactAdmissionGrantV1Schema.grantFields,
            [
                "schemaId": try encodeJSONString(value.schemaId),
                "protocolVersion": String(value.protocolVersion),
                "grantId": try encodeJSONString(value.grantId),
                "instanceId": try encodeJSONString(value.instanceId),
                "deviceId": try encodeJSONString(value.deviceId),
                "operationId": try encodeJSONString(value.operationId),
                "deliveryAttemptId": try encodeJSONString(value.deliveryAttemptId),
                "offerDigest": try encodeJSONString(value.offerDigest),
                "operation": try encodeJSONString(value.operation),
                "materialisationJobId": try encodeJSONString(value.materialisationJobId),
                "materialisationJobDigest": try encodeJSONString(value.materialisationJobDigest),
                "assignmentId": try encodeJSONString(value.assignmentId),
                "assignmentRevision": String(value.assignmentRevision),
                "assignmentDigest": try encodeJSONString(value.assignmentDigest),
                "materialisationPlanId": try encodeJSONString(value.materialisationPlanId),
                "materialisationPlanDigest": try encodeJSONString(value.materialisationPlanDigest),
                "formulaName": try encodeJSONString(value.formulaName),
                "bottleTag": try encodeJSONString(value.bottleTag),
                "artefactSha256": try encodeJSONString(value.artefactSha256),
                "mirrorUrl": try encodeJSONString(value.mirrorUrl),
                "signingKeyEpoch": String(value.signingKeyEpoch),
                "issuedAt": String(value.issuedAt),
                "expiresAt": String(value.expiresAt),
                "signature": try encodeJSONString(value.signature),
            ]
        )
        try preflight(data)
        return data
    }

    // MARK: Validation

    public static func valid(_ value: HomebrewMirrorArtefactAdmissionGrantV1) -> Bool {
        validUnsigned(value) && (try? decodeSignatureBytes(value.signature)) != nil
    }

    // MARK: Signed Binary Preimage

    /// Builds the exact 23-frame binary preimage covered by the ES256 signature.
    /// Validates every signed field (including the lifetime ceiling) without
    /// requiring `signature` to be populated.
    public static func buildSignedBytes(_ value: HomebrewMirrorArtefactAdmissionGrantV1) throws -> Data {
        guard validUnsigned(value) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        return try framed([
            Data(HomebrewMirrorArtefactAdmissionGrantV1Schema.domain.utf8),
            Data([UInt8(value.protocolVersion)]),
            try decodeUUIDBytes(value.grantId),
            try decodeUUIDBytes(value.instanceId),
            try decodeUUIDBytes(value.deviceId),
            try decodeUUIDBytes(value.operationId),
            try decodeUUIDBytes(value.deliveryAttemptId),
            try decodeDigestBytes(value.offerDigest),
            Data(value.operation.utf8),
            try decodeUUIDBytes(value.materialisationJobId),
            try decodeDigestBytes(value.materialisationJobDigest),
            try decodeUUIDBytes(value.assignmentId),
            try encodeUnsigned64(value.assignmentRevision),
            try decodeDigestBytes(value.assignmentDigest),
            try decodeUUIDBytes(value.materialisationPlanId),
            try decodeDigestBytes(value.materialisationPlanDigest),
            Data(value.formulaName.utf8),
            Data(value.bottleTag.utf8),
            try decodeArtefactSHA256Bytes(value.artefactSha256),
            Data(value.mirrorUrl.utf8),
            try encodeUnsigned64(value.signingKeyEpoch),
            try encodeUnsigned64(value.issuedAt),
            try encodeUnsigned64(value.expiresAt),
        ])
    }

    // MARK: Verification

    /// Verifies the grant's low-S IEEE-P1363 ES256 signature against
    /// `policyRootPublicKey` over its 23-frame binary preimage.
    public static func verify(
        _ value: HomebrewMirrorArtefactAdmissionGrantV1,
        policyRootPublicKey: String
    ) throws -> Bool {
        guard validUnsigned(value) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        let signatureBytes = try decodeSignatureBytes(value.signature)
        let publicKeyBytes: Data
        do {
            publicKeyBytes = try DeviceAuthenticationProtocolV1.validateP256PublicKey(policyRootPublicKey)
        } catch {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidTrust
        }
        let signedBytes = try buildSignedBytes(value)
        do {
            let key = try P256.Signing.PublicKey(x963Representation: publicKeyBytes)
            let signature = try P256.Signing.ECDSASignature(rawRepresentation: signatureBytes)
            return key.isValidSignature(signature, for: signedBytes)
        } catch {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidSignature
        }
    }

    /// Verifies a grant offline against pinned policy signing trust and an
    /// effective Unix-second clock.
    public static func verify(
        _ value: HomebrewMirrorArtefactAdmissionGrantV1,
        pinned: PolicyPinnedTrustV2,
        nowUnixSeconds: UInt64
    ) throws -> Bool {
        guard validUnsigned(value),
            nowUnixSeconds <= HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumTimestampSeconds
        else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        _ = try decodeSignatureBytes(value.signature)
        guard validUUID(pinned.instanceId),
            validUUID(pinned.deviceId),
            pinned.policyKeyEpoch >= 1,
            pinned.policyKeyEpoch <= HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumSafeInteger,
            validDigest(pinned.policyRootFingerprint),
            let computedFingerprint = try? EffectivePolicyProtocolV2.keyFingerprint(
                pinned.policyRootPublicKey),
            computedFingerprint == pinned.policyRootFingerprint,
            value.instanceId == pinned.instanceId,
            value.deviceId == pinned.deviceId,
            value.signingKeyEpoch == pinned.policyKeyEpoch
        else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidTrust
        }
        guard nowUnixSeconds < value.expiresAt else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.expired
        }
        guard
            value.issuedAt <= nowUnixSeconds
                || value.issuedAt - nowUnixSeconds
                    <= HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumClockSkewSeconds
        else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.futureIssued
        }
        return try verify(value, policyRootPublicKey: pinned.policyRootPublicKey)
    }

    // MARK: Helpers

    private static func preflight(_ data: Data) throws {
        guard !data.starts(with: [0xEF, 0xBB, 0xBF]) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        try V4JSON.preflight(
            data,
            bytes: Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.ingressBytes),
            depth: Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.nestingDepth),
            nodes: Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.grantAggregateJsonNodes),
            unsigned: integerMembers,
            plainMemberNames: true
        )
        let fields = HomebrewMirrorArtefactAdmissionGrantV1Schema.grantFields
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
            object.count == fields.count,
            fields.allSatisfy({ object[$0] != nil }),
            object.values.allSatisfy({ !($0 is [String: Any]) && !($0 is [Any]) && !($0 is NSNull) })
        else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
    }

    private static func validUnsigned(_ value: HomebrewMirrorArtefactAdmissionGrantV1) -> Bool {
        value.schemaId == HomebrewMirrorArtefactAdmissionGrantV1Schema.grantID
            && value.protocolVersion == HomebrewMirrorArtefactAdmissionGrantLimitsV1.protocolVersion
            && validUUID(value.grantId)
            && validUUID(value.instanceId)
            && validUUID(value.deviceId)
            && validUUID(value.operationId)
            && validUUID(value.deliveryAttemptId)
            && validDigest(value.offerDigest)
            && validOperation(value.operation)
            && validUUID(value.materialisationJobId)
            && validDigest(value.materialisationJobDigest)
            && validUUID(value.assignmentId)
            && value.assignmentRevision >= 1
            && value.assignmentRevision <= HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumSafeInteger
            && validDigest(value.assignmentDigest)
            && validUUID(value.materialisationPlanId)
            && validDigest(value.materialisationPlanDigest)
            && validFormulaName(value.formulaName)
            && validBottleTag(value.bottleTag)
            && validArtefactSHA256(value.artefactSha256)
            && validMirrorURL(value.mirrorUrl)
            && value.signingKeyEpoch >= 1
            && value.signingKeyEpoch <= HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumSafeInteger
            && value.issuedAt <= HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumTimestampSeconds
            && value.expiresAt >= 1
            && value.expiresAt <= HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumTimestampSeconds
            && value.expiresAt > value.issuedAt
            && value.expiresAt - value.issuedAt
                <= HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumLifetimeSeconds
    }

    private static func validUUID(_ value: String) -> Bool {
        value.utf8.count == Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.uuidUTF8Bytes)
            && fullyMatches(value, HomebrewMirrorArtefactAdmissionGrantV1Schema.uuidPattern)
    }

    private static func validDigest(_ value: String) -> Bool {
        (try? decodeDigestBytes(value)) != nil
    }

    private static func validOperation(_ value: String) -> Bool {
        value.utf8.count <= Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.operationUTF8Bytes)
            && HomebrewMirrorArtefactAdmissionGrantV1Schema.operations.contains(value)
    }

    private static func validFormulaName(_ value: String) -> Bool {
        value.utf8.count <= Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.formulaNameUTF8Bytes)
            && fullyMatches(value, HomebrewMirrorArtefactAdmissionGrantV1Schema.formulaNamePattern)
    }

    private static func validBottleTag(_ value: String) -> Bool {
        value.utf8.count <= Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.bottleTagUTF8Bytes)
            && fullyMatches(value, HomebrewMirrorArtefactAdmissionGrantV1Schema.bottleTagPattern)
    }

    private static func validArtefactSHA256(_ value: String) -> Bool {
        value.utf8.count == Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.artefactSHA256HexUTF8Bytes)
            && fullyMatches(value, HomebrewMirrorArtefactAdmissionGrantV1Schema.artefactSha256Pattern)
    }

    private static func validMirrorURL(_ value: String) -> Bool {
        guard value.utf8.count <= Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.mirrorURLUTF8Bytes),
            HomebrewMirrorConfigurationProtocolV1.validURL(value),
            value.hasPrefix("https://")
        else { return false }
        return value.dropFirst("https://".count).contains("/")
    }

    private static func decodeUUIDBytes(_ value: String) throws -> Data {
        guard validUUID(value) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        let bytes = Array(value.utf8)
        let hexBytes = bytes.enumerated().compactMap { index, byte in
            [8, 13, 18, 23].contains(index) ? nil : byte
        }
        let output = try decodeLowercaseHexBytes(hexBytes)
        guard output.count == Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.uuidBytes) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        return output
    }

    private static func decodeDigestBytes(_ value: String) throws -> Data {
        guard value.utf8.count == Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.sha256Base64URLUTF8Bytes),
            fullyMatches(value, HomebrewMirrorArtefactAdmissionGrantV1Schema.sha256Base64URLPattern)
        else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        do {
            return try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
                value,
                expectedByteCount: Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.sha256Bytes)
            )
        } catch {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
    }

    private static func decodeArtefactSHA256Bytes(_ value: String) throws -> Data {
        guard validArtefactSHA256(value) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        let output = try decodeLowercaseHexBytes(Array(value.utf8))
        guard output.count == Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.sha256Bytes) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        return output
    }

    private static func decodeSignatureBytes(_ value: String) throws -> Data {
        guard value.utf8.count == Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.p1363SignatureTextBytes),
            fullyMatches(value, HomebrewMirrorArtefactAdmissionGrantV1Schema.p1363SignaturePattern)
        else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidSignature
        }
        do {
            let raw = try DeviceAuthenticationProtocolV1.validateP1363Signature(value)
            guard raw.count == Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.signatureBytes) else {
                throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidSignature
            }
            return raw
        } catch {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidSignature
        }
    }

    private static func decodeLowercaseHexBytes(_ hexBytes: [UInt8]) throws -> Data {
        guard hexBytes.count % 2 == 0 else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        var output = Data()
        output.reserveCapacity(hexBytes.count / 2)
        for offset in stride(from: 0, to: hexBytes.count, by: 2) {
            let high = try lowercaseHexNibble(hexBytes[offset])
            let low = try lowercaseHexNibble(hexBytes[offset + 1])
            output.append((high << 4) | low)
        }
        return output
    }

    private static func lowercaseHexNibble(_ byte: UInt8) throws -> UInt8 {
        switch byte {
        case 0x30...0x39:
            return byte - 0x30
        case 0x61...0x66:
            return byte - 0x61 + 10
        default:
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
    }

    private static func encodeUnsigned64(_ value: UInt64) throws -> Data {
        guard HomebrewMirrorArtefactAdmissionGrantLimitsV1.unsignedIntegerFrameBytes == 8 else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        return Data(stride(from: 56, through: 0, by: -8).map { UInt8((value >> UInt64($0)) & 0xFF) })
    }

    private static func framed(_ frames: [Data]) throws -> Data {
        guard UInt64(frames.count) == HomebrewMirrorArtefactAdmissionGrantLimitsV1.signedFrames,
            HomebrewMirrorArtefactAdmissionGrantLimitsV1.frameLengthBytes == 2
        else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        var output = Data()
        for frame in frames {
            guard frame.count <= Int(UInt16.max) else {
                throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
            }
            output.append(UInt8((frame.count >> 8) & 0xFF))
            output.append(UInt8(frame.count & 0xFF))
            output.append(frame)
        }
        return output
    }

    private static func encodeJSONString(_ value: String) throws -> String {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        guard let result = String(data: try encoder.encode(value), encoding: .utf8) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        return result
    }

    private static func encodeObject(_ fields: [String], _ values: [String: String]) throws -> Data {
        guard fields.count == values.count else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        let body =
            try "{"
            + fields.enumerated().map { index, field in
                guard let value = values[field] else {
                    throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
                }
                return (index == 0 ? "" : ",") + (try encodeJSONString(field)) + ":" + value
            }.joined() + "}"
        let data = Data(body.utf8)
        guard data.count <= Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.ingressBytes) else {
            throw HomebrewMirrorArtefactAdmissionGrantProtocolError.invalidEnvelope
        }
        return data
    }
}
