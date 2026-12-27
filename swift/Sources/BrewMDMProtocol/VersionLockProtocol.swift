import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum VersionLockProtocolError: Error, Equatable, Sendable { case invalidProtocol }
public struct VersionLockPlatformV1: Codable, Equatable, Sendable {
    public var os: String
    public var architecture: String
    public init(os: String, architecture: String) {
        self.os = os
        self.architecture = architecture
    }
}
public struct VersionLockBottleV1: Codable, Equatable, Sendable {
    public var os: String
    public var architecture: String
    public var tag: String
    public var sha256: String
    public init(os: String, architecture: String, tag: String, sha256: String) {
        self.os = os
        self.architecture = architecture
        self.tag = tag
        self.sha256 = sha256
    }
}
/// Dependencies and bottle availability for one declared platform in a manifest that includes Linux.
public struct VersionLockPlatformDetailV1: Codable, Equatable, Sendable {
    public var os: String
    public var architecture: String
    public var dependencies: [String]
    /// Present exactly when this formula has no bottle on the platform.
    public var unavailableReason: String?
    public init(os: String, architecture: String, dependencies: [String], unavailableReason: String? = nil) {
        self.os = os
        self.architecture = architecture
        self.dependencies = dependencies
        self.unavailableReason = unavailableReason
    }

    fileprivate var platformKey: String { os + "/" + architecture }
}
public struct VersionLockFormulaV1: Codable, Equatable, Sendable {
    public var identity: String
    public var version: String
    public var revision: UInt64
    public var dependencies: [String]
    public var bottles: [VersionLockBottleV1]
    /// When present, use the matching platform's dependencies. The shared list must be empty.
    public var platformDetails: [VersionLockPlatformDetailV1]?
    public init(identity: String, version: String, revision: UInt64, dependencies: [String], bottles: [VersionLockBottleV1], platformDetails: [VersionLockPlatformDetailV1]? = nil) {
        self.identity = identity
        self.version = version
        self.revision = revision
        self.dependencies = dependencies
        self.bottles = bottles
        self.platformDetails = platformDetails
    }
}
public struct VersionLockSnapshotV1: Codable, Equatable, Sendable {
    public var id: String
    public var tapCommit: String
    public init(id: String, tapCommit: String) {
        self.id = id
        self.tapCommit = tapCommit
    }
}
public struct VersionLockVisibilityManifestV1: Codable, Equatable, Sendable {
    public var schemaId: String
    public var schemaVersion: UInt64
    public var manifestId: String
    public var createdAt: String
    public var generatorVersion: String
    public var brewfileSourceDigest: String
    public var snapshot: VersionLockSnapshotV1
    public var platforms: [VersionLockPlatformV1]
    public var formulae: [VersionLockFormulaV1]
    public init(
        schemaId: String = "urn:brewmdm:protocol:version-lock-visibility-manifest:v1", schemaVersion: UInt64 = 1, manifestId: String, createdAt: String, generatorVersion: String,
        brewfileSourceDigest: String, snapshot: VersionLockSnapshotV1, platforms: [VersionLockPlatformV1], formulae: [VersionLockFormulaV1]
    ) {
        self.schemaId = schemaId
        self.schemaVersion = schemaVersion
        self.manifestId = manifestId
        self.createdAt = createdAt
        self.generatorVersion = generatorVersion
        self.brewfileSourceDigest = brewfileSourceDigest
        self.snapshot = snapshot
        self.platforms = platforms
        self.formulae = formulae
    }
}
public struct VersionLockAssignmentV1: Codable, Equatable, Sendable {
    public var schemaId: String
    public var schemaVersion: UInt64
    public var semantic: String
    public var requiredConsumerCapability: String
    public var effectiveRevision: UInt64
    public var manifestDigest: String
    public var snapshotId: String
    public var issuedAt: String
}
public struct EffectivePolicyPayloadV3: Codable, Equatable, Sendable {
    public var schemaRevision: String
    public var formulae: EffectivePolicyRulesV2
    public var casks: EffectivePolicyRulesV2
    public var forbiddenLicences: [String]?
    public var forbiddenPackages: [EffectivePolicyEnvelopeV2PackageReference]?
    public var allowedTaps: [String]?
    public var administratorContact: EffectivePolicyEnvelopeV2AdministratorContact?
    public var upgradeSafety: EffectivePolicyEnvelopeV2UpgradeSafety?
    public var versionLockAssignment: VersionLockAssignmentV1?
}
public struct EffectivePolicyEnvelopeV3: Codable, Equatable, Sendable {
    public var schemaId: String
    public var protocolVersion: UInt64
    public var instanceId: String
    public var deviceId: String
    public var baselineRevision: UInt64
    public var effectiveRevision: UInt64
    public var signingKeyEpoch: UInt64
    public var issuedAt: UInt64
    public var payload: EffectivePolicyPayloadV3
    public var canonicalPayloadSha256: String
    public var canonicalPayloadLength: UInt64
    public var signatures: [EffectivePolicySignatureV2]
}

public enum VersionLockProtocolV1 {
    public static let capability = "version-locking-visibility/v1"
    public static let domain = "brewmdm version-lock-application-receipt v1"
    public static func decodeEffectivePolicyV3(_ data: Data, capabilities: Set<String>) throws
        -> EffectivePolicyEnvelopeV3
    {
        do {
            try V4JSON.preflight(
                data, bytes: EffectivePolicyV2Generated.outerIngressBytes,
                depth: EffectivePolicyV2Generated.nestingDepth,
                nodes: EffectivePolicyV2Generated.aggregateJsonNodes,
                unsigned: [
                    "protocolVersion", "baselineRevision", "effectiveRevision", "signingKeyEpoch",
                    "canonicalPayloadLength", "epoch", "schemaVersion",
                    "startMinute", "endMinute",
                ],
                nullableUnsigned: ["deadlineAt"], unsignedOrString: ["issuedAt"],
                plainMemberNames: true)
            guard let root = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                Set(root.keys) == [
                    "schemaId", "protocolVersion", "instanceId", "deviceId", "baselineRevision",
                    "effectiveRevision", "signingKeyEpoch", "issuedAt", "payload",
                    "canonicalPayloadSha256", "canonicalPayloadLength", "signatures",
                ],
                let payloadObject = root["payload"] as? [String: Any]
            else { throw VersionLockProtocolError.invalidProtocol }
            let payloadKeys: Set<String> = [
                "schemaRevision", "formulae", "casks", "forbiddenLicences", "forbiddenPackages",
                "allowedTaps", "administratorContact", "upgradeSafety", "versionLockAssignment",
            ]
            guard Set(payloadObject.keys).isSubset(of: payloadKeys),
                payloadObject["schemaRevision"] != nil, payloadObject["formulae"] != nil,
                payloadObject["casks"] != nil
            else { throw VersionLockProtocolError.invalidProtocol }
            if let assignment = payloadObject["versionLockAssignment"] as? [String: Any] {
                guard
                    Set(assignment.keys) == [
                        "schemaId", "schemaVersion", "semantic", "requiredConsumerCapability",
                        "effectiveRevision", "manifestDigest", "snapshotId", "issuedAt",
                    ]
                else { throw VersionLockProtocolError.invalidProtocol }
            } else if payloadObject["versionLockAssignment"] != nil {
                throw VersionLockProtocolError.invalidProtocol
            }
            let value = try JSONDecoder().decode(EffectivePolicyEnvelopeV3.self, from: data)
            guard value.schemaId == "urn:brewmdm:protocol:effective-policy:v3",
                value.protocolVersion == 3,
                value.payload.schemaRevision == "brewmdm.effective-policy/v3"
            else { throw VersionLockProtocolError.invalidProtocol }
            if let assignment = value.payload.versionLockAssignment {
                try validate(assignment, effectiveRevision: value.effectiveRevision)
                guard capabilities.contains(capability) else { throw VersionLockProtocolError.invalidProtocol }
            }
            let inherited = EffectivePolicyPayloadV2(
                schemaRevision: "brewmdm.effective-policy/v2", formulae: value.payload.formulae,
                casks: value.payload.casks, forbiddenLicences: value.payload.forbiddenLicences,
                forbiddenPackages: value.payload.forbiddenPackages, allowedTaps: value.payload.allowedTaps,
                administratorContact: value.payload.administratorContact,
                upgradeSafety: value.payload.upgradeSafety)
            let inheritedBytes = try EffectivePolicyProtocolV2.canonicalPayloadBytes(inherited)
            let inheritedEnvelope = EffectivePolicyEnvelopeV2(
                instanceId: value.instanceId, deviceId: value.deviceId,
                baselineRevision: value.baselineRevision, effectiveRevision: value.effectiveRevision,
                signingKeyEpoch: value.signingKeyEpoch, issuedAt: value.issuedAt, payload: inherited,
                canonicalPayloadSha256: EffectivePolicyProtocolV2.encodeCanonicalBase64URL(
                    Data(SHA256.hash(inheritedBytes))),
                canonicalPayloadLength: UInt64(inheritedBytes.count), signatures: value.signatures)
            _ = try EffectivePolicyProtocolV2.buildSignedBytes(inheritedEnvelope)
            let canonicalPayload = try canonicalEffectivePolicyPayloadV3(value.payload)
            guard value.canonicalPayloadLength == UInt64(canonicalPayload.count),
                value.canonicalPayloadSha256
                    == EffectivePolicyProtocolV2.encodeCanonicalBase64URL(
                        Data(SHA256.hash(canonicalPayload)))
            else { throw VersionLockProtocolError.invalidProtocol }
            return value
        } catch { throw VersionLockProtocolError.invalidProtocol }
    }
    public static func canonicalEffectivePolicyPayloadV3(_ payload: EffectivePolicyPayloadV3) throws
        -> Data
    {
        guard payload.schemaRevision == "brewmdm.effective-policy/v3" else {
            throw VersionLockProtocolError.invalidProtocol
        }
        if let assignment = payload.versionLockAssignment {
            try validate(assignment, effectiveRevision: assignment.effectiveRevision)
        }
        let inherited = EffectivePolicyPayloadV2(
            schemaRevision: "brewmdm.effective-policy/v2", formulae: payload.formulae,
            casks: payload.casks, forbiddenLicences: payload.forbiddenLicences,
            forbiddenPackages: payload.forbiddenPackages, allowedTaps: payload.allowedTaps,
            administratorContact: payload.administratorContact, upgradeSafety: payload.upgradeSafety)
        _ = try EffectivePolicyProtocolV2.canonicalPayloadBytes(inherited)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        let encoded = try encoder.encode(payload)
        guard encoded.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else {
            throw VersionLockProtocolError.invalidProtocol
        }
        return encoded
    }
    public static func buildEffectivePolicySignedBytesV3(
        _ value: EffectivePolicyEnvelopeV3, capabilities: Set<String>
    ) throws -> Data {
        let encoded = try JSONEncoder().encode(value)
        _ = try decodeEffectivePolicyV3(encoded, capabilities: capabilities)
        return try framed([
            Data(EffectivePolicyProtocolV2.effectivePolicyDomain.utf8), Data([3]),
            uuid(value.instanceId), uuid(value.deviceId), unsigned(value.baselineRevision),
            unsigned(value.effectiveRevision), unsigned(value.signingKeyEpoch), unsigned(value.issuedAt),
            DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
                value.canonicalPayloadSha256, expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes),
            unsigned(value.canonicalPayloadLength),
        ])
    }
    public static func verifyEffectivePolicyV3(
        _ value: EffectivePolicyEnvelopeV3, publicKey: String, capabilities: Set<String>
    ) throws -> Bool {
        guard let signature = value.signatures.last, signature.epoch == value.signingKeyEpoch else {
            throw VersionLockProtocolError.invalidProtocol
        }
        let key = try P256.Signing.PublicKey(
            x963Representation: DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey))
        let parsed = try P256.Signing.ECDSASignature(
            rawRepresentation: DeviceAuthenticationProtocolV1.validateP1363Signature(
                signature.signature))
        return key.isValidSignature(
            parsed, for: try buildEffectivePolicySignedBytesV3(value, capabilities: capabilities))
    }
    public static func canonicalManifestBytes(_ input: VersionLockVisibilityManifestV1) throws -> Data {
        var value = input
        value.platforms.sort { platformKey($0) < platformKey($1) }
        value.formulae.sort { $0.identity < $1.identity }
        for i in value.formulae.indices {
            value.formulae[i].dependencies.sort()
            value.formulae[i].bottles.sort { bottleKey($0) < bottleKey($1) }
            if var details = value.formulae[i].platformDetails {
                details.sort { $0.platformKey < $1.platformKey }
                for index in details.indices { details[index].dependencies.sort() }
                value.formulae[i].platformDetails = details
            }
        }
        try validate(value)
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(value)
    }
    public static func manifestDigest(_ value: VersionLockVisibilityManifestV1) throws -> String {
        Data(SHA256.hash(try canonicalManifestBytes(value))).map { String(format: "%02x", $0) }.joined()
    }
    public static func decodeManifest(_ data: Data) throws -> VersionLockVisibilityManifestV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(VersionLockVisibilityLimitsV1.manifestIngressBytes), maximumNestingDepth: Int(VersionLockVisibilityLimitsV1.nestingDepth),
                maximumNodes: Int(VersionLockVisibilityLimitsV1.aggregateJsonNodes), canonicalUnsignedIntegerMemberNames: [Data("schemaVersion".utf8), Data("revision".utf8)])
            let value = try JSONDecoder().decode(VersionLockVisibilityManifestV1.self, from: data)
            guard try canonicalManifestBytes(value) == data else { throw VersionLockProtocolError.invalidProtocol }
            return value
        } catch { throw VersionLockProtocolError.invalidProtocol }
    }
    public static func buildReceiptSignedBytes(_ value: VersionLockApplicationReceiptV1) throws
        -> Data
    {
        try validate(value)
        let parts = try [
            Data(domain.utf8), Data([UInt8(VersionLockVisibilityLimitsV1.protocolVersion)]),
            uuid(value.instanceId), uuid(value.deviceId), uuid(value.deviceKeyId),
            DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
                value.deviceKeyFingerprint,
                expectedByteCount: Int(VersionLockVisibilityLimitsV1.digestBytes)),
            unsigned(value.deviceAuthorityVersion), uuid(value.receiptId),
            unsigned(value.effectiveRevision), hex(value.manifestDigest), Data(value.outcome.rawValue.utf8),
            Data((value.reason ?? "").utf8), Data(value.occurredAt.utf8),
        ]
        guard parts.count == Int(VersionLockVisibilityLimitsV1.signedFrames) else {
            throw VersionLockProtocolError.invalidProtocol
        }
        return try framed(parts)
    }
    public static func decodeReceipt(_ data: Data) throws -> VersionLockApplicationReceiptV1 {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: Int(VersionLockVisibilityLimitsV1.receiptIngressBytes),
                maximumNestingDepth: Int(VersionLockVisibilityLimitsV1.nestingDepth),
                maximumNodes: Int(VersionLockVisibilityLimitsV1.aggregateJsonNodes),
                canonicalUnsignedIntegerMemberNames: [
                    Data("protocolVersion".utf8), Data("deviceAuthorityVersion".utf8),
                    Data("effectiveRevision".utf8),
                ])
            let value = try JSONDecoder().decode(VersionLockApplicationReceiptV1.self, from: data)
            try validate(value)
            return value
        } catch { throw VersionLockProtocolError.invalidProtocol }
    }
    public static func verifyReceipt(_ value: VersionLockApplicationReceiptV1, publicKey: String) throws -> Bool {
        let key = try P256.Signing.PublicKey(x963Representation: DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey))
        let sig = try P256.Signing.ECDSASignature(rawRepresentation: DeviceAuthenticationProtocolV1.validateP1363Signature(value.signature.value))
        return key.isValidSignature(sig, for: try buildReceiptSignedBytes(value))
    }
    private static func validate(_ v: VersionLockVisibilityManifestV1) throws {
        guard v.schemaId == "urn:brewmdm:protocol:version-lock-visibility-manifest:v1",
            v.schemaVersion == VersionLockVisibilityLimitsV1.formatVersion,
            UUID(uuidString: v.manifestId)?.uuidString.lowercased() == v.manifestId,
            ascii(v.generatorVersion, Int(VersionLockVisibilityLimitsV1.textUtf8Bytes)), digest(v.brewfileSourceDigest),
            ascii(v.snapshot.id, Int(VersionLockVisibilityLimitsV1.textUtf8Bytes)),
            lowercaseASCIIHex(v.snapshot.tapCommit, byteCount: Int(VersionLockVisibilityLimitsV1.tapCommitHexCharacters)),
            !v.platforms.isEmpty, v.platforms.count <= Int(VersionLockVisibilityLimitsV1.platformEntries),
            !v.formulae.isEmpty, v.formulae.count <= Int(VersionLockVisibilityLimitsV1.formulaEntries)
        else { throw VersionLockProtocolError.invalidProtocol }
        let platforms = Set(v.platforms.map { platformKey($0) })
        guard platforms.count == v.platforms.count,
            v.platforms.allSatisfy({ ($0.os == "macos" || $0.os == "linux") && ($0.architecture == "arm64" || $0.architecture == "x86_64") })
        else { throw VersionLockProtocolError.invalidProtocol }
        let includesLinux = v.platforms.contains { $0.os == "linux" }
        var availability: [String: Set<String>] = [:]
        for f in v.formulae {
            let bottles = Set(f.bottles.map { $0.os + "/" + $0.architecture })
            guard identity(f.identity), ascii(f.version, Int(VersionLockVisibilityLimitsV1.textUtf8Bytes)), f.revision <= VersionLockVisibilityLimitsV1.maximumSafeInteger,
                availability[f.identity] == nil, f.bottles.count <= Int(VersionLockVisibilityLimitsV1.bottleEntriesPerFormula),
                bottles.count == f.bottles.count, bottles.isSubset(of: platforms),
                f.bottles.allSatisfy({ ascii($0.tag, Int(VersionLockVisibilityLimitsV1.textUtf8Bytes)) && digest($0.sha256) })
            else { throw VersionLockProtocolError.invalidProtocol }
            availability[f.identity] = bottles
        }
        for f in v.formulae {
            guard let bottles = availability[f.identity] else { throw VersionLockProtocolError.invalidProtocol }
            if !includesLinux {
                guard f.platformDetails == nil, bottles == platforms else { throw VersionLockProtocolError.invalidProtocol }
                try validateDependencies(f.dependencies, of: f.identity, availability: availability, requiredPlatform: nil)
                continue
            }
            guard f.dependencies.isEmpty, let details = f.platformDetails,
                details.count == platforms.count, Set(details.map(\.platformKey)) == platforms
            else { throw VersionLockProtocolError.invalidProtocol }
            for detail in details {
                let available = bottles.contains(detail.platformKey)
                guard available == (detail.unavailableReason == nil) else { throw VersionLockProtocolError.invalidProtocol }
                if let reason = detail.unavailableReason, !ascii(reason, Int(VersionLockVisibilityLimitsV1.reasonUtf8Bytes)) {
                    throw VersionLockProtocolError.invalidProtocol
                }
                try validateDependencies(detail.dependencies, of: f.identity, availability: availability, requiredPlatform: available ? detail.platformKey : nil)
            }
        }
    }

    private static func validateDependencies(_ dependencies: [String], of formula: String, availability: [String: Set<String>], requiredPlatform: String?) throws {
        guard dependencies.count <= Int(VersionLockVisibilityLimitsV1.dependencyEntriesPerFormula), Set(dependencies).count == dependencies.count
        else { throw VersionLockProtocolError.invalidProtocol }
        for dependency in dependencies {
            guard dependency != formula, let bottles = availability[dependency] else { throw VersionLockProtocolError.invalidProtocol }
            if let requiredPlatform, !bottles.contains(requiredPlatform) { throw VersionLockProtocolError.invalidProtocol }
        }
    }
    private static func validate(_ v: VersionLockApplicationReceiptV1) throws {
        guard v.schemaId == "urn:brewmdm:protocol:version-lock-application-receipt:v1", v.protocolVersion == VersionLockVisibilityLimitsV1.protocolVersion, v.deviceAuthorityVersion > 0,
            v.deviceAuthorityVersion <= VersionLockVisibilityLimitsV1.maximumSafeInteger, v.effectiveRevision > 0, v.effectiveRevision <= VersionLockVisibilityLimitsV1.maximumSafeInteger,
            digest(v.manifestDigest), validTimestamp(v.occurredAt), v.signature.purpose == "version-lock-application-receipt-v1", v.signature.domain == domain,
            v.signature.algorithm == "p256-sha256-p1363", v.outcome == .applied ? v.reason == nil : (v.reason.map { ascii($0, Int(VersionLockVisibilityLimitsV1.reasonUtf8Bytes)) } ?? false)
        else { throw VersionLockProtocolError.invalidProtocol }
        _ = try uuid(v.instanceId)
        _ = try uuid(v.deviceId)
        _ = try uuid(v.deviceKeyId)
        _ = try uuid(v.receiptId)
        _ = try canonicalBase64URL(v.deviceKeyFingerprint, expectedBytes: Int(VersionLockVisibilityLimitsV1.digestBytes), pattern: VersionLockVisibilityPatternsV1.base64URL32)
        _ = try canonicalBase64URL(v.signature.value, expectedBytes: Int(VersionLockVisibilityLimitsV1.signatureBytes), pattern: VersionLockVisibilityPatternsV1.base64URL64)
        _ = try DeviceAuthenticationProtocolV1.validateP1363Signature(v.signature.value)
    }
    private static func validate(_ value: VersionLockAssignmentV1, effectiveRevision: UInt64) throws {
        guard value.schemaId == "urn:brewmdm:protocol:version-lock-assignment:v1",
            value.schemaVersion == VersionLockVisibilityLimitsV1.formatVersion, value.semantic == "advisory-desired-state",
            value.requiredConsumerCapability == capability, value.effectiveRevision > 0,
            value.effectiveRevision == effectiveRevision,
            value.effectiveRevision <= VersionLockVisibilityLimitsV1.maximumSafeInteger,
            digest(value.manifestDigest), ascii(value.snapshotId, Int(VersionLockVisibilityLimitsV1.textUtf8Bytes)),
            validTimestamp(value.issuedAt)
        else { throw VersionLockProtocolError.invalidProtocol }
    }
    private static func framed(_ parts: [Data]) throws -> Data {
        let maximum = (1 << (Int(VersionLockVisibilityLimitsV1.frameLengthBytes) * 8)) - 1
        var out = Data()
        for p in parts {
            guard p.count <= maximum else { throw VersionLockProtocolError.invalidProtocol }
            out.append(UInt8(p.count >> 8))
            out.append(UInt8(p.count & 255))
            out.append(p)
        }
        return out
    }
    private static func uuid(_ s: String) throws -> Data {
        guard let u = UUID(uuidString: s), u.uuidString.lowercased() == s else { throw VersionLockProtocolError.invalidProtocol }
        var x = u.uuid
        let data = withUnsafeBytes(of: &x) { Data($0) }
        guard data.count == Int(VersionLockVisibilityLimitsV1.uuidBytes) else { throw VersionLockProtocolError.invalidProtocol }
        return data
    }
    private static func unsigned(_ n: UInt64) throws -> Data {
        var x = n.bigEndian
        let data = withUnsafeBytes(of: &x) { Data($0) }
        guard data.count == Int(VersionLockVisibilityLimitsV1.unsignedIntegerFrameBytes) else { throw VersionLockProtocolError.invalidProtocol }
        return data
    }
    private static func hex(_ s: String) throws -> Data {
        guard digest(s) else { throw VersionLockProtocolError.invalidProtocol }
        var out = Data()
        var i = s.startIndex
        while i < s.endIndex {
            let j = s.index(i, offsetBy: 2)
            guard let b = UInt8(s[i..<j], radix: 16) else { throw VersionLockProtocolError.invalidProtocol }
            out.append(b)
            i = j
        }
        return out
    }
    private static func digest(_ s: String) -> Bool { lowercaseASCIIHex(s, byteCount: Int(VersionLockVisibilityLimitsV1.digestBytes * 2)) }
    private static func lowercaseASCIIHex(_ value: String, byteCount: Int) -> Bool {
        value.utf8.count == byteCount && value.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) }
    }
    private static func identity(_ value: String) -> Bool {
        ascii(value, Int(VersionLockVisibilityLimitsV1.packageIdentityUtf8Bytes)) && fullyMatches(value, VersionLockVisibilityPatternsV1.packageIdentity)
    }
    private static func canonicalBase64URL(_ value: String, expectedBytes: Int, pattern: String) throws -> Data {
        guard fullyMatches(value, pattern) else { throw VersionLockProtocolError.invalidProtocol }
        let decoded = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(value, expectedByteCount: expectedBytes)
        guard DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(decoded) == value else { throw VersionLockProtocolError.invalidProtocol }
        return decoded
    }
    private static func ascii(_ s: String, _ max: Int) -> Bool { !s.isEmpty && s.utf8.count <= max && s.utf8.allSatisfy { $0 >= 0x20 && $0 <= 0x7e } }
    private static func validTimestamp(_ value: String) -> Bool {
        guard fullyMatches(value, VersionLockVisibilityPatternsV1.timestamp) else { return false }
        let formatter = ISO8601DateFormatter()
        if value.contains(".") { formatter.formatOptions.insert(.withFractionalSeconds) }
        return formatter.date(from: value) != nil
    }
    private static func platformKey(_ p: VersionLockPlatformV1) -> String { p.os + "/" + p.architecture }
    private static func bottleKey(_ b: VersionLockBottleV1) -> String { b.os + "/" + b.architecture + "/" + b.tag }
}
