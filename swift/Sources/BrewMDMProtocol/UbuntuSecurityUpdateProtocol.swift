import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Why a signed Ubuntu security update request or record was refused. `code` is one of
/// `UbuntuSecurityUpdateVocabularyV1.refusalReasonValues`.
public struct UbuntuSecurityUpdateRefusalV1: Error, Equatable, Sendable {
    public let code: String
    public init(code: String) { self.code = code }
}

/// The outer signed transport. `payload` and `signature` are canonical unpadded base64url.
public struct UbuntuSecurityUpdateEnvelopeV1: Codable, Equatable, Sendable {
    public var schemaVersion: UInt64
    public var payload: String
    public var signature: String
    public init(
        schemaVersion: UInt64 = UbuntuSecurityUpdateLimitsV1.formatVersion,
        payload: String,
        signature: String
    ) {
        self.schemaVersion = schemaVersion
        self.payload = payload
        self.signature = signature
    }
}

/// One reviewed package upgrade in a signed request payload.
public struct UbuntuSecurityUpdatePlanPackageV1: Codable, Equatable, Sendable {
    public var name: String
    public var architecture: String
    public var installed: String
    public var candidate: String
    public var component: String
    public var sha256: String
    public var selection: String
    public init(
        name: String,
        architecture: String,
        installed: String,
        candidate: String,
        component: String,
        sha256: String,
        selection: String
    ) {
        self.name = name
        self.architecture = architecture
        self.installed = installed
        self.candidate = candidate
        self.component = component
        self.sha256 = sha256
        self.selection = selection
    }
}

/// The canonical signed package upgrade plan for one Ubuntu 24.04 host.
public struct UbuntuSecurityUpdatePayloadV1: Codable, Equatable, Sendable {
    public var instanceId: String
    public var signingKeyEpoch: UInt64
    public var deviceId: String
    public var deviceKeySha256: String
    public var runId: String
    public var observationId: String
    public var indexExpiresAt: String
    public var distribution: String
    public var release: String
    public var suite: String
    public var origin: String
    public var issuedAt: UInt64
    public var expiresAt: UInt64
    public var packages: [UbuntuSecurityUpdatePlanPackageV1]
    public init(
        instanceId: String,
        signingKeyEpoch: UInt64,
        deviceId: String,
        deviceKeySha256: String,
        runId: String,
        observationId: String,
        indexExpiresAt: String,
        distribution: String = UbuntuSecurityUpdateVocabularyV1.distribution,
        release: String = UbuntuSecurityUpdateVocabularyV1.release,
        suite: String = UbuntuSecurityUpdateVocabularyV1.suite,
        origin: String = UbuntuSecurityUpdateVocabularyV1.origin,
        issuedAt: UInt64,
        expiresAt: UInt64,
        packages: [UbuntuSecurityUpdatePlanPackageV1]
    ) {
        self.instanceId = instanceId
        self.signingKeyEpoch = signingKeyEpoch
        self.deviceId = deviceId
        self.deviceKeySha256 = deviceKeySha256
        self.runId = runId
        self.observationId = observationId
        self.indexExpiresAt = indexExpiresAt
        self.distribution = distribution
        self.release = release
        self.suite = suite
        self.origin = origin
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.packages = packages
    }
}

/// A linked dependency package referenced by its `(name, architecture)` identity.
public struct UbuntuSecurityUpdatePackageRefV1: Codable, Equatable, Hashable, Sendable {
    public var name: String
    public var architecture: String
    public init(name: String, architecture: String) {
        self.name = name
        self.architecture = architecture
    }
}

/// One `noble-security` update candidate in a complete host assessment.
public struct UbuntuSecurityUpdateCandidateV1: Codable, Equatable, Sendable {
    public var name: String
    public var architecture: String
    public var installed: String
    public var candidate: String
    public var component: String
    public var sha256: String
    public var eligibility: String
    public var planStatus: String
    public var requiredUpgrades: [UbuntuSecurityUpdatePackageRefV1]
    public var blockReason: String?
    public init(
        name: String,
        architecture: String,
        installed: String,
        candidate: String,
        component: String,
        sha256: String,
        eligibility: String,
        planStatus: String,
        requiredUpgrades: [UbuntuSecurityUpdatePackageRefV1],
        blockReason: String? = nil
    ) {
        self.name = name
        self.architecture = architecture
        self.installed = installed
        self.candidate = candidate
        self.component = component
        self.sha256 = sha256
        self.eligibility = eligibility
        self.planStatus = planStatus
        self.requiredUpgrades = requiredUpgrades
        self.blockReason = blockReason
    }
}

/// The discriminated offline `noble-security` assessment inside `UbuntuSecurityUpdateStatusV1`.
public struct UbuntuSecurityUpdateAssessmentV1: Codable, Equatable, Sendable {
    public var state: String
    public var observationId: String?
    public var observedAt: String?
    public var indexDate: String?
    public var indexExpiresAt: String?
    public var updates: [UbuntuSecurityUpdateCandidateV1]?
    public init(
        state: String,
        observationId: String? = nil,
        observedAt: String? = nil,
        indexDate: String? = nil,
        indexExpiresAt: String? = nil,
        updates: [UbuntuSecurityUpdateCandidateV1]? = nil
    ) {
        self.state = state
        self.observationId = observationId
        self.observedAt = observedAt
        self.indexDate = indexDate
        self.indexExpiresAt = indexExpiresAt
        self.updates = updates
    }
}

/// The unsigned host readiness and assessment report sent on the device session.
public struct UbuntuSecurityUpdateStatusV1: Codable, Equatable, Sendable {
    public var schemaVersion: UInt64
    public var runnerVersion: String
    public var switchState: String
    public var trustState: String
    public var keyEpoch: UInt64?
    public var keyFingerprint: String?
    public var lastRefusal: String?
    public var rebootRequired: Bool?
    public var assessment: UbuntuSecurityUpdateAssessmentV1
    public init(
        schemaVersion: UInt64 = UbuntuSecurityUpdateLimitsV1.formatVersion,
        runnerVersion: String,
        switchState: String,
        trustState: String,
        keyEpoch: UInt64? = nil,
        keyFingerprint: String? = nil,
        lastRefusal: String? = nil,
        rebootRequired: Bool?,
        assessment: UbuntuSecurityUpdateAssessmentV1
    ) {
        self.schemaVersion = schemaVersion
        self.runnerVersion = runnerVersion
        self.switchState = switchState
        self.trustState = trustState
        self.keyEpoch = keyEpoch
        self.keyFingerprint = keyFingerprint
        self.lastRefusal = lastRefusal
        self.rebootRequired = rebootRequired
        self.assessment = assessment
    }

    public enum CodingKeys: String, CodingKey {
        case schemaVersion
        case runnerVersion
        case switchState
        case trustState
        case keyEpoch
        case keyFingerprint
        case lastRefusal
        case rebootRequired
        case assessment
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(schemaVersion, forKey: .schemaVersion)
        try container.encode(runnerVersion, forKey: .runnerVersion)
        try container.encode(switchState, forKey: .switchState)
        try container.encode(trustState, forKey: .trustState)
        try container.encodeIfPresent(keyEpoch, forKey: .keyEpoch)
        try container.encodeIfPresent(keyFingerprint, forKey: .keyFingerprint)
        try container.encodeIfPresent(lastRefusal, forKey: .lastRefusal)
        try container.encode(rebootRequired, forKey: .rebootRequired)
        try container.encode(assessment, forKey: .assessment)
    }
}

/// The per-package transaction record inside `UbuntuSecurityUpdateResultV1`.
public struct UbuntuSecurityUpdatePackageOutcomeV1: Codable, Equatable, Sendable {
    public var name: String
    public var architecture: String
    public var expectedInstalled: String
    public var expectedCandidate: String
    public var observedBefore: String?
    public var observedAfter: String?
    public var status: String
    public init(
        name: String,
        architecture: String,
        expectedInstalled: String,
        expectedCandidate: String,
        observedBefore: String?,
        observedAfter: String?,
        status: String
    ) {
        self.name = name
        self.architecture = architecture
        self.expectedInstalled = expectedInstalled
        self.expectedCandidate = expectedCandidate
        self.observedBefore = observedBefore
        self.observedAfter = observedAfter
        self.status = status
    }

    public enum CodingKeys: String, CodingKey {
        case name
        case architecture
        case expectedInstalled
        case expectedCandidate
        case observedBefore
        case observedAfter
        case status
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(name, forKey: .name)
        try container.encode(architecture, forKey: .architecture)
        try container.encode(expectedInstalled, forKey: .expectedInstalled)
        try container.encode(expectedCandidate, forKey: .expectedCandidate)
        try container.encode(observedBefore, forKey: .observedBefore)
        try container.encode(observedAfter, forKey: .observedAfter)
        try container.encode(status, forKey: .status)
    }
}

/// Unsigned execution evidence matched by the server to its persisted signed request under
/// device-session authentication.
public struct UbuntuSecurityUpdateResultV1: Codable, Equatable, Sendable {
    public var schemaVersion: UInt64
    public var runId: String
    public var instanceId: String
    public var deviceId: String
    public var deviceKeySha256: String
    public var requestDigest: String
    public var outcome: String
    public var refusalReason: String?
    public var startedAt: UInt64?
    public var finishedAt: UInt64
    public var rebootRequiredBefore: Bool?
    public var rebootRequiredAfter: Bool?
    public var dpkgExitCode: UInt64?
    public var packages: [UbuntuSecurityUpdatePackageOutcomeV1]
    public init(
        schemaVersion: UInt64 = UbuntuSecurityUpdateLimitsV1.formatVersion,
        runId: String,
        instanceId: String,
        deviceId: String,
        deviceKeySha256: String,
        requestDigest: String,
        outcome: String,
        refusalReason: String? = nil,
        startedAt: UInt64? = nil,
        finishedAt: UInt64,
        rebootRequiredBefore: Bool?,
        rebootRequiredAfter: Bool?,
        dpkgExitCode: UInt64? = nil,
        packages: [UbuntuSecurityUpdatePackageOutcomeV1]
    ) {
        self.schemaVersion = schemaVersion
        self.runId = runId
        self.instanceId = instanceId
        self.deviceId = deviceId
        self.deviceKeySha256 = deviceKeySha256
        self.requestDigest = requestDigest
        self.outcome = outcome
        self.refusalReason = refusalReason
        self.startedAt = startedAt
        self.finishedAt = finishedAt
        self.rebootRequiredBefore = rebootRequiredBefore
        self.rebootRequiredAfter = rebootRequiredAfter
        self.dpkgExitCode = dpkgExitCode
        self.packages = packages
    }

    public enum CodingKeys: String, CodingKey {
        case schemaVersion
        case runId
        case instanceId
        case deviceId
        case deviceKeySha256
        case requestDigest
        case outcome
        case refusalReason
        case startedAt
        case finishedAt
        case rebootRequiredBefore
        case rebootRequiredAfter
        case dpkgExitCode
        case packages
    }

    public func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(schemaVersion, forKey: .schemaVersion)
        try container.encode(runId, forKey: .runId)
        try container.encode(instanceId, forKey: .instanceId)
        try container.encode(deviceId, forKey: .deviceId)
        try container.encode(deviceKeySha256, forKey: .deviceKeySha256)
        try container.encode(requestDigest, forKey: .requestDigest)
        try container.encode(outcome, forKey: .outcome)
        try container.encodeIfPresent(refusalReason, forKey: .refusalReason)
        try container.encodeIfPresent(startedAt, forKey: .startedAt)
        try container.encode(finishedAt, forKey: .finishedAt)
        try container.encode(rebootRequiredBefore, forKey: .rebootRequiredBefore)
        try container.encode(rebootRequiredAfter, forKey: .rebootRequiredAfter)
        try container.encodeIfPresent(dpkgExitCode, forKey: .dpkgExitCode)
        try container.encode(packages, forKey: .packages)
    }
}

/// Verifier-owned server and host trust bindings that are never taken from the incoming envelope.
public struct UbuntuSecurityUpdateTrustV1: Equatable, Sendable {
    public var instanceId: String
    public var signingKeyEpoch: UInt64
    public var publicKey: String
    public var deviceId: String
    public var deviceKeySha256: String
    public init(
        instanceId: String,
        signingKeyEpoch: UInt64,
        publicKey: String,
        deviceId: String,
        deviceKeySha256: String
    ) {
        self.instanceId = instanceId
        self.signingKeyEpoch = signingKeyEpoch
        self.publicKey = publicKey
        self.deviceId = deviceId
        self.deviceKeySha256 = deviceKeySha256
    }
}

/// A signed request that passed signature, payload, server, host and time verification.
public struct AuthenticatedUbuntuSecurityUpdateV1: Equatable, Sendable {
    public let payload: UbuntuSecurityUpdatePayloadV1
    public let requestDigest: String
    public init(payload: UbuntuSecurityUpdatePayloadV1, requestDigest: String) {
        self.payload = payload
        self.requestDigest = requestDigest
    }
}

public enum UbuntuSecurityUpdateProtocolV1 {
    private typealias L = UbuntuSecurityUpdateLimitsV1
    private typealias V = UbuntuSecurityUpdateVocabularyV1
    private typealias Base64 = DeviceAuthenticationProtocolV1

    private static let malformed = UbuntuSecurityUpdateRefusalV1(code: V.refusalReasonMalformed)

    /// Returns the unpadded base64url SHA-256 of the host's 65-byte uncompressed P-256 X9.63 public key.
    public static func deviceKeySHA256(publicKey: String) throws -> String {
        let point = try refusing { try Base64.validateP256PublicKey(publicKey) }
        return Base64.encodeCanonicalBase64URL(Data(SHA256.hash(point)))
    }

    /// Frames the domain string and exact payload bytes, each after its 4-byte big-endian length.
    public static func signedBytes(payload: Data) throws -> Data {
        guard !payload.isEmpty, UInt64(payload.count) <= L.payloadBytes else { throw malformed }
        var output = Data()
        for field in [Data(V.signatureDomain.utf8), payload] {
            withUnsafeBytes(of: UInt32(field.count).bigEndian) { output.append(contentsOf: $0) }
            output.append(field)
        }
        return output
    }

    /// Verifies the low-S ECDSA P-256 signature over the framed raw payload bytes BEFORE parsing
    /// `payload` as JSON, then checks server binding, host binding and time bounds.
    public static func authenticate(
        _ data: Data, trust: UbuntuSecurityUpdateTrustV1, nowMilliseconds: UInt64
    ) throws -> AuthenticatedUbuntuSecurityUpdateV1 {
        let (payload, signature) = try refusing { () -> (Data, String) in
            let envelope: UbuntuSecurityUpdateEnvelopeV1 = try decode(
                data, bytes: L.envelopeBytes, unsigned: ["schemaVersion"], shape: envelopeShape)
            guard envelope.schemaVersion == L.formatVersion else { throw malformed }
            _ = try Base64.decodeCanonicalBase64URL(envelope.signature, expectedByteCount: 64)
            let payload = try Base64.decodeCanonicalBase64URL(
                envelope.payload, expectedByteCount: envelope.payload.utf8.count * 3 / 4)
            guard !payload.isEmpty, UInt64(payload.count) <= L.payloadBytes else { throw malformed }
            return (payload, envelope.signature)
        }
        let signed = try signedBytes(payload: payload)
        guard verify(signed, signature: signature, publicKey: trust.publicKey) else {
            throw UbuntuSecurityUpdateRefusalV1(code: V.refusalReasonSignatureInvalid)
        }
        let value = try decodePayload(payload)
        guard value.instanceId == trust.instanceId, value.signingKeyEpoch == trust.signingKeyEpoch
        else {
            throw UbuntuSecurityUpdateRefusalV1(code: V.refusalReasonWrongServer)
        }
        guard value.deviceId == trust.deviceId, value.deviceKeySha256 == trust.deviceKeySha256
        else {
            throw UbuntuSecurityUpdateRefusalV1(code: V.refusalReasonWrongHost)
        }
        guard
            value.issuedAt <= nowMilliseconds
                || value.issuedAt - nowMilliseconds <= L.futureSkewMilliseconds
        else {
            throw UbuntuSecurityUpdateRefusalV1(code: V.refusalReasonIssuedInFuture)
        }
        guard nowMilliseconds < value.expiresAt else {
            throw UbuntuSecurityUpdateRefusalV1(code: V.refusalReasonExpired)
        }
        return AuthenticatedUbuntuSecurityUpdateV1(
            payload: value,
            requestDigest: Base64.encodeCanonicalBase64URL(Data(SHA256.hash(payload))))
    }

    /// Strictly validates a decoded payload without verifying any signature. Use `authenticate`.
    public static func decodePayload(_ data: Data) throws -> UbuntuSecurityUpdatePayloadV1 {
        try refusing {
            let value: UbuntuSecurityUpdatePayloadV1 = try decode(
                data, bytes: L.payloadBytes,
                unsigned: ["signingKeyEpoch", "issuedAt", "expiresAt"],
                shape: payloadShape)
            guard valid(value) else { throw malformed }
            return value
        }
    }

    /// Validates and encodes a canonical payload.
    public static func encodePayload(_ value: UbuntuSecurityUpdatePayloadV1) throws -> Data {
        let data = try encode(value)
        _ = try decodePayload(data)
        return data
    }

    /// Wraps signed payload bytes and a low-S ECDSA P-256 signature into the wire envelope.
    public static func encodeEnvelope(payload: Data, signature: String) throws -> Data {
        try refusing {
            guard !payload.isEmpty, UInt64(payload.count) <= L.payloadBytes else { throw malformed }
            _ = try Base64.validateP1363Signature(signature)
            let data = try encode(
                UbuntuSecurityUpdateEnvelopeV1(
                    schemaVersion: L.formatVersion,
                    payload: Base64.encodeCanonicalBase64URL(payload),
                    signature: signature))
            guard UInt64(data.count) <= L.envelopeBytes else { throw malformed }
            return data
        }
    }

    /// Strictly validates one host status report.
    public static func decodeStatus(_ data: Data) throws -> UbuntuSecurityUpdateStatusV1 {
        try refusing {
            let value: UbuntuSecurityUpdateStatusV1 = try decode(
                data, bytes: L.statusBytes,
                unsigned: ["schemaVersion", "keyEpoch"],
                shape: statusShape)
            guard valid(value) else { throw malformed }
            return value
        }
    }

    /// Validates and encodes one host status report (retaining explicit `null` for `rebootRequired`).
    public static func encodeStatus(_ value: UbuntuSecurityUpdateStatusV1) throws -> Data {
        let data = try encode(value)
        _ = try decodeStatus(data)
        return data
    }

    /// Strictly validates one execution result.
    public static func decodeResult(_ data: Data) throws -> UbuntuSecurityUpdateResultV1 {
        try refusing {
            let value: UbuntuSecurityUpdateResultV1 = try decode(
                data, bytes: L.resultBytes,
                unsigned: ["schemaVersion", "startedAt", "finishedAt", "dpkgExitCode"],
                shape: resultShape)
            guard valid(value) else { throw malformed }
            return value
        }
    }

    /// Validates and encodes one execution result (retaining explicit `null` for nullable fields).
    public static func encodeResult(_ value: UbuntuSecurityUpdateResultV1) throws -> Data {
        let data = try encode(value)
        _ = try decodeResult(data)
        return data
    }

    // MARK: - Transport

    private static func refusing<T>(_ body: () throws -> T) throws -> T {
        do { return try body() } catch { throw malformed }
    }

    private static func encode<T: Encodable>(_ value: T) throws -> Data {
        try refusing {
            let encoder = JSONEncoder()
            encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
            return try encoder.encode(value)
        }
    }

    private static func decode<T: Decodable>(
        _ data: Data, bytes: UInt64, unsigned: [String], shape: V4JSON.Shape
    ) throws -> T {
        try V4JSON.preflight(
            data, bytes: Int(bytes), depth: Int(L.nestingDepth), nodes: Int(L.aggregateJsonNodes),
            unsigned: unsigned, plainMemberNames: true)
        try shape.validate(JSONSerialization.jsonObject(with: data))
        return try JSONDecoder().decode(T.self, from: data)
    }

    private static func verify(_ signed: Data, signature: String, publicKey: String) -> Bool {
        guard let point = try? Base64.validateP256PublicKey(publicKey),
            let raw = try? Base64.validateP1363Signature(signature),
            let key = try? P256.Signing.PublicKey(x963Representation: point),
            let parsed = try? P256.Signing.ECDSASignature(rawRepresentation: raw)
        else { return false }
        return key.isValidSignature(parsed, for: signed)
    }

    private static func leaves(
        _ names: [String], _ nested: [String: V4JSON.Shape] = [:], optional: Set<String> = []
    ) -> V4JSON.Shape {
        .object(
            Dictionary(uniqueKeysWithValues: names.map { ($0, V4JSON.Shape.leaf) })
                .merging(nested) { _, new in new }, optional: optional)
    }

    private static let envelopeShape = leaves(["schemaVersion", "payload", "signature"])
    private static let planPackageShape = leaves([
        "name", "architecture", "installed", "candidate", "component", "sha256", "selection",
    ])
    private static let payloadShape = leaves(
        [
            "instanceId", "signingKeyEpoch", "deviceId", "deviceKeySha256", "runId",
            "observationId", "indexExpiresAt", "distribution", "release", "suite", "origin",
            "issuedAt", "expiresAt",
        ],
        ["packages": .array(planPackageShape)])
    private static let packageRefShape = leaves(["name", "architecture"])
    private static let candidateShape = leaves(
        [
            "name", "architecture", "installed", "candidate", "component", "sha256", "eligibility",
            "planStatus", "blockReason",
        ],
        ["requiredUpgrades": .array(packageRefShape)],
        optional: ["blockReason"])
    private static let assessmentShape = leaves(
        ["state", "observationId", "observedAt", "indexDate", "indexExpiresAt"],
        ["updates": .array(candidateShape)],
        optional: ["observationId", "observedAt", "indexDate", "indexExpiresAt", "updates"])
    private static let statusShape = leaves(
        [
            "schemaVersion", "runnerVersion", "switchState", "trustState", "keyEpoch",
            "keyFingerprint", "lastRefusal",
        ],
        ["rebootRequired": .nullable, "assessment": assessmentShape],
        optional: ["keyEpoch", "keyFingerprint", "lastRefusal"])
    private static let packageOutcomeShape = leaves(
        ["name", "architecture", "expectedInstalled", "expectedCandidate", "status"],
        ["observedBefore": .nullable, "observedAfter": .nullable])
    private static let resultShape = leaves(
        [
            "schemaVersion", "runId", "instanceId", "deviceId", "deviceKeySha256", "requestDigest",
            "outcome", "refusalReason", "startedAt", "finishedAt", "dpkgExitCode",
        ],
        [
            "rebootRequiredBefore": .nullable,
            "rebootRequiredAfter": .nullable,
            "packages": .array(packageOutcomeShape),
        ],
        optional: ["refusalReason", "startedAt", "dpkgExitCode"])

    // MARK: - Rules

    private static func identifiers(_ values: String...) -> Bool {
        values.allSatisfy {
            (try? V4JSON.uuid($0)) != nil && $0 != "00000000-0000-0000-0000-000000000000"
        }
    }

    private static func digest(_ value: String) -> Bool {
        (try? Base64.decodeCanonicalBase64URL(value, expectedByteCount: 32)) != nil
    }

    private static func validPackageID(name: String, architecture: String) -> Bool {
        UInt64(name.utf8.count) <= L.packageNameUtf8Bytes
            && fullyMatches(name, "[a-z0-9][a-z0-9+.-]+")
            && UInt64(architecture.utf8.count) <= L.packageArchitectureUtf8Bytes
            && fullyMatches(architecture, "[a-z0-9-]+")
    }

    private static func validVersion(_ value: String) -> Bool {
        UInt64(value.utf8.count) <= L.packageVersionUtf8Bytes
            && fullyMatches(value, "[A-Za-z0-9.+:~-]+")
    }

    private static func validComponent(_ value: String) -> Bool {
        UInt64(value.utf8.count) <= L.componentUtf8Bytes && V.componentValues.contains(value)
    }

    private static func validReason(_ value: String, allowed: [String]) -> Bool {
        UInt64(value.utf8.count) <= L.reasonUtf8Bytes && allowed.contains(value)
    }

    private static func validSHA256Hex(_ value: String) -> Bool {
        value.utf8.count == 64 && fullyMatches(value, "[0-9a-f]{64}")
    }

    private static func packageIdentityLess(
        _ leftName: String, _ leftArch: String, _ rightName: String, _ rightArch: String
    ) -> Bool {
        let ln = Array(leftName.utf8)
        let rn = Array(rightName.utf8)
        if ln != rn { return ln.lexicographicallyPrecedes(rn) }
        return Array(leftArch.utf8).lexicographicallyPrecedes(Array(rightArch.utf8))
    }

    /// Parses a strict UTC RFC 3339 whole-second calendar timestamp (`YYYY-MM-DDTHH:MM:SSZ`) with
    /// year > 0 and returns proleptic Gregorian seconds for exact ordering comparisons.
    private static func utcSecond(_ value: String) -> Int64? {
        guard value.utf8.count == 20,
            fullyMatches(value, "[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
        else { return nil }
        let bytes = Array(value.utf8)
        func decimal(_ range: Range<Int>) -> Int64 {
            bytes[range].reduce(0) { $0 * 10 + Int64($1 - 0x30) }
        }
        let year = decimal(0..<4)
        let month = Int(decimal(5..<7))
        let day = decimal(8..<10)
        let hour = decimal(11..<13)
        let minute = decimal(14..<16)
        let second = decimal(17..<19)
        guard year > 0, (1...12).contains(month), hour < 24, minute < 60, second < 60 else {
            return nil
        }
        let leap = year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)
        let monthDays: [Int64] = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        guard (1...monthDays[month - 1]).contains(day) else { return nil }
        let earlierYears = year * 365 + (year + 3) / 4 - (year + 99) / 100 + (year + 399) / 400
        let days = earlierYears + monthDays.prefix(month - 1).reduce(0, +) + day - 1
        return ((days * 24 + hour) * 60 + minute) * 60 + second
    }

    private static func valid(_ value: UbuntuSecurityUpdatePayloadV1) -> Bool {
        guard identifiers(value.instanceId, value.deviceId, value.runId, value.observationId),
            (1...L.maximumInteger).contains(value.signingKeyEpoch),
            digest(value.deviceKeySha256),
            utcSecond(value.indexExpiresAt) != nil,
            value.distribution == V.distribution,
            value.release == V.release,
            value.suite == V.suite,
            value.origin == V.origin,
            value.issuedAt <= L.maximumInteger,
            value.expiresAt <= L.maximumInteger,
            value.expiresAt > value.issuedAt,
            value.expiresAt - value.issuedAt <= L.maximumRequestLifetimeMilliseconds,
            !value.packages.isEmpty,
            UInt64(value.packages.count) <= L.maximumPackagesPerPlan
        else { return false }
        for index in value.packages.indices {
            let pkg = value.packages[index]
            guard validPackageID(name: pkg.name, architecture: pkg.architecture),
                validVersion(pkg.installed),
                validVersion(pkg.candidate),
                pkg.installed != pkg.candidate,
                validComponent(pkg.component),
                validSHA256Hex(pkg.sha256),
                V.selectionValues.contains(pkg.selection)
            else { return false }
            if index > 0 {
                let prev = value.packages[index - 1]
                guard packageIdentityLess(prev.name, prev.architecture, pkg.name, pkg.architecture)
                else { return false }
            }
        }
        return true
    }

    private static func valid(_ value: UbuntuSecurityUpdateStatusV1) -> Bool {
        guard value.schemaVersion == L.formatVersion,
            UInt64(value.runnerVersion.utf8.count) <= L.runnerVersionUtf8Bytes,
            fullyMatches(value.runnerVersion, "[0-9A-Za-z][0-9A-Za-z.+-]*"),
            V.switchStateValues.contains(value.switchState),
            V.trustStateValues.contains(value.trustState)
        else { return false }
        let ready = value.trustState == V.trustStateReady
        guard (value.keyEpoch != nil) == ready, (value.keyFingerprint != nil) == ready else {
            return false
        }
        if let epoch = value.keyEpoch, let fingerprint = value.keyFingerprint {
            guard (1...L.maximumInteger).contains(epoch), digest(fingerprint) else { return false }
        }
        if let refusal = value.lastRefusal {
            guard validReason(refusal, allowed: V.refusalReasonValues) else { return false }
        }
        return valid(value.assessment)
    }

    private static func valid(_ assessment: UbuntuSecurityUpdateAssessmentV1) -> Bool {
        switch assessment.state {
        case V.assessmentStateStale, V.assessmentStateUnavailable:
            return assessment.observationId == nil && assessment.observedAt == nil
                && assessment.indexDate == nil && assessment.indexExpiresAt == nil
                && assessment.updates == nil
        case V.assessmentStateComplete:
            guard let observationId = assessment.observationId,
                let observedAtText = assessment.observedAt,
                let indexDateText = assessment.indexDate,
                let indexExpiresAtText = assessment.indexExpiresAt,
                let updates = assessment.updates
            else { return false }
            guard identifiers(observationId),
                let observedAt = utcSecond(observedAtText),
                let indexDate = utcSecond(indexDateText),
                let indexExpiresAt = utcSecond(indexExpiresAtText),
                indexDate <= observedAt,
                observedAt < indexExpiresAt,
                UInt64(updates.count) <= L.maximumUpdatesInStatus
            else { return false }
            var eligibilityByID: [UbuntuSecurityUpdatePackageRefV1: String] = [:]
            eligibilityByID.reserveCapacity(updates.count)
            for row in updates {
                let key = UbuntuSecurityUpdatePackageRefV1(
                    name: row.name, architecture: row.architecture)
                guard eligibilityByID[key] == nil,
                    validPackageID(name: row.name, architecture: row.architecture),
                    validVersion(row.installed),
                    validVersion(row.candidate),
                    row.installed != row.candidate,
                    validComponent(row.component),
                    validSHA256Hex(row.sha256),
                    V.eligibilityValues.contains(row.eligibility),
                    V.planStatusValues.contains(row.planStatus)
                else { return false }
                eligibilityByID[key] = row.eligibility
            }
            for row in updates {
                if row.planStatus == V.planStatusReady {
                    guard row.eligibility == V.eligibilityEligible,
                        row.blockReason == nil,
                        UInt64(row.requiredUpgrades.count) <= L.maximumRequiredUpgradesPerPackage
                    else { return false }
                    for index in row.requiredUpgrades.indices {
                        let ref = row.requiredUpgrades[index]
                        guard validPackageID(name: ref.name, architecture: ref.architecture),
                            !(ref.name == row.name && ref.architecture == row.architecture),
                            eligibilityByID[ref] == V.eligibilityEligible
                        else { return false }
                        if index > 0 {
                            let prev = row.requiredUpgrades[index - 1]
                            guard
                                packageIdentityLess(
                                    prev.name, prev.architecture, ref.name, ref.architecture)
                            else { return false }
                        }
                    }
                } else {
                    guard row.requiredUpgrades.isEmpty else { return false }
                    if let reason = row.blockReason {
                        guard validReason(reason, allowed: V.blockReasonValues) else {
                            return false
                        }
                    }
                }
            }
            return true
        default:
            return false
        }
    }

    private static func valid(_ value: UbuntuSecurityUpdateResultV1) -> Bool {
        guard value.schemaVersion == L.formatVersion,
            identifiers(value.runId, value.instanceId, value.deviceId),
            digest(value.deviceKeySha256),
            digest(value.requestDigest),
            V.outcomeValues.contains(value.outcome),
            value.finishedAt <= L.maximumInteger
        else { return false }
        let needsRefusal =
            value.outcome == V.outcomeRefused || value.outcome == V.outcomeUnavailable
        guard (value.refusalReason != nil) == needsRefusal else { return false }
        if let reason = value.refusalReason {
            guard validReason(reason, allowed: V.refusalReasonValues) else { return false }
        }
        let started =
            value.outcome == V.outcomeSucceeded || value.outcome == V.outcomeFailed
            || value.outcome == V.outcomeOutcomeUnknown
        guard (value.startedAt != nil) == started else { return false }
        if let startedAt = value.startedAt {
            guard startedAt <= value.finishedAt, startedAt <= L.maximumInteger else { return false }
        }
        if !started {
            guard value.dpkgExitCode == nil else { return false }
        } else if let exitCode = value.dpkgExitCode {
            guard exitCode <= UInt64(UInt8.max) else { return false }
        }
        guard !value.packages.isEmpty,
            UInt64(value.packages.count) <= L.maximumPackagesPerPlan
        else { return false }
        for index in value.packages.indices {
            let pkg = value.packages[index]
            guard validPackageID(name: pkg.name, architecture: pkg.architecture),
                validVersion(pkg.expectedInstalled),
                validVersion(pkg.expectedCandidate),
                pkg.expectedInstalled != pkg.expectedCandidate,
                pkg.observedBefore.map(validVersion) ?? true,
                pkg.observedAfter.map(validVersion) ?? true,
                V.packageOutcomeStatusValues.contains(pkg.status)
            else { return false }
            if index > 0 {
                let prev = value.packages[index - 1]
                guard packageIdentityLess(prev.name, prev.architecture, pkg.name, pkg.architecture)
                else { return false }
            }
        }
        return true
    }
}
