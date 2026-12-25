import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Why a script work document or record was refused. `code` is one of
/// `ScriptWorkVocabularyV1.refusalValues`.
public struct ScriptWorkRefusalV1: Error, Equatable, Sendable {
    public let code: String
    public init(code: String) { self.code = code }
}

/// A script parameter. It reaches the script as an environment variable only.
public struct ScriptWorkParameterV1: Codable, Equatable, Sendable {
    public var name: String
    public var value: String
    public init(
        name: String,
        value: String
    ) {
        self.name = name
        self.value = value
    }
}

/// A schedule. `intervalSeconds` is present exactly when `kind` is recurring.
public struct ScriptWorkScheduleV1: Codable, Equatable, Sendable {
    public var kind: String
    public var intervalSeconds: UInt64?
    public init(
        kind: String,
        intervalSeconds: UInt64? = nil
    ) {
        self.kind = kind
        self.intervalSeconds = intervalSeconds
    }
}

/// The definition an attribute entry reports to.
public struct ScriptWorkAttributeV1: Codable, Equatable, Sendable {
    public var definitionId: String
    public var valueType: String
    public init(
        definitionId: String,
        valueType: String
    ) {
        self.definitionId = definitionId
        self.valueType = valueType
    }
}

/// The point in a package's life that an entry serves.
public struct ScriptWorkPackageV1: Codable, Equatable, Sendable {
    public var stage: String
    public init(
        stage: String
    ) {
        self.stage = stage
    }
}

/// One approved script. `entryId` is the script ID for an assignment and the request ID otherwise.
public struct ScriptWorkEntryV1: Codable, Equatable, Sendable {
    public var entryId: String
    public var scriptId: String
    public var revision: UInt64
    public var purpose: String
    public var trigger: String
    public var runAs: String
    public var interpreter: String
    public var body: String
    public var parameters: [ScriptWorkParameterV1]
    public var schedule: ScriptWorkScheduleV1
    public var notAfter: UInt64
    public var timeoutMilliseconds: UInt64
    public var outputBytesPerStream: UInt64
    public var attribute: ScriptWorkAttributeV1?
    public var package: ScriptWorkPackageV1?
    public init(
        entryId: String,
        scriptId: String,
        revision: UInt64,
        purpose: String,
        trigger: String,
        runAs: String,
        interpreter: String,
        body: String,
        parameters: [ScriptWorkParameterV1],
        schedule: ScriptWorkScheduleV1,
        notAfter: UInt64,
        timeoutMilliseconds: UInt64,
        outputBytesPerStream: UInt64,
        attribute: ScriptWorkAttributeV1? = nil,
        package: ScriptWorkPackageV1? = nil
    ) {
        self.entryId = entryId
        self.scriptId = scriptId
        self.revision = revision
        self.purpose = purpose
        self.trigger = trigger
        self.runAs = runAs
        self.interpreter = interpreter
        self.body = body
        self.parameters = parameters
        self.schedule = schedule
        self.notAfter = notAfter
        self.timeoutMilliseconds = timeoutMilliseconds
        self.outputBytesPerStream = outputBytesPerStream
        self.attribute = attribute
        self.package = package
    }
}

/// Everything one Mac may run now. An entry missing from the newest document may not start.
public struct ScriptWorkPayloadV1: Codable, Equatable, Sendable {
    public var instanceId: String
    public var signingKeyEpoch: UInt64
    public var deviceKeySha256: String
    public var issuedAt: UInt64
    public var expiresAt: UInt64
    public var entries: [ScriptWorkEntryV1]
    public init(
        instanceId: String,
        signingKeyEpoch: UInt64,
        deviceKeySha256: String,
        issuedAt: UInt64,
        expiresAt: UInt64,
        entries: [ScriptWorkEntryV1]
    ) {
        self.instanceId = instanceId
        self.signingKeyEpoch = signingKeyEpoch
        self.deviceKeySha256 = deviceKeySha256
        self.issuedAt = issuedAt
        self.expiresAt = expiresAt
        self.entries = entries
    }
}

/// Either a typed value or the reason there is none.
public struct ScriptWorkRunAttributeV1: Codable, Equatable, Sendable {
    public var definitionId: String
    public var valueType: String?
    public var value: ManagedScriptAttributeValueV1?
    public var unavailableReason: String?
    public init(
        definitionId: String,
        valueType: String? = nil,
        value: ManagedScriptAttributeValueV1? = nil,
        unavailableReason: String? = nil
    ) {
        self.definitionId = definitionId
        self.valueType = valueType
        self.value = value
        self.unavailableReason = unavailableReason
    }
}

/// Unsigned evidence of one run, or of one that never started. It grants no authority.
public struct ScriptWorkRunV1: Codable, Equatable, Sendable {
    public var schemaVersion: UInt64
    public var runId: String
    public var instanceId: String
    public var deviceKeySha256: String
    public var issuedAt: UInt64
    public var entryId: String
    public var scriptId: String
    public var revision: UInt64
    public var purpose: String
    public var trigger: String
    public var runAs: String
    public var startedAt: UInt64?
    public var finishedAt: UInt64?
    public var outcome: String
    public var exitCode: UInt64?
    public var signal: UInt64?
    public var mayStillBeRunning: Bool
    public var stdout: String
    public var stderr: String
    public var stdoutTruncated: Bool
    public var stderrTruncated: Bool
    public var attribute: ScriptWorkRunAttributeV1?
    public init(
        schemaVersion: UInt64 = ScriptWorkLimitsV1.formatVersion,
        runId: String,
        instanceId: String,
        deviceKeySha256: String,
        issuedAt: UInt64,
        entryId: String,
        scriptId: String,
        revision: UInt64,
        purpose: String,
        trigger: String,
        runAs: String,
        startedAt: UInt64? = nil,
        finishedAt: UInt64? = nil,
        outcome: String,
        exitCode: UInt64? = nil,
        signal: UInt64? = nil,
        mayStillBeRunning: Bool,
        stdout: String,
        stderr: String,
        stdoutTruncated: Bool,
        stderrTruncated: Bool,
        attribute: ScriptWorkRunAttributeV1? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.runId = runId
        self.instanceId = instanceId
        self.deviceKeySha256 = deviceKeySha256
        self.issuedAt = issuedAt
        self.entryId = entryId
        self.scriptId = scriptId
        self.revision = revision
        self.purpose = purpose
        self.trigger = trigger
        self.runAs = runAs
        self.startedAt = startedAt
        self.finishedAt = finishedAt
        self.outcome = outcome
        self.exitCode = exitCode
        self.signal = signal
        self.mayStillBeRunning = mayStillBeRunning
        self.stdout = stdout
        self.stderr = stderr
        self.stdoutTruncated = stdoutTruncated
        self.stderrTruncated = stderrTruncated
        self.attribute = attribute
    }
}

/// One entry that is due but cannot start yet.
public struct ScriptWorkWaitingV1: Codable, Equatable, Sendable {
    public var entryId: String
    public var reason: String
    public init(
        entryId: String,
        reason: String
    ) {
        self.entryId = entryId
        self.reason = reason
    }
}

/// What the runner last recorded about itself. `keyEpoch`, `keyFingerprint` and `pinned` name the
/// policy key it trusts and whether a pin set it. They are present together, or all absent when it
/// trusts none. A ready runner always names its key.
public struct ScriptWorkStatusV1: Codable, Equatable, Sendable {
    public var schemaVersion: UInt64
    public var runnerVersion: String
    public var trustState: String
    public var keyEpoch: UInt64?
    public var keyFingerprint: String?
    public var pinned: Bool?
    public var issuedAtFloor: UInt64
    public var waiting: [ScriptWorkWaitingV1]
    public var droppedResults: UInt64
    public var lastRefusal: String?
    public init(
        schemaVersion: UInt64 = ScriptWorkLimitsV1.formatVersion,
        runnerVersion: String,
        trustState: String,
        keyEpoch: UInt64? = nil,
        keyFingerprint: String? = nil,
        pinned: Bool? = nil,
        issuedAtFloor: UInt64,
        waiting: [ScriptWorkWaitingV1],
        droppedResults: UInt64,
        lastRefusal: String? = nil
    ) {
        self.schemaVersion = schemaVersion
        self.runnerVersion = runnerVersion
        self.trustState = trustState
        self.keyEpoch = keyEpoch
        self.keyFingerprint = keyFingerprint
        self.pinned = pinned
        self.issuedAtFloor = issuedAtFloor
        self.waiting = waiting
        self.droppedResults = droppedResults
        self.lastRefusal = lastRefusal
    }
}

/// The unsigned public policy key. Its only authority is the TLS connection it came over. It cannot
/// carry a signed key change: those will use a separate record.
public struct PolicyRootV1: Codable, Equatable, Sendable {
    public var schemaVersion: UInt64
    public var instanceId: String
    public var origin: String
    public var signingKeyEpoch: UInt64
    public var publicKey: String
    public init(
        schemaVersion: UInt64 = ScriptWorkLimitsV1.formatVersion,
        instanceId: String,
        origin: String,
        signingKeyEpoch: UInt64,
        publicKey: String
    ) {
        self.schemaVersion = schemaVersion
        self.instanceId = instanceId
        self.origin = origin
        self.signingKeyEpoch = signingKeyEpoch
        self.publicKey = publicKey
    }
}

/// What a reader already holds and never takes from the document.
public struct ScriptWorkTrustV1: Equatable, Sendable {
    public var instanceId: String
    public var signingKeyEpoch: UInt64
    public var publicKey: String
    public var deviceKeySha256: String
    public init(
        instanceId: String, signingKeyEpoch: UInt64, publicKey: String, deviceKeySha256: String
    ) {
        self.instanceId = instanceId
        self.signingKeyEpoch = signingKeyEpoch
        self.publicKey = publicKey
        self.deviceKeySha256 = deviceKeySha256
    }
}

/// A document that passed every check. `payloadSha256` is the unpadded base64url SHA-256 of the
/// payload bytes that were signed, so a runner can tell a repeated document from a different one
/// issued at the same time.
public struct AuthenticatedScriptWorkV1: Equatable, Sendable {
    public let payload: ScriptWorkPayloadV1
    public let payloadSha256: String
}

public enum ScriptWorkProtocolV1 {
    private typealias L = ScriptWorkLimitsV1
    private typealias V = ScriptWorkVocabularyV1
    private typealias Base64 = DeviceAuthenticationProtocolV1

    private struct Envelope: Codable {
        var schemaVersion: UInt64
        var payload: String
        var signature: String
    }

    private static let malformed = ScriptWorkRefusalV1(code: ScriptWorkVocabularyV1.refusalMalformed)

    /// The digest that names a Mac in signed work: SHA-256 over its 65-byte X9.63 public key.
    public static func deviceKeySHA256(publicKey: String) throws -> String {
        let point = try refusing { try Base64.validateP256PublicKey(publicKey) }
        return Base64.encodeCanonicalBase64URL(Data(SHA256.hash(point)))
    }

    /// Frames the domain and the exact payload bytes, each after its four-byte big-endian length.
    public static func signedBytes(payload: Data) throws -> Data {
        guard !payload.isEmpty, UInt64(payload.count) <= L.payloadBytes else { throw malformed }
        var output = Data()
        for field in [Data(V.signatureDomain.utf8), payload] {
            withUnsafeBytes(of: UInt32(field.count).bigEndian) { output.append(contentsOf: $0) }
            output.append(field)
        }
        return output
    }

    /// Checks the signature over the received payload bytes before it parses them, then the server,
    /// this Mac's key and the document's time. The caller still owns replay: it must refuse a
    /// document older than the newest it has accepted.
    public static func authenticate(
        _ data: Data, trust: ScriptWorkTrustV1, nowMilliseconds: UInt64
    ) throws -> AuthenticatedScriptWorkV1 {
        let (payload, signature) = try refusing { () -> (Data, String) in
            let envelope: Envelope = try decode(
                data, bytes: L.envelopeBytes, unsigned: ["schemaVersion"], shape: envelopeShape)
            guard envelope.schemaVersion == L.formatVersion else { throw malformed }
            _ = try Base64.decodeCanonicalBase64URL(envelope.signature, expectedByteCount: 64)
            let payload = try Base64.decodeCanonicalBase64URL(
                envelope.payload, expectedByteCount: envelope.payload.utf8.count * 3 / 4)
            return (payload, envelope.signature)
        }
        let signed = try signedBytes(payload: payload)
        guard verify(signed, signature: signature, publicKey: trust.publicKey) else {
            throw ScriptWorkRefusalV1(code: V.refusalSignatureInvalid)
        }
        let value = try decodePayload(payload)
        guard value.instanceId == trust.instanceId, value.signingKeyEpoch == trust.signingKeyEpoch
        else { throw ScriptWorkRefusalV1(code: V.refusalWrongServer) }
        guard value.deviceKeySha256 == trust.deviceKeySha256 else {
            throw ScriptWorkRefusalV1(code: V.refusalWrongDevice)
        }
        guard
            value.issuedAt <= nowMilliseconds
                || value.issuedAt - nowMilliseconds <= L.futureSkewMilliseconds
        else { throw ScriptWorkRefusalV1(code: V.refusalIssuedInFuture) }
        guard nowMilliseconds < value.expiresAt else {
            throw ScriptWorkRefusalV1(code: V.refusalExpired)
        }
        return AuthenticatedScriptWorkV1(
            payload: value,
            payloadSha256: Base64.encodeCanonicalBase64URL(Data(SHA256.hash(payload))))
    }

    /// Checks one payload on its own terms. It is not authority: use `authenticate`.
    public static func decodePayload(_ data: Data) throws -> ScriptWorkPayloadV1 {
        try refusing {
            let value: ScriptWorkPayloadV1 = try decode(
                data, bytes: L.payloadBytes,
                unsigned: [
                    "signingKeyEpoch", "issuedAt", "expiresAt", "revision", "notAfter",
                    "timeoutMilliseconds", "outputBytesPerStream", "intervalSeconds",
                ], shape: payloadShape)
            guard valid(value) else { throw malformed }
            return value
        }
    }

    /// Checks one run record on its own terms.
    public static func decodeRun(_ data: Data) throws -> ScriptWorkRunV1 {
        try refusing {
            let value: ScriptWorkRunV1 = try decode(
                data, bytes: L.runBytes,
                unsigned: [
                    "schemaVersion", "issuedAt", "revision", "startedAt", "finishedAt", "exitCode", "signal",
                ], shape: runShape)
            guard valid(value),
                value.attribute?.valueType != V.valueTypeInteger
                    || managedScriptIntegerIsPlainlySpelled(data)
            else { throw malformed }
            return value
        }
    }

    public static func encodeRun(_ value: ScriptWorkRunV1) throws -> Data {
        let data = try encode(value)
        _ = try decodeRun(data)
        return data
    }

    /// Checks one runner status.
    public static func decodeStatus(_ data: Data) throws -> ScriptWorkStatusV1 {
        try refusing {
            let value: ScriptWorkStatusV1 = try decode(
                data, bytes: L.statusBytes,
                unsigned: ["schemaVersion", "keyEpoch", "issuedAtFloor", "droppedResults"],
                shape: statusShape)
            guard valid(value) else { throw malformed }
            return value
        }
    }

    public static func encodeStatus(_ value: ScriptWorkStatusV1) throws -> Data {
        let data = try encode(value)
        _ = try decodeStatus(data)
        return data
    }

    /// Checks one policy root answer. The caller must compare `origin` with the address it asked.
    public static func decodePolicyRoot(_ data: Data) throws -> PolicyRootV1 {
        try refusing {
            let value: PolicyRootV1 = try decode(
                data, bytes: L.policyRootBytes, unsigned: ["schemaVersion", "signingKeyEpoch"],
                shape: policyRootShape)
            _ = try Base64.validateP256PublicKey(value.publicKey)
            guard value.schemaVersion == L.formatVersion, identifiers(value.instanceId),
                value.signingKeyEpoch <= L.maximumInteger,
                EffectivePolicyProtocolV2.isCanonicalHTTPSOrigin(value.origin)
            else { throw malformed }
            return value
        }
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
    private static let payloadShape = leaves(
        ["instanceId", "signingKeyEpoch", "deviceKeySha256", "issuedAt", "expiresAt"],
        [
            "entries": .array(
                leaves(
                    [
                        "entryId", "scriptId", "revision", "purpose", "trigger", "runAs", "interpreter",
                        "body", "notAfter", "timeoutMilliseconds", "outputBytesPerStream",
                    ],
                    [
                        "parameters": .array(leaves(["name", "value"])),
                        "schedule": leaves(["kind", "intervalSeconds"], optional: ["intervalSeconds"]),
                        "attribute": leaves(["definitionId", "valueType"]),
                        "package": leaves(["stage"]),
                    ], optional: ["attribute", "package"]))
        ])
    private static let runShape = leaves(
        [
            "schemaVersion", "runId", "instanceId", "deviceKeySha256", "issuedAt", "entryId",
            "scriptId", "revision", "purpose", "trigger", "runAs", "startedAt", "finishedAt", "outcome",
            "exitCode", "signal", "mayStillBeRunning", "stdout", "stderr", "stdoutTruncated",
            "stderrTruncated",
        ],
        [
            "attribute": leaves(
                ["definitionId", "valueType", "value", "unavailableReason"],
                optional: ["valueType", "value", "unavailableReason"])
        ], optional: ["startedAt", "finishedAt", "exitCode", "signal", "attribute"])
    private static let statusShape = leaves(
        [
            "schemaVersion", "runnerVersion", "trustState", "keyEpoch", "keyFingerprint", "pinned",
            "issuedAtFloor", "droppedResults", "lastRefusal",
        ], ["waiting": .array(leaves(["entryId", "reason"]))],
        optional: ["keyEpoch", "keyFingerprint", "pinned", "lastRefusal"])
    private static let policyRootShape = leaves([
        "schemaVersion", "instanceId", "origin", "signingKeyEpoch", "publicKey",
    ])

    // MARK: - Rules

    /// The limits that depend on what an entry is for.
    private static func bounds(_ purpose: String) -> (
        body: UInt64, timeout: UInt64, output: UInt64, interval: UInt64
    ) {
        purpose == V.purposeAttribute
            ? (
                L.attributeBodyBytes, L.attributeTimeoutMilliseconds, L.attributeOutputBytesPerStream,
                L.attributeMinimumIntervalSeconds
            )
            : (
                L.libraryBodyBytes, L.libraryTimeoutMilliseconds, L.libraryOutputBytesPerStream,
                L.libraryMinimumIntervalSeconds
            )
    }

    private static func identifiers(_ values: String...) -> Bool {
        values.allSatisfy {
            (try? V4JSON.uuid($0)) != nil && $0 != "00000000-0000-0000-0000-000000000000"
        }
    }

    private static func digest(_ value: String) -> Bool {
        (try? Base64.decodeCanonicalBase64URL(value, expectedByteCount: 32)) != nil
    }

    private static func plain(_ value: String, _ maximum: UInt64) -> Bool {
        UInt64(value.utf8.count) <= maximum && !value.utf8.contains(0)
    }

    private static func distinct(_ values: [String]) -> Bool {
        // Compare bytes: Swift strings treat canonically equivalent text as equal.
        Set(values.map { Data($0.utf8) }).count == values.count
    }

    /// Checks the members that a signed entry and its run record share.
    private static func identity(
        entryId: String, scriptId: String, revision: UInt64, purpose: String, trigger: String,
        runAs: String
    ) -> Bool {
        let triggers: [String]
        switch purpose {
        case V.purposeLibrary: triggers = [V.triggerAssignment, V.triggerRunNow, V.triggerRetry]
        case V.purposeAttribute: triggers = [V.triggerAssignment]
        case V.purposePackage: triggers = [V.triggerPackage]
        default: return false
        }
        return triggers.contains(trigger) && identifiers(entryId, scriptId)
            && (trigger != V.triggerAssignment || entryId == scriptId)
            && (1...L.maximumInteger).contains(revision) && V.runAsValues.contains(runAs)
    }

    private static func valid(_ value: ScriptWorkPayloadV1) -> Bool {
        guard identifiers(value.instanceId), digest(value.deviceKeySha256),
            value.signingKeyEpoch <= L.maximumInteger, value.expiresAt <= L.maximumInteger,
            value.expiresAt >= value.issuedAt,
            value.expiresAt - value.issuedAt == L.lifetimeMilliseconds
        else { return false }
        let attributes = value.entries.filter { $0.purpose == V.purposeAttribute }.count
        return UInt64(attributes) <= L.attributeEntries
            && UInt64(value.entries.count - attributes) <= L.libraryEntries
            && distinct(value.entries.map(\.entryId))
            && value.entries.allSatisfy {
                $0.notAfter > value.issuedAt && $0.notAfter <= value.expiresAt && valid($0)
            }
    }

    private static func valid(_ entry: ScriptWorkEntryV1) -> Bool {
        let bounds = bounds(entry.purpose)
        guard
            identity(
                entryId: entry.entryId, scriptId: entry.scriptId, revision: entry.revision,
                purpose: entry.purpose, trigger: entry.trigger, runAs: entry.runAs),
            V.interpreterValues.contains(entry.interpreter), !entry.body.isEmpty,
            entry.body.unicodeScalars.first?.value != 0xfeff,
            plain(entry.body, bounds.body), (1...bounds.timeout).contains(entry.timeoutMilliseconds),
            (1...bounds.output).contains(entry.outputBytesPerStream),
            UInt64(entry.parameters.count) <= L.parametersPerEntry,
            distinct(entry.parameters.map(\.name)),
            entry.parameters.allSatisfy({ parameter in
                let named =
                    fullyMatches(parameter.name, "PARAM_[A-Za-z0-9_]+")
                    && UInt64(parameter.name.utf8.count) <= L.parameterNameBytes
                return
                    (named
                    || entry.purpose == V.purposePackage
                        // Compare bytes, as `distinct` does: Swift reads U+212A as equal to K.
                        && V.packageParameterValues.contains { $0.utf8.elementsEqual(parameter.name.utf8) })
                    && plain(parameter.value, L.parameterValueBytes)
            }),
            (entry.attribute != nil) == (entry.purpose == V.purposeAttribute),
            (entry.package != nil) == (entry.purpose == V.purposePackage)
        else { return false }
        switch (entry.schedule.kind, entry.schedule.intervalSeconds) {
        case ("once", nil):
            guard entry.purpose != V.purposeAttribute else { return false }
        case ("recurring", let interval?):
            guard entry.trigger == V.triggerAssignment, interval >= bounds.interval,
                interval <= L.maximumIntervalSeconds
            else { return false }
        default: return false
        }
        if let attribute = entry.attribute {
            return identifiers(attribute.definitionId) && V.valueTypeValues.contains(attribute.valueType)
        }
        return entry.package.map { V.packageStageValues.contains($0.stage) } ?? true
    }

    private static func valid(_ run: ScriptWorkRunV1) -> Bool {
        let output = bounds(run.purpose).output
        let started = run.outcome != V.outcomeNotStarted
        let truncated = run.stdoutTruncated || run.stderrTruncated
        guard run.schemaVersion == L.formatVersion, identifiers(run.runId, run.instanceId),
            digest(run.deviceKeySha256), run.issuedAt <= L.maximumInteger,
            identity(
                entryId: run.entryId, scriptId: run.scriptId, revision: run.revision,
                purpose: run.purpose, trigger: run.trigger, runAs: run.runAs),
            V.outcomeValues.contains(run.outcome), UInt64(run.stdout.utf8.count) <= output,
            UInt64(run.stderr.utf8.count) <= output,
            (run.startedAt != nil) == started, (run.finishedAt != nil) == started,
            (run.exitCode != nil) == (run.outcome == V.outcomeExited),
            (run.signal != nil) == (run.outcome == V.outcomeSignalled),
            run.exitCode.map({ $0 <= L.exitCode }) ?? true,
            run.signal.map({ (1...L.signal).contains($0) }) ?? true
        else { return false }
        if let start = run.startedAt, let finish = run.finishedAt {
            guard start <= finish, finish <= L.maximumInteger else { return false }
        }
        // No process existed, so there is nothing to capture and nothing left behind.
        if !started || run.outcome == V.outcomeInterpreterUnavailable
            || run.outcome == V.outcomeStartFailed
        {
            guard !run.mayStillBeRunning, !truncated, run.stdout.isEmpty, run.stderr.isEmpty
            else { return false }
        }
        guard let attribute = run.attribute else { return true }
        guard run.purpose == V.purposeAttribute, run.exitCode == 0, !truncated,
            identifiers(attribute.definitionId)
        else { return false }
        if let reason = attribute.unavailableReason {
            return attribute.valueType == nil && attribute.value == nil
                && V.unavailableReasonValues.contains(reason)
        }
        // The value rules are those of a managed script result, within this contract's limits.
        return validManagedScriptResultAttributeV1(
            ManagedScriptResultAttributeV1(
                definitionId: attribute.definitionId, valueType: attribute.valueType,
                value: attribute.value),
            bounds: ManagedScriptAttributeBounds(
                stringBytes: L.attributeStringBytes,
                integers: -Int64(L.attributeIntegerMagnitude)...Int64(L.attributeIntegerMagnitude)))
    }

    /// The three key members are present together or not at all. A ready runner has them.
    private static func validKey(_ status: ScriptWorkStatusV1) -> Bool {
        switch (status.keyEpoch, status.keyFingerprint, status.pinned) {
        case (nil, nil, nil): return status.trustState != V.trustStateReady
        case (let epoch?, let fingerprint?, .some):
            return epoch <= L.maximumInteger && digest(fingerprint)
        default: return false
        }
    }

    private static func valid(_ status: ScriptWorkStatusV1) -> Bool {
        status.schemaVersion == L.formatVersion
            && UInt64(status.runnerVersion.utf8.count) <= L.runnerVersionBytes
            && fullyMatches(status.runnerVersion, "[0-9A-Za-z][0-9A-Za-z.+-]*")
            && V.trustStateValues.contains(status.trustState)
            && validKey(status)
            && status.issuedAtFloor <= L.maximumInteger && status.droppedResults <= L.maximumInteger
            && UInt64(status.waiting.count) <= L.waitingEntries
            && distinct(status.waiting.map(\.entryId))
            && status.waiting.allSatisfy {
                identifiers($0.entryId) && V.waitingReasonValues.contains($0.reason)
            }
            && (status.lastRefusal.map { V.refusalValues.contains($0) } ?? true)
    }
}
