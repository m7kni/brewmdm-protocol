import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public enum ManagedScriptProtocolError: Error, Equatable, Sendable {
    case invalidProtocol
}

/// A run schedule: once per device and script revision, or recurring with a minimum interval.
/// `intervalSeconds` is present exactly when `kind` is recurring.
public struct ManagedScriptScheduleV1: Codable, Equatable, Sendable {
    public var kind: String
    public var intervalSeconds: UInt64?
    public init(kind: String, intervalSeconds: UInt64? = nil) {
        self.kind = kind
        self.intervalSeconds = intervalSeconds
    }
}

/// The signed per-run limits.
public struct ManagedScriptRunLimitsV1: Codable, Equatable, Sendable {
    public var timeoutMilliseconds: UInt64
    public var outputBytesPerStream: UInt64
    public init(timeoutMilliseconds: UInt64, outputBytesPerStream: UInt64) {
        self.timeoutMilliseconds = timeoutMilliseconds
        self.outputBytesPerStream = outputBytesPerStream
    }
}

/// The custom attribute an attribute script feeds.
public struct ManagedScriptAttributeV1: Codable, Equatable, Sendable {
    public var definitionId: String
    public var valueType: String
    public init(definitionId: String, valueType: String) {
        self.definitionId = definitionId
        self.valueType = valueType
    }
}

/// One effective-policy v6 managedScripts entry. An administrator entry carries an explicit
/// coordinator-root or signed-in-user context and no attribute; an attribute entry keeps the
/// daemon-non-root context and names its attribute. A reader never fills in or changes either.
public struct ManagedScriptV2: Codable, Equatable, Sendable {
    public var scriptId: String
    public var scriptRevision: UInt64
    public var purpose: String
    public var interpreter: String
    public var executionContext: String
    public var body: String
    public var schedule: ManagedScriptScheduleV1
    public var runLimits: ManagedScriptRunLimitsV1
    public var attribute: ManagedScriptAttributeV1?
    public init(
        scriptId: String, scriptRevision: UInt64, purpose: String, interpreter: String,
        executionContext: String, body: String, schedule: ManagedScriptScheduleV1,
        runLimits: ManagedScriptRunLimitsV1, attribute: ManagedScriptAttributeV1? = nil
    ) {
        self.scriptId = scriptId
        self.scriptRevision = scriptRevision
        self.purpose = purpose
        self.interpreter = interpreter
        self.executionContext = executionContext
        self.body = body
        self.schedule = schedule
        self.runLimits = runLimits
        self.attribute = attribute
    }
}

/// The v4 payload terms with a v6 schema revision and the optional managed script list.
public struct EffectivePolicyPayloadV6: Codable, Equatable, Sendable {
    public var schemaRevision: String
    public var formulae: EffectivePolicyRulesV2
    public var casks: EffectivePolicyRulesV2
    public var forbiddenLicences: [String]?
    public var forbiddenPackages: [EffectivePolicyEnvelopeV2PackageReference]?
    public var allowedTaps: [String]?
    public var administratorContact: EffectivePolicyEnvelopeV2AdministratorContact?
    public var upgradeSafety: EffectivePolicyEnvelopeV2UpgradeSafety?
    public var versionLockAssignment: VersionLockAssignmentV1?
    public var versionCeilings: [VersionCeilingV1]?
    public var managedScripts: [ManagedScriptV2]?
    public init(
        schemaRevision: String, formulae: EffectivePolicyRulesV2, casks: EffectivePolicyRulesV2,
        forbiddenLicences: [String]? = nil,
        forbiddenPackages: [EffectivePolicyEnvelopeV2PackageReference]? = nil,
        allowedTaps: [String]? = nil,
        administratorContact: EffectivePolicyEnvelopeV2AdministratorContact? = nil,
        upgradeSafety: EffectivePolicyEnvelopeV2UpgradeSafety? = nil,
        versionLockAssignment: VersionLockAssignmentV1? = nil,
        versionCeilings: [VersionCeilingV1]? = nil, managedScripts: [ManagedScriptV2]? = nil
    ) {
        self.schemaRevision = schemaRevision
        self.formulae = formulae
        self.casks = casks
        self.forbiddenLicences = forbiddenLicences
        self.forbiddenPackages = forbiddenPackages
        self.allowedTaps = allowedTaps
        self.administratorContact = administratorContact
        self.upgradeSafety = upgradeSafety
        self.versionLockAssignment = versionLockAssignment
        self.versionCeilings = versionCeilings
        self.managedScripts = managedScripts
    }
}

/// The signed effective-policy v6 transport.
public struct EffectivePolicyEnvelopeV6: Codable, Equatable, Sendable {
    public var schemaId: String
    public var protocolVersion: UInt64
    public var instanceId: String
    public var deviceId: String
    public var baselineRevision: UInt64
    public var effectiveRevision: UInt64
    public var signingKeyEpoch: UInt64
    public var issuedAt: UInt64
    public var payload: EffectivePolicyPayloadV6
    public var canonicalPayloadSha256: String
    public var canonicalPayloadLength: UInt64
    public var signatures: [EffectivePolicySignatureV2]
    public init(
        schemaId: String, protocolVersion: UInt64, instanceId: String, deviceId: String,
        baselineRevision: UInt64, effectiveRevision: UInt64, signingKeyEpoch: UInt64,
        issuedAt: UInt64, payload: EffectivePolicyPayloadV6, canonicalPayloadSha256: String,
        canonicalPayloadLength: UInt64, signatures: [EffectivePolicySignatureV2]
    ) {
        self.schemaId = schemaId
        self.protocolVersion = protocolVersion
        self.instanceId = instanceId
        self.deviceId = deviceId
        self.baselineRevision = baselineRevision
        self.effectiveRevision = effectiveRevision
        self.signingKeyEpoch = signingKeyEpoch
        self.issuedAt = issuedAt
        self.payload = payload
        self.canonicalPayloadSha256 = canonicalPayloadSha256
        self.canonicalPayloadLength = canonicalPayloadLength
        self.signatures = signatures
    }
}

private struct ManagedScriptBoundsV1 {
    let bodyMinimum: UInt64
    let bodyMaximum: UInt64
    let timeoutMinimum: UInt64
    let timeoutMaximum: UInt64
    let outputMinimum: UInt64
    let outputMaximum: UInt64
    let intervalMinimum: UInt64
    let intervalMaximum: UInt64
    let outputText: UInt64
    let resultIngress: UInt64

    static func forPurpose(_ purpose: String) -> ManagedScriptBoundsV1? {
        typealias L = ManagedScriptLimitsV1
        switch purpose {
        case ManagedScriptV1Constants.purposeAdmin:
            return ManagedScriptBoundsV1(
                bodyMinimum: L.adminBodyMinimumBytes, bodyMaximum: L.adminBodyUTF8Bytes,
                timeoutMinimum: L.adminTimeoutMillisecondsMinimum,
                timeoutMaximum: L.adminTimeoutMillisecondsMaximum,
                outputMinimum: L.adminOutputBytesPerStreamMinimum,
                outputMaximum: L.adminOutputBytesPerStreamMaximum,
                intervalMinimum: L.adminIntervalSecondsMinimum,
                intervalMaximum: L.adminIntervalSecondsMaximum, outputText: L.adminOutputTextUTF8Bytes,
                resultIngress: L.adminResultIngressBytes)
        case ManagedScriptV1Constants.purposeAttribute:
            return ManagedScriptBoundsV1(
                bodyMinimum: L.attributeBodyMinimumBytes, bodyMaximum: L.attributeBodyUTF8Bytes,
                timeoutMinimum: L.attributeTimeoutMillisecondsMinimum,
                timeoutMaximum: L.attributeTimeoutMillisecondsMaximum,
                outputMinimum: L.attributeOutputBytesPerStreamMinimum,
                outputMaximum: L.attributeOutputBytesPerStreamMaximum,
                intervalMinimum: L.attributeIntervalSecondsMinimum,
                intervalMaximum: L.attributeIntervalSecondsMaximum,
                outputText: L.attributeOutputTextUTF8Bytes, resultIngress: L.attributeResultIngressBytes)
        default:
            return nil
        }
    }
}

private func managedScriptWithin(_ value: UInt64, _ minimum: UInt64, _ maximum: UInt64) -> Bool {
    value >= minimum && value <= maximum
}

private func managedScriptUUID(_ text: String) -> Bool {
    (try? V4JSON.uuid(text)) != nil
}

/// Checks a managedScripts list as a v6 reader must: non-empty, ascending bytewise script ID
/// with no repeat, within the per-purpose counts, and every entry valid for its purpose. It
/// never reorders or repairs the list, and a valid list grants nothing outside a verified policy.
public func validateManagedScriptsV2(_ entries: [ManagedScriptV2]) throws {
    guard !entries.isEmpty else { throw ManagedScriptProtocolError.invalidProtocol }
    var admin: UInt64 = 0
    var attribute: UInt64 = 0
    for (index, entry) in entries.enumerated() {
        guard validManagedScriptV2(entry),
            index == 0 || entries[index - 1].scriptId.utf8.lexicographicallyPrecedes(entry.scriptId.utf8)
        else { throw ManagedScriptProtocolError.invalidProtocol }
        if entry.purpose == ManagedScriptV1Constants.purposeAdmin { admin += 1 } else { attribute += 1 }
    }
    guard admin <= ManagedScriptLimitsV1.adminScriptsPerPolicy,
        attribute <= ManagedScriptLimitsV1.attributeScriptsPerPolicy
    else { throw ManagedScriptProtocolError.invalidProtocol }
}

func validManagedScriptV2(
    _ entry: ManagedScriptV2,
    adminContexts: [String] = ManagedScriptV1Constants.executionContextV2Values
) -> Bool {
    guard let bounds = ManagedScriptBoundsV1.forPurpose(entry.purpose),
        managedScriptUUID(entry.scriptId), entry.scriptRevision >= 1,
        entry.scriptRevision <= EffectivePolicyV2Generated.maximumSafeInteger,
        ManagedScriptV1Constants.interpreterValues.contains(entry.interpreter)
    else { return false }
    if entry.purpose == ManagedScriptV1Constants.purposeAdmin {
        guard entry.attribute == nil,
            adminContexts.contains(entry.executionContext)
        else { return false }
    } else {
        guard let attribute = entry.attribute,
            ManagedScriptV1Constants.executionContextV1Values.contains(entry.executionContext),
            ManagedScriptV1Constants.attributeValueTypeValues.contains(attribute.valueType),
            managedScriptUUID(attribute.definitionId)
        else { return false }
    }
    guard managedScriptWithin(UInt64(entry.body.utf8.count), bounds.bodyMinimum, bounds.bodyMaximum),
        fullyMatches(entry.body, ManagedScriptV1Constants.bodyPattern),
        managedScriptWithin(
            entry.runLimits.timeoutMilliseconds, bounds.timeoutMinimum, bounds.timeoutMaximum),
        managedScriptWithin(
            entry.runLimits.outputBytesPerStream, bounds.outputMinimum, bounds.outputMaximum)
    else { return false }
    switch entry.schedule.kind {
    case ManagedScriptV1Constants.scheduleOnce:
        return entry.schedule.intervalSeconds == nil
    case ManagedScriptV1Constants.scheduleRecurring:
        guard let interval = entry.schedule.intervalSeconds else { return false }
        return managedScriptWithin(interval, bounds.intervalMinimum, bounds.intervalMaximum)
    default:
        return false
    }
}

/// Strict v6 data codecs. These APIs do not authenticate a reader, select trust, persist a
/// revision floor, or authorize execution of any script.
public enum EffectivePolicyProtocolV6 {
    public static func decodeEffectivePolicyV6(
        _ data: Data, capabilities: Set<String>
    ) throws -> EffectivePolicyEnvelopeV6 {
        try preflight(data)
        try envelopeShape.validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(EffectivePolicyEnvelopeV6.self, from: data)
        _ = try validatedCanonicalPayload(value, capabilities: capabilities)
        return value
    }

    /// A data transformation, not actor or reader authority. The script list keeps its validated order.
    public static func canonicalEffectivePolicyPayloadV6(
        _ payload: EffectivePolicyPayloadV6
    ) throws -> Data {
        guard payload.schemaRevision == ManagedScriptV1Constants.effectivePolicyPayloadSchemaRevisionV6
        else { throw invalid() }
        // The inherited terms are exactly the v4 payload terms; their codec owns that validation.
        let inherited = EffectivePolicyPayloadV4(
            schemaRevision: "brewmdm.effective-policy/v4", formulae: payload.formulae,
            casks: payload.casks, forbiddenLicences: payload.forbiddenLicences,
            forbiddenPackages: payload.forbiddenPackages, allowedTaps: payload.allowedTaps,
            administratorContact: payload.administratorContact, upgradeSafety: payload.upgradeSafety,
            versionLockAssignment: payload.versionLockAssignment,
            versionCeilings: payload.versionCeilings)
        _ = try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(inherited)
        if let scripts = payload.managedScripts {
            do { try validateManagedScriptsV2(scripts) } catch { throw invalid() }
        }
        var object = try V4JSON.object(payload)
        // Synthesized Codable omits nil optionals, whereas deadlineAt is REQUIRED and nullable.
        if let safety = payload.upgradeSafety {
            var so = try V4JSON.object(safety)
            so["packages"] = try safety.packages.map { entry -> [String: Any] in
                var o = try V4JSON.object(entry)
                if entry.deadlineAt == nil { o["deadlineAt"] = NSNull() }
                return o
            }
            object["upgradeSafety"] = so
        }
        let bytes = try V4JSON.canonical(object)
        guard bytes.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else { throw invalid() }
        return bytes
    }

    /// Validates and renders a bundle with its exact canonical payload.
    public static func encodeEffectivePolicyV6(
        _ value: EffectivePolicyEnvelopeV6, capabilities: Set<String>
    ) throws -> Data {
        let canonical = try validatedCanonicalPayload(value, capabilities: capabilities)
        var envelope = try V4JSON.object(value)
        envelope["payload"] = try JSONSerialization.jsonObject(with: canonical)
        let data = try V4JSON.canonical(envelope)
        try preflight(data)
        return data
    }

    /// The inherited signature preimage with the version 6 frame.
    public static func buildEffectivePolicySignedBytesV6(
        _ value: EffectivePolicyEnvelopeV6, capabilities: Set<String>
    ) throws -> Data {
        _ = try validatedCanonicalPayload(value, capabilities: capabilities)
        return try V4JSON.frame([
            Data(EffectivePolicyProtocolV2.effectivePolicyDomain.utf8),
            Data([UInt8(ManagedScriptV1Constants.effectivePolicyProtocolVersionV6)]),
            V4JSON.uuid(value.instanceId), V4JSON.uuid(value.deviceId),
            V4JSON.unsigned(value.baselineRevision), V4JSON.unsigned(value.effectiveRevision),
            V4JSON.unsigned(value.signingKeyEpoch), V4JSON.unsigned(value.issuedAt),
            DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
                value.canonicalPayloadSha256,
                expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes),
            V4JSON.unsigned(value.canonicalPayloadLength),
        ])
    }

    /// Verifies the selected (last) signature over the v6 preimage.
    public static func verifyEffectivePolicyV6(
        _ value: EffectivePolicyEnvelopeV6, publicKey: String, capabilities: Set<String>
    ) throws -> Bool {
        let bytes = try buildEffectivePolicySignedBytesV6(value, capabilities: capabilities)
        guard let signature = value.signatures.last else { throw invalid() }
        let key = try P256.Signing.PublicKey(
            x963Representation: DeviceAuthenticationProtocolV2.validateP256PublicKey(publicKey))
        let parsed = try P256.Signing.ECDSASignature(
            rawRepresentation: DeviceAuthenticationProtocolV2.validateP1363Signature(signature.signature))
        return key.isValidSignature(parsed, for: bytes)
    }

    private static func validatedCanonicalPayload(
        _ value: EffectivePolicyEnvelopeV6, capabilities: Set<String>
    ) throws -> Data {
        guard capabilities.contains(managedScriptsReaderCapabilityV2),
            value.schemaId == ManagedScriptV1Constants.effectivePolicySchemaIdV6,
            value.protocolVersion == ManagedScriptV1Constants.effectivePolicyProtocolVersionV6,
            [value.baselineRevision, value.effectiveRevision, value.signingKeyEpoch, value.issuedAt]
                .allSatisfy({ $0 <= EffectivePolicyV2Generated.maximumSafeInteger }),
            !value.signatures.isEmpty,
            value.signatures.count <= EffectivePolicyV2Generated.maximumSignatures,
            value.signatures.last?.epoch == value.signingKeyEpoch
        else { throw invalid() }
        _ = try V4JSON.uuid(value.instanceId)
        _ = try V4JSON.uuid(value.deviceId)
        for (index, signature) in value.signatures.enumerated() {
            guard signature.epoch <= EffectivePolicyV2Generated.maximumSafeInteger,
                index == 0 || value.signatures[index - 1].epoch < signature.epoch
            else { throw invalid() }
            _ = try DeviceAuthenticationProtocolV2.validateP1363Signature(signature.signature)
        }
        if let assignment = value.payload.versionLockAssignment {
            guard capabilities.contains(VersionLockProtocolV1.capability),
                assignment.effectiveRevision == value.effectiveRevision
            else { throw invalid() }
        }
        // Validate the original checksum spelling in the decoder too: String equality is not byte equality.
        let declaredDigest = try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            value.canonicalPayloadSha256,
            expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes)
        let canonical = try canonicalEffectivePolicyPayloadV6(value.payload)
        guard value.canonicalPayloadLength == UInt64(canonical.count),
            declaredDigest == Data(BrewMDMCryptoSHA256.hash(data: canonical))
        else { throw invalid() }
        // Budget the complete final envelope: JSON quoting, present empty arrays, signatures and header.
        var envelope = try V4JSON.object(value)
        envelope["payload"] = try JSONSerialization.jsonObject(with: canonical)
        try preflight(V4JSON.canonical(envelope))
        return canonical
    }

    static func preflight(_ data: Data, extraUnsigned: [String] = []) throws {
        try V4JSON.preflight(
            data, bytes: EffectivePolicyV2Generated.outerIngressBytes,
            depth: EffectivePolicyV2Generated.nestingDepth,
            nodes: EffectivePolicyV2Generated.aggregateJsonNodes,
            unsigned: [
                "protocolVersion", "baselineRevision", "effectiveRevision", "signingKeyEpoch",
                "canonicalPayloadLength", "epoch", "schemaVersion", "startMinute", "endMinute",
                "scriptRevision", "timeoutMilliseconds", "outputBytesPerStream", "intervalSeconds",
            ] + extraUnsigned,
            nullableUnsigned: ["deadlineAt"], unsignedOrString: ["issuedAt"],
            plainMemberNames: true)
    }

    private static func invalid() -> EffectivePolicyProtocolError { .invalidEnvelope }

    static let scriptShape: V4JSON.Shape = .object(
        [
            "scriptId": .leaf, "scriptRevision": .leaf, "purpose": .leaf, "interpreter": .leaf,
            "executionContext": .leaf, "body": .leaf,
            "schedule": .object(
                ["kind": .leaf, "intervalSeconds": .leaf], optional: ["intervalSeconds"]),
            "runLimits": .object(["timeoutMilliseconds": .leaf, "outputBytesPerStream": .leaf]),
            "attribute": .object(["definitionId": .leaf, "valueType": .leaf]),
        ], optional: ["attribute"])
    // The v4 payload and envelope shapes with the managed script list added.
    static let payloadShape: V4JSON.Shape = {
        guard case .object(var fields, var optional) = EffectivePolicyProtocolV4.payloadShape
        else { preconditionFailure("unexpected v4 payload shape") }
        fields["managedScripts"] = .array(scriptShape)
        optional.insert("managedScripts")
        return .object(fields, optional: optional)
    }()
    static let envelopeShape: V4JSON.Shape = {
        guard case .object(var fields, let optional) = EffectivePolicyProtocolV4.envelopeShape
        else { preconditionFailure("unexpected v4 envelope shape") }
        fields["payload"] = payloadShape
        return .object(fields, optional: optional)
    }()
}

// MARK: - Result records

/// One captured stream, already masked by sensitive key on the device. Decoder checks cannot
/// prove that masking happened.
public struct ManagedScriptStreamV1: Codable, Equatable, Sendable {
    public var maskedText: String
    public var truncated: Bool
    public init(maskedText: String, truncated: Bool) {
        self.maskedText = maskedText
        self.truncated = truncated
    }
}

/// How a run ended. `exitCode` is present only for exited, `signal` only for signalled and
/// `reason` only for refused.
public struct ManagedScriptOutcomeV1: Codable, Equatable, Sendable {
    public var kind: String
    public var exitCode: UInt64?
    public var signal: UInt64?
    public var reason: String?
    public init(kind: String, exitCode: UInt64? = nil, signal: UInt64? = nil, reason: String? = nil) {
        self.kind = kind
        self.exitCode = exitCode
        self.signal = signal
        self.reason = reason
    }
}

/// The data-only typed value of an attribute result: a boolean, an integer or a string.
public enum ManagedScriptAttributeValueV1: Codable, Equatable, Sendable {
    case boolean(Bool)
    case integer(Int64)
    case string(String)

    public init(from decoder: Decoder) throws {
        let container = try decoder.singleValueContainer()
        if let value = try? container.decode(Bool.self) {
            self = .boolean(value)
        } else if let value = try? container.decode(Int64.self) {
            self = .integer(value)
        } else if let value = try? container.decode(String.self) {
            self = .string(value)
        } else {
            throw ManagedScriptProtocolError.invalidProtocol
        }
    }

    public func encode(to encoder: Encoder) throws {
        var container = encoder.singleValueContainer()
        switch self {
        case .boolean(let value): try container.encode(value)
        case .integer(let value): try container.encode(value)
        case .string(let value): try container.encode(value)
        }
    }
}

/// Either a typed value (definitionId, valueType and value) or an unavailableReason.
public struct ManagedScriptResultAttributeV1: Codable, Equatable, Sendable {
    public var definitionId: String?
    public var valueType: String?
    public var value: ManagedScriptAttributeValueV1?
    public var unavailableReason: String?
    public init(
        definitionId: String? = nil, valueType: String? = nil,
        value: ManagedScriptAttributeValueV1? = nil, unavailableReason: String? = nil
    ) {
        self.definitionId = definitionId
        self.valueType = valueType
        self.value = value
        self.unavailableReason = unavailableReason
    }
}

/// Evidence of one run from an authenticated device. It grants no authority and is usable only
/// after `verifyManagedScriptResultBindingV1`. A missing stream encodes as an explicit null.
public struct ManagedScriptResultV1: Codable, Equatable, Sendable {
    public var schemaId: String
    public var instanceId: String
    public var deviceId: String
    public var effectiveRevision: UInt64
    public var scriptId: String
    public var scriptRevision: UInt64
    public var runId: String
    public var purpose: String
    public var startedAt: UInt64
    public var durationMilliseconds: UInt64
    public var outcome: ManagedScriptOutcomeV1
    public var stdout: ManagedScriptStreamV1?
    public var stderr: ManagedScriptStreamV1?
    public var attribute: ManagedScriptResultAttributeV1?

    public init(
        schemaId: String = ManagedScriptV1Constants.resultSchemaId, instanceId: String,
        deviceId: String, effectiveRevision: UInt64, scriptId: String, scriptRevision: UInt64,
        runId: String, purpose: String, startedAt: UInt64, durationMilliseconds: UInt64,
        outcome: ManagedScriptOutcomeV1, stdout: ManagedScriptStreamV1?,
        stderr: ManagedScriptStreamV1?, attribute: ManagedScriptResultAttributeV1? = nil
    ) {
        self.schemaId = schemaId
        self.instanceId = instanceId
        self.deviceId = deviceId
        self.effectiveRevision = effectiveRevision
        self.scriptId = scriptId
        self.scriptRevision = scriptRevision
        self.runId = runId
        self.purpose = purpose
        self.startedAt = startedAt
        self.durationMilliseconds = durationMilliseconds
        self.outcome = outcome
        self.stdout = stdout
        self.stderr = stderr
        self.attribute = attribute
    }

    private enum CodingKeys: String, CodingKey {
        case schemaId, instanceId, deviceId, effectiveRevision, scriptId, scriptRevision, runId
        case purpose, startedAt, durationMilliseconds, outcome, stdout, stderr, attribute
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        schemaId = try c.decode(String.self, forKey: .schemaId)
        instanceId = try c.decode(String.self, forKey: .instanceId)
        deviceId = try c.decode(String.self, forKey: .deviceId)
        effectiveRevision = try c.decode(UInt64.self, forKey: .effectiveRevision)
        scriptId = try c.decode(String.self, forKey: .scriptId)
        scriptRevision = try c.decode(UInt64.self, forKey: .scriptRevision)
        runId = try c.decode(String.self, forKey: .runId)
        purpose = try c.decode(String.self, forKey: .purpose)
        startedAt = try c.decode(UInt64.self, forKey: .startedAt)
        durationMilliseconds = try c.decode(UInt64.self, forKey: .durationMilliseconds)
        outcome = try c.decode(ManagedScriptOutcomeV1.self, forKey: .outcome)
        stdout = try c.decodeIfPresent(ManagedScriptStreamV1.self, forKey: .stdout)
        stderr = try c.decodeIfPresent(ManagedScriptStreamV1.self, forKey: .stderr)
        attribute = try c.decodeIfPresent(ManagedScriptResultAttributeV1.self, forKey: .attribute)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(schemaId, forKey: .schemaId)
        try c.encode(instanceId, forKey: .instanceId)
        try c.encode(deviceId, forKey: .deviceId)
        try c.encode(effectiveRevision, forKey: .effectiveRevision)
        try c.encode(scriptId, forKey: .scriptId)
        try c.encode(scriptRevision, forKey: .scriptRevision)
        try c.encode(runId, forKey: .runId)
        try c.encode(purpose, forKey: .purpose)
        try c.encode(startedAt, forKey: .startedAt)
        try c.encode(durationMilliseconds, forKey: .durationMilliseconds)
        try c.encode(outcome, forKey: .outcome)
        if let stdout {
            try c.encode(stdout, forKey: .stdout)
        } else {
            try c.encodeNil(forKey: .stdout)
        }
        if let stderr {
            try c.encode(stderr, forKey: .stderr)
        } else {
            try c.encodeNil(forKey: .stderr)
        }
        try c.encodeIfPresent(attribute, forKey: .attribute)
    }
}

private let managedScriptResultUnsignedMembers = [
    "effectiveRevision", "scriptRevision", "startedAt", "durationMilliseconds", "exitCode", "signal",
]

/// Strictly decodes a result from its original bytes. It applies the larger purpose ingress
/// budget before parsing and the reported purpose's budget after, refuses unknown, differently
/// cased or duplicate members and members that do not belong to the outcome kind or attribute
/// form, and applies every rule of `validateManagedScriptResultV1`. It does not bind the
/// result to an issued policy.
public func decodeManagedScriptResultV1(_ data: Data) throws -> ManagedScriptResultV1 {
    do {
        try V4JSON.preflight(
            data,
            bytes: Int(
                max(
                    ManagedScriptLimitsV1.adminResultIngressBytes,
                    ManagedScriptLimitsV1.attributeResultIngressBytes)),
            depth: EffectivePolicyV2Generated.nestingDepth,
            nodes: EffectivePolicyV2Generated.aggregateJsonNodes,
            unsigned: managedScriptResultUnsignedMembers, plainMemberNames: true)
        try validateManagedScriptResultMembersV1(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(ManagedScriptResultV1.self, from: data)
        try validateManagedScriptResultV1(value)
        guard let bounds = ManagedScriptBoundsV1.forPurpose(value.purpose),
            UInt64(data.count) <= bounds.resultIngress
        else { throw ManagedScriptProtocolError.invalidProtocol }
        if value.attribute?.valueType == ManagedScriptV1Constants.attributeValueTypeInteger,
            !managedScriptIntegerIsPlainlySpelled(data)
        {
            throw ManagedScriptProtocolError.invalidProtocol
        }
        return value
    } catch { throw ManagedScriptProtocolError.invalidProtocol }
}

/// Validates and encodes a result, and refuses one whose encoding exceeds its purpose's ingress
/// budget. A refusal keeps its explicit null streams.
public func encodeManagedScriptResultV1(_ value: ManagedScriptResultV1) throws -> Data {
    try validateManagedScriptResultV1(value)
    let encoder = JSONEncoder()
    encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
    let data = try encoder.encode(value)
    _ = try decodeManagedScriptResultV1(data)
    return data
}

/// Checks a result on its own terms: identifiers, safe integers, the duration bound, one outcome
/// form, streams absent exactly for a refusal or unavailable output and within the purpose's
/// UTF-8 byte cap, and an attribute only after a complete zero-exit attribute run.
public func validateManagedScriptResultV1(_ value: ManagedScriptResultV1) throws {
    typealias L = ManagedScriptLimitsV1
    typealias C = ManagedScriptV1Constants
    let invalid = ManagedScriptProtocolError.invalidProtocol
    guard let bounds = ManagedScriptBoundsV1.forPurpose(value.purpose),
        value.schemaId == C.resultSchemaId, value.scriptRevision >= 1,
        [value.effectiveRevision, value.scriptRevision, value.startedAt]
            .allSatisfy({ $0 <= EffectivePolicyV2Generated.maximumSafeInteger }),
        managedScriptWithin(
            value.durationMilliseconds, L.durationMillisecondsMinimum, L.durationMillisecondsMaximum),
        validManagedScriptOutcomeV1(value.outcome),
        [value.instanceId, value.deviceId, value.scriptId, value.runId].allSatisfy(managedScriptUUID)
    else { throw invalid }
    let captured =
        value.outcome.kind != C.resultOutcomeRefused
        && value.outcome.kind != C.resultOutcomeOutputUnavailable
    for stream in [value.stdout, value.stderr] {
        guard (stream != nil) == captured,
            stream == nil || UInt64(stream!.maskedText.utf8.count) <= bounds.outputText
        else { throw invalid }
    }
    guard let attribute = value.attribute else { return }
    guard value.purpose == C.purposeAttribute, value.outcome.kind == C.resultOutcomeExited,
        value.outcome.exitCode == 0, value.stdout?.truncated == false,
        value.stderr?.truncated == false, validManagedScriptResultAttributeV1(attribute, bounds: .managedScriptResult)
    else { throw invalid }
}

private func validManagedScriptOutcomeV1(_ outcome: ManagedScriptOutcomeV1) -> Bool {
    typealias L = ManagedScriptLimitsV1
    typealias C = ManagedScriptV1Constants
    switch outcome.kind {
    case C.resultOutcomeExited:
        guard let code = outcome.exitCode else { return false }
        return managedScriptWithin(code, L.exitCodeMinimum, L.exitCodeMaximum)
            && outcome.signal == nil && outcome.reason == nil
    case C.resultOutcomeSignalled:
        guard let signal = outcome.signal else { return false }
        return managedScriptWithin(signal, L.signalMinimum, L.signalMaximum)
            && outcome.exitCode == nil && outcome.reason == nil
    case C.resultOutcomeRefused:
        guard let reason = outcome.reason else { return false }
        return outcome.exitCode == nil && outcome.signal == nil
            && C.resultRefusalValues.contains(reason)
    default:
        return C.resultOutcomeValues.contains(outcome.kind) && outcome.exitCode == nil
            && outcome.signal == nil && outcome.reason == nil
    }
}

/// The limits of the contract that carries an attribute value. Script work has its own limits
/// file, so its caller passes its own.
struct ManagedScriptAttributeBounds {
    let stringBytes: UInt64
    let integers: ClosedRange<Int64>

    static let managedScriptResult = ManagedScriptAttributeBounds(
        stringBytes: ManagedScriptLimitsV1.attributeStringUTF8Bytes,
        integers: ManagedScriptLimitsV1
            .attributeIntegerMinimum...ManagedScriptLimitsV1
            .attributeIntegerMaximum)
}

func validManagedScriptResultAttributeV1(
    _ attribute: ManagedScriptResultAttributeV1, bounds: ManagedScriptAttributeBounds
) -> Bool {
    typealias C = ManagedScriptV1Constants
    if let reason = attribute.unavailableReason {
        return attribute.definitionId == nil && attribute.valueType == nil && attribute.value == nil
            && C.resultAttributeUnavailableValues.contains(reason)
    }
    guard let definitionId = attribute.definitionId, managedScriptUUID(definitionId),
        let valueType = attribute.valueType, let value = attribute.value
    else { return false }
    switch (valueType, value) {
    case (C.attributeValueTypeBoolean, .boolean):
        return true
    case (C.attributeValueTypeInteger, .integer(let number)):
        return bounds.integers.contains(number)
    case (C.attributeValueTypeString, .string(let text)):
        return UInt64(text.utf8.count) <= bounds.stringBytes
            && fullyMatches(text, C.resultStringValuePattern)
    case (C.attributeValueTypeDateTime, .string(let text)):
        // The UTC spelling check, then a real calendar time.
        return fullyMatches(text, C.resultDateTimeValuePattern) && managedScriptCalendarTime(text)
    default:
        return false
    }
}

private func managedScriptCalendarTime(_ text: String) -> Bool {
    let parts = text.split(whereSeparator: { "-T:Z".contains($0) }).compactMap { Int($0) }
    guard parts.count == 6 else { return false }
    let (year, month, day, hour, minute, second) =
        (parts[0], parts[1], parts[2], parts[3], parts[4], parts[5])
    let leap = (year % 4 == 0 && year % 100 != 0) || year % 400 == 0
    let days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
    return (1...12).contains(month) && day >= 1 && day <= days[month - 1] && hour <= 23
        && minute <= 59 && second <= 59
}

/// Refuses a present member that the outcome kind or attribute form does not carry, which the
/// typed model would read as absent.
private func validateManagedScriptResultMembersV1(_ any: Any) throws {
    let invalid = ManagedScriptProtocolError.invalidProtocol
    let required: Set<String> = [
        "schemaId", "instanceId", "deviceId", "effectiveRevision", "scriptId", "scriptRevision",
        "runId", "purpose", "startedAt", "durationMilliseconds", "outcome", "stdout", "stderr",
    ]
    guard let root = any as? [String: Any], required.isSubset(of: Set(root.keys)),
        Set(root.keys).isSubset(of: required.union(["attribute"])),
        let outcome = root["outcome"] as? [String: Any], let kind = outcome["kind"] as? String
    else { throw invalid }
    let outcomeKeys: Set<String>
    switch kind {
    case ManagedScriptV1Constants.resultOutcomeExited: outcomeKeys = ["kind", "exitCode"]
    case ManagedScriptV1Constants.resultOutcomeSignalled: outcomeKeys = ["kind", "signal"]
    case ManagedScriptV1Constants.resultOutcomeRefused: outcomeKeys = ["kind", "reason"]
    default: outcomeKeys = ["kind"]
    }
    guard Set(outcome.keys) == outcomeKeys else { throw invalid }
    for name in ["stdout", "stderr"] {
        guard let stream = root[name] else { throw invalid }
        if stream is NSNull { continue }
        guard let object = stream as? [String: Any], Set(object.keys) == ["maskedText", "truncated"]
        else { throw invalid }
    }
    guard let attribute = root["attribute"] else { return }
    guard let object = attribute as? [String: Any],
        Set(object.keys) == ["definitionId", "valueType", "value"]
            || Set(object.keys) == ["unavailableReason"]
    else { throw invalid }
}

/// A parsed number cannot tell 1.0, 1e3 or -0 from 1, so check the original spelling of the
/// attribute value: a plain decimal integer with no fraction, exponent, leading zero or minus zero.
func managedScriptIntegerIsPlainlySpelled(_ data: Data) -> Bool {
    let bytes = Array(data)
    let key = Array("\"value\"".utf8)
    func isSpace(_ byte: UInt8) -> Bool {
        byte == 0x20 || byte == 0x09 || byte == 0x0A || byte == 0x0D
    }
    var index = 0
    while index + key.count <= bytes.count {
        guard Array(bytes[index..<(index + key.count)]) == key else {
            index += 1
            continue
        }
        var at = index + key.count
        while at < bytes.count, isSpace(bytes[at]) { at += 1 }
        guard at < bytes.count, bytes[at] == 0x3A else {
            index += 1
            continue
        }
        at += 1
        while at < bytes.count, isSpace(bytes[at]) { at += 1 }
        var end = at
        while end < bytes.count, !isSpace(bytes[end]), bytes[end] != 0x2C, bytes[end] != 0x7D {
            end += 1
        }
        return fullyMatches(String(decoding: bytes[at..<end], as: UTF8.self), "0|-?[1-9][0-9]*")
    }
    return false
}

/// Accepts a result only as evidence for the issued policy: the same instance and device as both
/// the authenticated request and the issued policy, the issued effective revision, an issued
/// entry with the same script ID, script revision and purpose, streams within that entry's
/// signed output cap and an attribute value naming that entry's definition and value type. A
/// late result never binds to a newer revision.
public func verifyManagedScriptResultBindingV1(
    _ result: ManagedScriptResultV1, authenticatedInstanceId: String,
    authenticatedDeviceId: String, issued: EffectivePolicyEnvelopeV6
) throws {
    let invalid = ManagedScriptProtocolError.invalidProtocol
    try validateManagedScriptResultV1(result)
    guard let scripts = issued.payload.managedScripts else { throw invalid }
    try validateManagedScriptsV2(scripts)
    guard result.instanceId.utf8.elementsEqual(authenticatedInstanceId.utf8),
        result.deviceId.utf8.elementsEqual(authenticatedDeviceId.utf8),
        result.instanceId.utf8.elementsEqual(issued.instanceId.utf8),
        result.deviceId.utf8.elementsEqual(issued.deviceId.utf8),
        result.effectiveRevision == issued.effectiveRevision,
        let entry = scripts.first(where: { $0.scriptId.utf8.elementsEqual(result.scriptId.utf8) }),
        entry.scriptRevision == result.scriptRevision, entry.purpose == result.purpose
    else { throw invalid }
    for stream in [result.stdout, result.stderr] {
        if let stream, UInt64(stream.maskedText.utf8.count) > entry.runLimits.outputBytesPerStream {
            throw invalid
        }
    }
    if let attribute = result.attribute, attribute.unavailableReason == nil {
        guard let expected = entry.attribute, attribute.definitionId == expected.definitionId,
            attribute.valueType == expected.valueType
        else { throw invalid }
    }
}
