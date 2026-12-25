import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

extension ReaderCapabilityCandidateV9 {
    /// This constructs a claim only. Authentication must bind these exact bytes to the session.
    public init(deviceId: String, keyId: String) {
        self.init(
            schemaId: ScriptAuthorityV3.candidateSchemaId, deviceId: deviceId, keyId: keyId,
            readerCapabilities: ScriptAuthorityV3.readerSet)
    }
}

public enum ReaderCandidateCodecV9 {
    public static func validate(_ capabilities: [String]) throws {
        guard capabilities.count <= DeviceAuthenticationV2Limits.maximumReaderCapabilities,
            capabilities.map({ Data($0.utf8) }) == ScriptAuthorityV3.readerSet.map({ Data($0.utf8) })
        else { throw DeviceAuthenticationProtocolError.invalidTransport }
    }

    public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV9 {
        try V4JSON.preflight(
            data, bytes: Int(DeviceAuthenticationV2Limits.authenticationIngressBytes),
            depth: Int(DeviceAuthenticationV2Limits.nestingDepth),
            nodes: Int(DeviceAuthenticationV2Limits.aggregateJsonNodes), plainMemberNames: true)
        try V4JSON.Shape.object([
            "schemaId": .leaf, "deviceId": .leaf, "keyId": .leaf, "readerCapabilities": .array(.leaf),
        ]).validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(ReaderCapabilityCandidateV9.self, from: data)
        guard value.schemaId.utf8.elementsEqual(ScriptAuthorityV3.candidateSchemaId.utf8) else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        try validate(value.readerCapabilities)
        for id in [value.deviceId, value.keyId] {
            _ = try V4JSON.uuid(id, byteCount: Int(DeviceAuthenticationV2Limits.uuidBytes))
        }
        return value
    }

    public static func encode(_ value: ReaderCapabilityCandidateV9) throws -> Data {
        let bytes = try V4JSON.canonical(V4JSON.object(value))
        _ = try decode(bytes)
        return bytes
    }

    public static func bodyDigest(_ data: Data) throws -> String {
        _ = try decode(data)
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
            Data(BrewMDMCryptoSHA256.hash(data: data)))
    }

    public static func setDigest(_ capabilities: [String]) throws -> String {
        try validate(capabilities)
        let bytes = try V4JSON.frame(
            ([ReaderCapabilitiesProtocolV1.domain] + capabilities).map { Data($0.utf8) },
            lengthBytes: Int(DeviceAuthenticationV2Limits.frameLengthBytes))
        return BrewMDMCryptoSHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }
}

let zeroScriptUUID = "00000000-0000-0000-0000-000000000000"

/// Compare immutable source content by bytes, not Swift's normalising String equality.
public func validateManagedScriptsV3(_ entries: [ManagedScriptV3]) throws {
    let error = ManagedScriptProtocolError.invalidProtocol
    guard !entries.isEmpty,
        UInt64(entries.count) <= ManagedScriptLimitsV1.adminScriptsPerPolicy
            + ManagedScriptLimitsV1.attributeScriptsPerPolicy
    else { throw error }
    var sources: [String: Data] = [:]
    var previous = ""
    var admin: UInt64 = 0
    var attribute: UInt64 = 0
    for e in entries {
        _ = try V4JSON.uuid(e.sourceId)
        let fields = ManagedScriptV2(
            scriptId: e.scriptId, scriptRevision: e.scriptRevision,
            purpose: e.purpose, interpreter: e.interpreter, executionContext: e.executionContext,
            body: e.body, schedule: e.schedule, runLimits: e.runLimits, attribute: e.attribute)
        guard validManagedScriptV2(fields, adminContexts: ManagedScriptV1Constants.executionContextV1Values),
            previous.utf8.lexicographicallyPrecedes(e.scriptId.utf8),
            e.scriptId != zeroScriptUUID, e.sourceId != zeroScriptUUID,
            ScriptAuthorityV3.triggers.contains(e.trigger),
            (e.trigger == "assignment") == (e.sourceId == e.scriptId),
            e.expiresAt > 0, e.expiresAt <= EffectivePolicyV2Generated.maximumSafeInteger,
            e.body.unicodeScalars.first?.value != 0xfeff, !e.body.utf8.contains(0)
        else { throw error }
        if e.purpose == ManagedScriptV1Constants.purposeAdmin {
            admin += 1
            guard e.trigger == "assignment" || e.schedule.kind == ManagedScriptV1Constants.scheduleOnce
            else { throw error }
        } else {
            attribute += 1
            guard e.trigger == "assignment", e.schedule.kind == ManagedScriptV1Constants.scheduleRecurring,
                e.attribute?.definitionId != zeroScriptUUID
            else { throw error }
        }
        var content = try V4JSON.object(fields)
        content.removeValue(forKey: "scriptId")
        content.removeValue(forKey: "schedule")
        let exact = try V4JSON.canonical(content)
        if let prior = sources[e.sourceId], prior != exact { throw error }
        sources[e.sourceId] = exact
        previous = e.scriptId
    }
    guard admin <= ManagedScriptLimitsV1.adminScriptsPerPolicy,
        attribute <= ManagedScriptLimitsV1.attributeScriptsPerPolicy
    else { throw error }
}

/// Strict original-byte codec. Only authenticate verifies a pinned key, target and time window.
public enum EffectivePolicyProtocolV11 {
    private static let invalid = EffectivePolicyProtocolError.invalidEnvelope

    static func payloadShape() throws -> V4JSON.Shape {
        guard case .object(var fields, var optional) = EffectivePolicyProtocolV6.payloadShape,
            case .object(var script, let scriptOptional) = EffectivePolicyProtocolV6.scriptShape
        else { throw invalid }
        for member in ["sourceId", "trigger", "expiresAt"] { script[member] = .leaf }
        fields["managedScripts"] = .array(.object(script, optional: scriptOptional))
        fields["localHomebrewWrites"] = .leaf
        optional.insert("localHomebrewWrites")
        return .object(fields, optional: optional)
    }

    static func preflight(_ data: Data) throws {
        try EffectivePolicyProtocolV6.preflight(data, extraUnsigned: ["expiresAt"])
    }

    public static func decode(_ data: Data, capabilities: [String]) throws -> EffectivePolicyEnvelopeV11 {
        try preflight(data)
        guard case .object(var fields, let optional) = EffectivePolicyProtocolV6.envelopeShape
        else { throw invalid }
        fields["payload"] = try payloadShape()
        try V4JSON.Shape.object(fields, optional: optional).validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(EffectivePolicyEnvelopeV11.self, from: data)
        _ = try encode(value, capabilities: capabilities)
        return value
    }

    public static func decodeCanonicalPayload(_ data: Data) throws -> EffectivePolicyPayloadV11 {
        guard data.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else { throw invalid }
        try preflight(data)
        try payloadShape().validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(EffectivePolicyPayloadV11.self, from: data)
        guard try canonicalPayload(value) == data else { throw invalid }
        return value
    }

    // After the inherited wire grammar check, validate the written Gregorian components.
    // Foundation can roll an impossible local date into the next month before applying the zone.
    private static func validCalendar(_ timestamp: String) -> Bool {
        let parts = timestamp.prefix(19).split { $0 == "-" || $0 == "T" || $0 == ":" }
            .compactMap { Int($0) }
        guard parts.count == 6, (1...12).contains(parts[1]),
            parts[3] < 24, parts[4] < 60, parts[5] < 60
        else { return false }
        let year = parts[0]
        let leap = year.isMultiple(of: 4) && (!year.isMultiple(of: 100) || year.isMultiple(of: 400))
        let days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        return (1...days[parts[1] - 1]).contains(parts[2])
    }

    public static func canonicalPayload(_ p: EffectivePolicyPayloadV11) throws -> Data {
        guard p.schemaRevision.utf8.elementsEqual(ScriptAuthorityV3.payloadRevision.utf8) else { throw invalid }
        // Check the zone before the inherited calendar parser can normalise an invalid offset.
        if let lock = p.versionLockAssignment {
            guard
                lock.issuedAt.range(
                    of: #"(Z|[+-]([01][0-9]|2[0-3]):[0-5][0-9])$"#,
                    options: .regularExpression) != nil
            else { throw invalid }
        }
        let inherited = EffectivePolicyPayloadV9(
            formulae: p.formulae, casks: p.casks,
            forbiddenLicences: p.forbiddenLicences, forbiddenPackages: p.forbiddenPackages,
            allowedTaps: p.allowedTaps, administratorContact: p.administratorContact,
            upgradeSafety: p.upgradeSafety, versionLockAssignment: p.versionLockAssignment,
            versionCeilings: p.versionCeilings, localHomebrewWrites: p.localHomebrewWrites)
        let bytes = try EffectivePolicyProtocolV9.canonicalEffectivePolicyPayloadV9(inherited)
        if let lock = p.versionLockAssignment, !validCalendar(lock.issuedAt) { throw invalid }
        guard var fields = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else { throw invalid }
        fields["schemaRevision"] = p.schemaRevision
        if let scripts = p.managedScripts {
            try validateManagedScriptsV3(scripts)
            fields["managedScripts"] = try scripts.map { try V4JSON.object($0) }
        }
        let result = try V4JSON.canonical(fields)
        guard result.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else { throw invalid }
        try preflight(result)
        return result
    }

    private static func measured(
        _ value: EffectivePolicyEnvelopeV11, _ capabilities: [String],
        allowUnsigned: Bool
    ) throws -> Data {
        try ReaderCandidateCodecV9.validate(capabilities)
        guard value.schemaId.utf8.elementsEqual(ScriptAuthorityV3.policySchemaId.utf8),
            value.protocolVersion == ScriptAuthorityV3.protocolVersion,
            value.instanceId != zeroScriptUUID, value.deviceId != zeroScriptUUID,
            [value.baselineRevision, value.effectiveRevision, value.signingKeyEpoch, value.issuedAt]
                .allSatisfy({ $0 <= EffectivePolicyV2Generated.maximumSafeInteger })
        else { throw invalid }
        _ = try V4JSON.uuid(value.instanceId)
        _ = try V4JSON.uuid(value.deviceId)
        if let assignment = value.payload.versionLockAssignment,
            assignment.effectiveRevision != value.effectiveRevision
        {
            throw invalid
        }
        for entry in value.payload.managedScripts ?? [] {
            guard entry.expiresAt > value.issuedAt,
                entry.expiresAt - value.issuedAt <= ScriptAuthorityV3.maximumLifetimeSeconds
            else { throw invalid }
        }
        let payload = try canonicalPayload(value.payload)
        guard UInt64(payload.count) == value.canonicalPayloadLength,
            DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(Data(BrewMDMCryptoSHA256.hash(data: payload)))
                .utf8.elementsEqual(value.canonicalPayloadSha256.utf8)
        else { throw invalid }
        var wire = value
        if allowUnsigned && wire.signatures.isEmpty {
            wire.signatures = [
                EffectivePolicySignatureV2(
                    epoch: value.signingKeyEpoch,
                    signature: String(repeating: "A", count: EffectivePolicyV2Generated.p1363SignatureTextBytes))
            ]
        } else {
            guard wire.signatures.count == 1, let signature = wire.signatures.first,
                signature.epoch == wire.signingKeyEpoch
            else { throw invalid }
            _ = try DeviceAuthenticationProtocolV2.validateP1363Signature(signature.signature)
        }
        var fields = try V4JSON.object(wire)
        fields["payload"] = try JSONSerialization.jsonObject(with: payload)
        let result = try V4JSON.canonical(fields)
        try preflight(result)
        return result
    }

    public static func encode(_ value: EffectivePolicyEnvelopeV11, capabilities: [String]) throws -> Data {
        try measured(value, capabilities, allowUnsigned: false)
    }

    public static func signingInput(_ value: EffectivePolicyEnvelopeV11, capabilities: [String]) throws -> Data {
        _ = try measured(value, capabilities, allowUnsigned: true)
        let digest = try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            value.canonicalPayloadSha256, expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes)
        return try V4JSON.frame([
            Data(EffectivePolicyProtocolV2.effectivePolicyDomain.utf8), Data([UInt8(value.protocolVersion)]),
            V4JSON.uuid(value.instanceId), V4JSON.uuid(value.deviceId), V4JSON.unsigned(value.baselineRevision),
            V4JSON.unsigned(value.effectiveRevision), V4JSON.unsigned(value.signingKeyEpoch),
            V4JSON.unsigned(value.issuedAt), digest, V4JSON.unsigned(value.canonicalPayloadLength),
        ])
    }

    /// Use independently pinned trust, the authenticated v9 set and current Unix second.
    /// The caller still owns current-head admission, revision floors and durable replay state.
    public static func authenticate(
        _ data: Data, capabilities: [String], pinned: PolicyPinnedTrustV2,
        now: UInt64
    ) throws -> (envelope: EffectivePolicyEnvelopeV11, identity: PolicyIdentityV1) {
        let value = try decode(data, capabilities: capabilities)
        guard value.instanceId.utf8.elementsEqual(pinned.instanceId.utf8),
            value.deviceId.utf8.elementsEqual(pinned.deviceId.utf8), value.signingKeyEpoch == pinned.policyKeyEpoch,
            now >= value.issuedAt, now <= EffectivePolicyV2Generated.maximumSafeInteger,
            (value.payload.managedScripts ?? []).allSatisfy({ now < $0.expiresAt }),
            try EffectivePolicyProtocolV2.keyFingerprint(pinned.policyRootPublicKey).utf8.elementsEqual(
                pinned.policyRootFingerprint.utf8), let active = value.signatures.first
        else { throw EffectivePolicyProtocolError.invalidTrust }
        let identity = try verifiedIdentity(
            active, effectiveRevision: value.effectiveRevision,
            preimage: signingInput(value, capabilities: capabilities), publicKey: pinned.policyRootPublicKey)
        return (value, identity)
    }

    /// Verify the sole active signature over the frame, and only then derive the policy identity.
    static func verifiedIdentity(
        _ active: EffectivePolicySignatureV2, effectiveRevision: UInt64,
        preimage: Data, publicKey: String
    ) throws -> PolicyIdentityV1 {
        let key = try P256.Signing.PublicKey(
            x963Representation:
                DeviceAuthenticationProtocolV2.validateP256PublicKey(publicKey))
        let signature = try P256.Signing.ECDSASignature(
            rawRepresentation:
                DeviceAuthenticationProtocolV2.validateP1363Signature(active.signature))
        guard key.isValidSignature(signature, for: preimage) else { throw EffectivePolicyProtocolError.invalidSignature }
        let signatures = try V4JSON.canonical([V4JSON.object(active)])
        return PolicyIdentityV1(
            effectiveRevision: effectiveRevision,
            authenticatedEnvelopeDigest: DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
                Data(BrewMDMCryptoSHA256.hash(data: preimage + signatures))))
    }
}
