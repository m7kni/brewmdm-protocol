import Foundation

extension ReaderCapabilityCandidateV10 {
    /// This constructs a claim only. Authentication must bind these exact bytes to the session.
    public init(deviceId: String, keyId: String) {
        self.init(
            schemaId: CombinedPolicyV12.candidateSchemaId, deviceId: deviceId, keyId: keyId,
            readerCapabilities: CombinedPolicyV12.readerSet)
    }
}

public enum ReaderCandidateCodecV10 {
    public static func validate(_ capabilities: [String]) throws {
        guard capabilities.count <= DeviceAuthenticationV2Limits.maximumReaderCapabilities,
            capabilities.map({ Data($0.utf8) }) == CombinedPolicyV12.readerSet.map({ Data($0.utf8) })
        else { throw DeviceAuthenticationProtocolError.invalidTransport }
    }

    public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV10 {
        try V4JSON.preflight(
            data, bytes: Int(DeviceAuthenticationV2Limits.authenticationIngressBytes),
            depth: Int(DeviceAuthenticationV2Limits.nestingDepth),
            nodes: Int(DeviceAuthenticationV2Limits.aggregateJsonNodes), plainMemberNames: true)
        try V4JSON.Shape.object([
            "schemaId": .leaf, "deviceId": .leaf, "keyId": .leaf, "readerCapabilities": .array(.leaf),
        ]).validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(ReaderCapabilityCandidateV10.self, from: data)
        guard value.schemaId.utf8.elementsEqual(CombinedPolicyV12.candidateSchemaId.utf8) else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        try validate(value.readerCapabilities)
        for id in [value.deviceId, value.keyId] {
            _ = try V4JSON.uuid(id, byteCount: Int(DeviceAuthenticationV2Limits.uuidBytes))
        }
        return value
    }

    public static func encode(_ value: ReaderCapabilityCandidateV10) throws -> Data {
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

/// The verified terms of a v12 policy that outlast script expiry. The payload never contains a
/// script, and its missing script list is not a withdrawal. This value is not Codable and does not
/// establish currentness after the call. Restore from original bytes, not from this value.
public struct StandingPolicyV12: Sendable {
    public let instanceId: String
    public let deviceId: String
    public let issuedAt: UInt64
    public let identity: PolicyIdentityV1
    public let payload: EffectivePolicyPayloadV12
    public let binding: D8EnrolmentBinding

    fileprivate init(
        envelope: EffectivePolicyEnvelopeV12, identity: PolicyIdentityV1, binding: D8EnrolmentBinding
    ) {
        instanceId = envelope.instanceId
        deviceId = envelope.deviceId
        issuedAt = envelope.issuedAt
        self.identity = identity
        self.binding = binding
        var lasting = envelope.payload
        lasting.managedScripts = nil
        payload = lasting
    }
}

/// Strict original-byte codec for scripts, tap trust and group locks in one policy.
public enum EffectivePolicyProtocolV12 {
    private static let invalid = EffectivePolicyProtocolError.invalidEnvelope

    private static func payloadShape() throws -> V4JSON.Shape {
        guard case .object(var fields, let optional) = try EffectivePolicyProtocolV11.payloadShape()
        else { throw invalid }
        fields["tapTrust"] = .array(
            .object(["identity": .leaf, "remote": .leaf, "sources": .array(.leaf)]))
        fields["versionLockProjection"] = .leaf
        return .object(fields, optional: optional)
    }

    public static func decode(_ data: Data, capabilities: [String]) throws
        -> EffectivePolicyEnvelopeV12
    {
        try EffectivePolicyProtocolV11.preflight(data)
        guard case .object(var fields, let optional) = EffectivePolicyProtocolV6.envelopeShape
        else { throw invalid }
        fields["payload"] = try payloadShape()
        try V4JSON.Shape.object(fields, optional: optional).validate(
            JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(EffectivePolicyEnvelopeV12.self, from: data)
        _ = try encode(value, capabilities: capabilities)
        return value
    }

    /// Parse exact canonical bytes for codec use only. This is not a restore path.
    public static func decodeCanonicalPayload(_ data: Data) throws -> EffectivePolicyPayloadV12 {
        guard data.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else { throw invalid }
        try EffectivePolicyProtocolV11.preflight(data)
        try payloadShape().validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(EffectivePolicyPayloadV12.self, from: data)
        guard try canonicalPayload(value) == data else { throw invalid }
        return value
    }

    public static func canonicalPayload(_ p: EffectivePolicyPayloadV12) throws -> Data {
        guard p.schemaRevision.utf8.elementsEqual(CombinedPolicyV12.payloadRevision.utf8),
            (p.versionLockProjection == .assigned) == (p.versionLockAssignment != nil),
            p.versionLockAssignment?.issuedAt.hasSuffix("Z") ?? true
        else { throw invalid }
        // The v11 codec owns the inherited terms, scripts and the written calendar.
        let inherited = EffectivePolicyPayloadV11(
            schemaRevision: ScriptAuthorityV3.payloadRevision, formulae: p.formulae, casks: p.casks,
            forbiddenLicences: p.forbiddenLicences, forbiddenPackages: p.forbiddenPackages,
            allowedTaps: p.allowedTaps, administratorContact: p.administratorContact,
            upgradeSafety: p.upgradeSafety, versionLockAssignment: p.versionLockAssignment,
            versionCeilings: p.versionCeilings, managedScripts: p.managedScripts,
            localHomebrewWrites: p.localHomebrewWrites)
        let bytes = try EffectivePolicyProtocolV11.canonicalPayload(inherited)
        guard var fields = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
            throw invalid
        }
        try validateTapTrustV1(p.tapTrust)
        fields["schemaRevision"] = p.schemaRevision
        fields["tapTrust"] = try p.tapTrust.map { try V4JSON.object($0) }
        fields["versionLockProjection"] = p.versionLockProjection.rawValue
        let result = try V4JSON.canonical(fields)
        guard result.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else { throw invalid }
        try EffectivePolicyProtocolV11.preflight(result)
        return result
    }

    private static func measured(
        _ value: EffectivePolicyEnvelopeV12, _ capabilities: [String], allowUnsigned: Bool
    ) throws -> Data {
        try ReaderCandidateCodecV10.validate(capabilities)
        guard value.schemaId.utf8.elementsEqual(CombinedPolicyV12.policySchemaId.utf8),
            value.protocolVersion == CombinedPolicyV12.protocolVersion,
            value.instanceId != zeroScriptUUID, value.deviceId != zeroScriptUUID,
            [value.baselineRevision, value.effectiveRevision, value.signingKeyEpoch, value.issuedAt]
                .allSatisfy({ $0 <= EffectivePolicyV2Generated.maximumSafeInteger })
        else { throw invalid }
        _ = try V4JSON.uuid(value.instanceId)
        _ = try V4JSON.uuid(value.deviceId)
        if let assignment = value.payload.versionLockAssignment {
            guard assignment.effectiveRevision == value.effectiveRevision,
                D8EffectivePolicyCodec.issuanceMatches(assignment.issuedAt, value.issuedAt)
            else { throw invalid }
        }
        for entry in value.payload.managedScripts ?? [] {
            guard entry.expiresAt > value.issuedAt,
                entry.expiresAt - value.issuedAt <= ScriptAuthorityV3.maximumLifetimeSeconds
            else { throw invalid }
        }
        let payload = try canonicalPayload(value.payload)
        guard UInt64(payload.count) == value.canonicalPayloadLength,
            DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
                Data(BrewMDMCryptoSHA256.hash(data: payload))
            ).utf8.elementsEqual(value.canonicalPayloadSha256.utf8)
        else { throw invalid }
        var wire = value
        if allowUnsigned && wire.signatures.isEmpty {
            // Budget the final signature. The placeholder is never returned or signed.
            wire.signatures = [
                EffectivePolicySignatureV2(
                    epoch: value.signingKeyEpoch,
                    signature: String(
                        repeating: "A", count: EffectivePolicyV2Generated.p1363SignatureTextBytes))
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
        try EffectivePolicyProtocolV11.preflight(result)
        return result
    }

    /// A final transport always contains one signature at the envelope epoch.
    public static func encode(_ value: EffectivePolicyEnvelopeV12, capabilities: [String]) throws
        -> Data
    {
        try measured(value, capabilities, allowUnsigned: false)
    }

    /// Signature input for issuers. An unsigned envelope may be used here, but not at ingress.
    public static func signingInput(_ value: EffectivePolicyEnvelopeV12, capabilities: [String])
        throws -> Data
    {
        _ = try measured(value, capabilities, allowUnsigned: true)
        let digest = try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            value.canonicalPayloadSha256, expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes)
        return try V4JSON.frame([
            Data(EffectivePolicyProtocolV2.effectivePolicyDomain.utf8),
            Data([UInt8(value.protocolVersion)]),
            V4JSON.uuid(value.instanceId), V4JSON.uuid(value.deviceId),
            V4JSON.unsigned(value.baselineRevision), V4JSON.unsigned(value.effectiveRevision),
            V4JSON.unsigned(value.signingKeyEpoch), V4JSON.unsigned(value.issuedAt), digest,
            V4JSON.unsigned(value.canonicalPayloadLength),
        ])
    }

    private static func verified(
        _ data: Data, _ capabilities: [String], _ pinned: PolicyPinnedTrustV2
    ) throws -> (envelope: EffectivePolicyEnvelopeV12, identity: PolicyIdentityV1) {
        let value = try decode(data, capabilities: capabilities)
        guard value.instanceId.utf8.elementsEqual(pinned.instanceId.utf8),
            value.deviceId.utf8.elementsEqual(pinned.deviceId.utf8),
            value.signingKeyEpoch == pinned.policyKeyEpoch,
            try EffectivePolicyProtocolV2.keyFingerprint(pinned.policyRootPublicKey).utf8.elementsEqual(
                pinned.policyRootFingerprint.utf8), let active = value.signatures.first
        else { throw EffectivePolicyProtocolError.invalidTrust }
        let identity = try EffectivePolicyProtocolV11.verifiedIdentity(
            active, effectiveRevision: value.effectiveRevision,
            preimage: signingInput(value, capabilities: capabilities),
            publicKey: pinned.policyRootPublicKey)
        return (value, identity)
    }

    /// Accept a policy or admit one of its scripts. Use independently pinned trust, the
    /// authenticated v10 set and the current Unix second. The caller still owns current-head
    /// admission, revision floors and durable replay state.
    public static func authenticate(
        _ data: Data, capabilities: [String], pinned: PolicyPinnedTrustV2, now: UInt64
    ) throws -> (envelope: EffectivePolicyEnvelopeV12, identity: PolicyIdentityV1) {
        let result = try verified(data, capabilities, pinned)
        guard now >= result.envelope.issuedAt, now <= EffectivePolicyV2Generated.maximumSafeInteger,
            (result.envelope.payload.managedScripts ?? []).allSatisfy({ now < $0.expiresAt })
        else { throw EffectivePolicyProtocolError.invalidTrust }
        return result
    }

    /// Read the lasting terms of a policy that was already accepted for this enrolment, after a
    /// script has expired too. Never use this to accept a policy from the network.
    public static func authenticateStanding(
        _ data: Data, capabilities: [String], original: D8EnrolmentBinding,
        independentlyVerifiedCurrent: D8EnrolmentBinding?, pinned: PolicyPinnedTrustV2
    ) throws -> StandingPolicyV12 {
        try original.requireCurrent(independentlyVerifiedCurrent)
        let result = try verified(data, capabilities, pinned)
        guard result.envelope.instanceId.utf8.elementsEqual(original.instanceId.utf8),
            result.envelope.deviceId.utf8.elementsEqual(original.deviceId.utf8)
        else { throw EffectivePolicyProtocolError.invalidTrust }
        let standing = StandingPolicyV12(
            envelope: result.envelope, identity: result.identity, binding: original)
        _ = try TapTrustReportCodecV2.repairRows(
            for: standing, independentlyVerifiedCurrent: independentlyVerifiedCurrent)
        return standing
    }
}
