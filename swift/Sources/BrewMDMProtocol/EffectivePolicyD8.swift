import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

extension D8ReaderTier {
    var policySchemaId: String {
        switch self {
        case .privateTapTrust: TapTrustV1Constants.effectivePolicySchemaIdV8
        case .groupLockProjection: d8PolicySchemaIdV10
        }
    }

    var policyVersion: UInt64 {
        switch self {
        case .privateTapTrust: TapTrustV1Constants.effectivePolicyProtocolVersionV8
        case .groupLockProjection: d8PolicyVersionV10
        }
    }

    var payloadRevision: String {
        switch self {
        case .privateTapTrust: d8PolicyRevisionV8
        case .groupLockProjection: d8PolicyRevisionV10
        }
    }
}

extension D8PolicyPayload {
    public init(
        tier: D8ReaderTier, inherited: EffectivePolicyPayloadV6, tapTrust: [TapTrustEntryV1]? = nil,
        versionLockProjection: VersionLockProjectionV10? = nil,
        localHomebrewWrites: LocalHomebrewWritesV1? = nil
    ) {
        self.init(
            schemaRevision: tier.payloadRevision, formulae: inherited.formulae, casks: inherited.casks,
            forbiddenLicences: inherited.forbiddenLicences,
            forbiddenPackages: inherited.forbiddenPackages,
            allowedTaps: inherited.allowedTaps, administratorContact: inherited.administratorContact,
            upgradeSafety: inherited.upgradeSafety,
            versionLockAssignment: inherited.versionLockAssignment,
            versionCeilings: inherited.versionCeilings, managedScripts: inherited.managedScripts,
            tapTrust: tapTrust, localHomebrewWrites: localHomebrewWrites,
            versionLockProjection: versionLockProjection)
    }
}

extension D8PolicyEnvelope {
    public init(
        tier: D8ReaderTier, instanceId: String, deviceId: String, baselineRevision: UInt64,
        effectiveRevision: UInt64, signingKeyEpoch: UInt64, issuedAt: UInt64, payload: D8PolicyPayload,
        canonicalPayloadSha256: String, canonicalPayloadLength: UInt64,
        signatures: [EffectivePolicySignatureV2] = []
    ) {
        self.init(
            schemaId: tier.policySchemaId, protocolVersion: tier.policyVersion,
            instanceId: instanceId, deviceId: deviceId, baselineRevision: baselineRevision,
            effectiveRevision: effectiveRevision, signingKeyEpoch: signingKeyEpoch, issuedAt: issuedAt,
            payload: payload, canonicalPayloadSha256: canonicalPayloadSha256,
            canonicalPayloadLength: canonicalPayloadLength, signatures: signatures)
    }
}

/// The independently verified association the caller must establish at fresh enrolment.
/// These values are not signed by the policy; equality does not establish their provenance.
public struct D8EnrolmentBinding: Equatable, Sendable {
    public let instanceId: String
    public let deviceId: String
    public let enrolmentId: String
    public let authenticationGeneration: String

    public init(
        instanceId: String, deviceId: String, enrolmentId: String, authenticationGeneration: String
    ) {
        self.instanceId = instanceId
        self.deviceId = deviceId
        self.enrolmentId = enrolmentId
        self.authenticationGeneration = authenticationGeneration
    }

    func requireCurrent(_ independentlyVerifiedCurrent: Self?) throws {
        for id in [instanceId, deviceId, enrolmentId, authenticationGeneration] {
            _ = try V4JSON.uuid(id)
        }
        guard let current = independentlyVerifiedCurrent,
            zip(
                [instanceId, deviceId, enrolmentId, authenticationGeneration],
                [
                    current.instanceId, current.deviceId, current.enrolmentId,
                    current.authenticationGeneration,
                ]
            ).allSatisfy({ $0.utf8.elementsEqual($1.utf8) })
        else { throw EffectivePolicyProtocolError.invalidTrust }
    }
}

/// Reader context of the actual successful GET, or its original retained context on restore.
/// Only the caller can authenticate the session, enforce the revision floor and serialise acceptance.
public struct D8PolicyReaderContext: Sendable {
    public let tier: D8ReaderTier
    public let capabilities: [String]
    public let binding: D8EnrolmentBinding

    public init(tier: D8ReaderTier, capabilities: [String], binding: D8EnrolmentBinding) {
        self.tier = tier
        self.capabilities = capabilities
        self.binding = binding
    }
}

/// A result of strict authentication. This value is not Codable and does not establish
/// currentness after the verification call. Restore from original bytes, not from this value.
public struct D8VerifiedPolicy: Sendable {
    public let envelope: D8PolicyEnvelope
    public let identity: PolicyIdentityV1
    public let readerContext: D8PolicyReaderContext

    fileprivate init(
        envelope: D8PolicyEnvelope, identity: PolicyIdentityV1, readerContext: D8PolicyReaderContext
    ) {
        self.envelope = envelope
        self.identity = identity
        self.readerContext = readerContext
    }
}

/// Strict policy codec for the v7/v8 candidate readers only; earlier entry points are unchanged.
public enum D8EffectivePolicyCodec {
    public static func decode(
        _ data: Data, tier: D8ReaderTier, capabilities: [String]
    ) throws -> D8PolicyEnvelope {
        try EffectivePolicyProtocolV6.preflight(data)
        guard case .object(var fields, let optional) = EffectivePolicyProtocolV6.envelopeShape else {
            throw invalid()
        }
        fields["payload"] = try payloadShape(tier)
        try V4JSON.Shape.object(fields, optional: optional).validate(
            JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(D8PolicyEnvelope.self, from: data)
        _ = try encode(value, tier: tier, capabilities: capabilities)
        return value
    }

    /// Parse exact canonical bytes for codec use only. This is not a restore path.
    public static func decodeCanonicalPayload(_ data: Data, tier: D8ReaderTier) throws
        -> D8PolicyPayload
    {
        guard data.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else { throw invalid() }
        try EffectivePolicyProtocolV6.preflight(data)
        try payloadShape(tier).validate(JSONSerialization.jsonObject(with: data))
        let payload = try JSONDecoder().decode(D8PolicyPayload.self, from: data)
        guard try canonicalPayload(payload, tier: tier) == data else { throw invalid() }
        return payload
    }

    public static func canonicalPayload(_ payload: D8PolicyPayload, tier: D8ReaderTier) throws -> Data {
        guard payload.schemaRevision.utf8.elementsEqual(tier.payloadRevision.utf8) else {
            throw invalid()
        }
        let inherited = EffectivePolicyPayloadV6(
            schemaRevision: ManagedScriptV1Constants.effectivePolicyPayloadSchemaRevisionV6,
            formulae: payload.formulae, casks: payload.casks,
            forbiddenLicences: payload.forbiddenLicences,
            forbiddenPackages: payload.forbiddenPackages, allowedTaps: payload.allowedTaps,
            administratorContact: payload.administratorContact, upgradeSafety: payload.upgradeSafety,
            versionLockAssignment: payload.versionLockAssignment,
            versionCeilings: payload.versionCeilings,
            managedScripts: payload.managedScripts)
        let validated = try EffectivePolicyProtocolV6.canonicalEffectivePolicyPayloadV6(inherited)
        guard var fields = try JSONSerialization.jsonObject(with: validated) as? [String: Any] else {
            throw invalid()
        }
        fields["schemaRevision"] = payload.schemaRevision
        switch tier {
        case .privateTapTrust:
            guard let entries = payload.tapTrust, payload.localHomebrewWrites == nil,
                payload.versionLockProjection == nil
            else { throw invalid() }
            try validateTapTrustV1(entries)
            fields["tapTrust"] = try entries.map { try V4JSON.object($0) }
        case .groupLockProjection:
            guard let projection = payload.versionLockProjection, payload.tapTrust == nil,
                payload.versionCeilings == nil, payload.managedScripts == nil,
                (projection == .assigned) == (payload.versionLockAssignment != nil)
            else { throw invalid() }
            fields["versionLockProjection"] = projection.rawValue
            fields["localHomebrewWrites"] = payload.localHomebrewWrites?.rawValue
        }
        let bytes = try V4JSON.canonical(fields)
        guard bytes.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else { throw invalid() }
        try EffectivePolicyProtocolV6.preflight(bytes)
        return bytes
    }

    /// A final transport always contains one signature at the envelope epoch.
    public static func encode(
        _ value: D8PolicyEnvelope, tier: D8ReaderTier, capabilities: [String]
    ) throws -> Data {
        _ = try activeSignature(value)
        let bound = try boundPayload(value, tier: tier, capabilities: capabilities)
        return try budgetedWire(value, payload: bound.canonical)
    }

    /// Signature input for issuers. An unsigned envelope may be used here, but not at ingress.
    public static func signingInput(
        _ value: D8PolicyEnvelope, tier: D8ReaderTier, capabilities: [String]
    ) throws -> Data {
        var measured = value
        if value.signatures.isEmpty {
            measured.signatures = [
                EffectivePolicySignatureV2(
                    epoch: value.signingKeyEpoch,
                    signature: String(
                        repeating: "A", count: EffectivePolicyV2Generated.p1363SignatureTextBytes))
            ]
        } else {
            _ = try activeSignature(value)
        }
        let bound = try boundPayload(value, tier: tier, capabilities: capabilities)
        _ = try budgetedWire(measured, payload: bound.canonical)
        return try frame(value, digest: bound.digest)
    }

    private static func budgetedWire(_ value: D8PolicyEnvelope, payload: Data) throws -> Data {
        var fields = try V4JSON.object(value)
        fields["payload"] = try JSONSerialization.jsonObject(with: payload)
        let bytes = try V4JSON.canonical(fields)
        try EffectivePolicyProtocolV6.preflight(bytes)
        return bytes
    }

    /// Authenticate the original transport for acceptance or restore. Supply the separately
    /// verified current binding (nil on uncertainty) and the existing trusted policy pin.
    /// Do not supply the stored binding as its own witness or rely on this call for revision floors.
    public static func authenticate(
        _ data: Data, original: D8PolicyReaderContext,
        independentlyVerifiedCurrent: D8EnrolmentBinding?,
        pinned: PolicyPinnedTrustV2
    ) throws -> D8VerifiedPolicy {
        try original.binding.requireCurrent(independentlyVerifiedCurrent)
        let value = try decode(data, tier: original.tier, capabilities: original.capabilities)
        guard value.instanceId.utf8.elementsEqual(original.binding.instanceId.utf8),
            value.deviceId.utf8.elementsEqual(original.binding.deviceId.utf8),
            value.instanceId.utf8.elementsEqual(pinned.instanceId.utf8),
            value.deviceId.utf8.elementsEqual(pinned.deviceId.utf8),
            value.signingKeyEpoch == pinned.policyKeyEpoch,
            try EffectivePolicyProtocolV2.keyFingerprint(pinned.policyRootPublicKey).utf8.elementsEqual(
                pinned.policyRootFingerprint.utf8)
        else { throw EffectivePolicyProtocolError.invalidTrust }
        let signature = try activeSignature(value)
        let preimage = try frame(value, digest: digestBytes(value.canonicalPayloadSha256))
        guard
            try P256Verification.verify(
                publicKey: DeviceAuthenticationProtocolV2.validateP256PublicKey(pinned.policyRootPublicKey),
                parsedSignature: signature, signedBytes: preimage)
        else {
            throw EffectivePolicyProtocolError.invalidSignature
        }
        // The sole signature has already been checked. The exact canonical array has epoch first.
        let signatureBytes = try V4JSON.canonical(value.signatures.map { try V4JSON.object($0) })
        let identity = PolicyIdentityV1(
            effectiveRevision: value.effectiveRevision,
            authenticatedEnvelopeDigest: DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
                Data(BrewMDMCryptoSHA256.hash(data: preimage + signatureBytes))))
        let verified = D8VerifiedPolicy(envelope: value, identity: identity, readerContext: original)
        if original.tier == .privateTapTrust {
            _ = try TapTrustReportCodecV2.repairRows(
                for: verified, independentlyVerifiedCurrent: independentlyVerifiedCurrent)
        }
        return verified
    }

    private static func activeSignature(_ value: D8PolicyEnvelope) throws
        -> P256.Signing.ECDSASignature
    {
        guard value.signatures.count == 1, let signature = value.signatures.first,
            signature.epoch == value.signingKeyEpoch
        else { throw EffectivePolicyProtocolError.invalidSignature }
        return try P256.Signing.ECDSASignature(
            rawRepresentation: DeviceAuthenticationProtocolV2.validateP1363Signature(signature.signature))
    }

    private static func boundPayload(
        _ value: D8PolicyEnvelope, tier: D8ReaderTier, capabilities: [String]
    ) throws -> (canonical: Data, digest: Data) {
        try tier.validate(capabilities)
        let payload = value.payload
        guard value.schemaId.utf8.elementsEqual(tier.policySchemaId.utf8),
            value.protocolVersion == tier.policyVersion,
            [value.baselineRevision, value.effectiveRevision, value.signingKeyEpoch, value.issuedAt]
                .allSatisfy({ $0 <= EffectivePolicyV2Generated.maximumSafeInteger }),
            payload.upgradeSafety == nil
                || capabilities.contains(ReaderCapabilitiesProtocolV1.upgradeSafetyReader),
            payload.versionCeilings == nil
                || capabilities.contains(versionCeilingsEnforcementCapabilityV1),
            payload.managedScripts == nil || capabilities.contains(managedScriptsReaderCapabilityV2)
        else { throw invalid() }
        _ = try V4JSON.uuid(value.instanceId)
        _ = try V4JSON.uuid(value.deviceId)
        let canonical = try canonicalPayload(payload, tier: tier)
        if let assignment = payload.versionLockAssignment {
            guard capabilities.contains(VersionLockProtocolV1.capability),
                assignment.effectiveRevision == value.effectiveRevision,
                tier != .groupLockProjection || issuanceMatches(assignment.issuedAt, value.issuedAt)
            else { throw invalid() }
        }
        let digest = try digestBytes(value.canonicalPayloadSha256)
        guard value.canonicalPayloadLength == UInt64(canonical.count),
            digest == Data(BrewMDMCryptoSHA256.hash(data: canonical))
        else { throw invalid() }
        return (canonical, digest)
    }

    // Inherited validation checked the RFC 3339 shape; P additionally requires UTC and
    // the same whole second as the envelope. Drop fractional digits rather than round them.
    static func issuanceMatches(_ timestamp: String, _ seconds: UInt64) -> Bool {
        guard timestamp.hasSuffix("Z") else { return false }
        let whole = timestamp.firstIndex(of: ".").map { String(timestamp[..<$0]) + "Z" } ?? timestamp
        let formatter = ISO8601DateFormatter()
        formatter.timeZone = TimeZone(secondsFromGMT: 0)
        guard let date = formatter.date(from: whole), formatter.string(from: date) == whole else {
            return false
        }
        return date.timeIntervalSince1970 == Double(seconds)
    }

    private static func frame(_ value: D8PolicyEnvelope, digest: Data) throws -> Data {
        try V4JSON.frame([
            Data(EffectivePolicyProtocolV2.effectivePolicyDomain.utf8),
            Data([UInt8(value.protocolVersion)]),
            V4JSON.uuid(value.instanceId), V4JSON.uuid(value.deviceId),
            V4JSON.unsigned(value.baselineRevision),
            V4JSON.unsigned(value.effectiveRevision), V4JSON.unsigned(value.signingKeyEpoch),
            V4JSON.unsigned(value.issuedAt), digest, V4JSON.unsigned(value.canonicalPayloadLength),
        ])
    }

    private static func digestBytes(_ text: String) throws -> Data {
        try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            text, expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes)
    }

    private static func payloadShape(_ tier: D8ReaderTier) throws -> V4JSON.Shape {
        guard case .object(var fields, var optional) = EffectivePolicyProtocolV6.payloadShape else {
            throw invalid()
        }
        switch tier {
        case .privateTapTrust:
            fields["tapTrust"] = .array(
                .object(["identity": .leaf, "remote": .leaf, "sources": .array(.leaf)]))
        case .groupLockProjection:
            fields["versionLockProjection"] = .leaf
            fields["localHomebrewWrites"] = .leaf
            optional.insert("localHomebrewWrites")
            fields.removeValue(forKey: "managedScripts")
            fields.removeValue(forKey: "versionCeilings")
        }
        return .object(fields, optional: optional)
    }

    private static func invalid() -> EffectivePolicyProtocolError { .invalidEnvelope }
}
