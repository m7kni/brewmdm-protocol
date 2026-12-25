import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// The ordinary negotiated policy plus a deny-only restriction on forwarded local writes.
public struct EffectivePolicyPayloadV9: Codable, Equatable, Sendable {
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
    public var localHomebrewWrites: LocalHomebrewWritesV1?

    public init(
        formulae: EffectivePolicyRulesV2, casks: EffectivePolicyRulesV2,
        forbiddenLicences: [String]? = nil,
        forbiddenPackages: [EffectivePolicyEnvelopeV2PackageReference]? = nil,
        allowedTaps: [String]? = nil,
        administratorContact: EffectivePolicyEnvelopeV2AdministratorContact? = nil,
        upgradeSafety: EffectivePolicyEnvelopeV2UpgradeSafety? = nil,
        versionLockAssignment: VersionLockAssignmentV1? = nil,
        versionCeilings: [VersionCeilingV1]? = nil, managedScripts: [ManagedScriptV2]? = nil,
        localHomebrewWrites: LocalHomebrewWritesV1? = nil
    ) {
        schemaRevision = effectivePolicyPayloadSchemaRevisionV9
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
        self.localHomebrewWrites = localHomebrewWrites
    }
}

/// A v9 signed transport. Use the strict codecs rather than Codable alone at ingress.
public struct EffectivePolicyEnvelopeV9: Codable, Equatable, Sendable {
    public var schemaId: String
    public var protocolVersion: UInt64
    public var instanceId: String
    public var deviceId: String
    public var baselineRevision: UInt64
    public var effectiveRevision: UInt64
    public var signingKeyEpoch: UInt64
    public var issuedAt: UInt64
    public var payload: EffectivePolicyPayloadV9
    public var canonicalPayloadSha256: String
    public var canonicalPayloadLength: UInt64
    public var signatures: [EffectivePolicySignatureV2]

    public init(
        instanceId: String, deviceId: String, baselineRevision: UInt64, effectiveRevision: UInt64,
        signingKeyEpoch: UInt64, issuedAt: UInt64, payload: EffectivePolicyPayloadV9,
        canonicalPayloadSha256: String, canonicalPayloadLength: UInt64,
        signatures: [EffectivePolicySignatureV2] = []
    ) {
        schemaId = effectivePolicySchemaIdV9
        protocolVersion = effectivePolicyProtocolVersionV9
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

/// Strict v9 data codecs. The caller selects trust, matches instance and device, and owns revision floors.
public enum EffectivePolicyProtocolV9 {
    public static func decodeEffectivePolicyV9(
        _ data: Data, capabilities: Set<String>
    ) throws -> EffectivePolicyEnvelopeV9 {
        try EffectivePolicyProtocolV6.preflight(data)
        try envelopeShape.validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(EffectivePolicyEnvelopeV9.self, from: data)
        _ = try encodeEffectivePolicyV9(value, capabilities: capabilities)
        return value
    }

    /// Read exact canonical payload bytes from an already authenticated cache. This confers no authority.
    public static func decodeCanonicalPayloadV9(_ data: Data) throws -> EffectivePolicyPayloadV9 {
        guard data.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else { throw invalid() }
        try EffectivePolicyProtocolV6.preflight(data)
        try payloadShape.validate(JSONSerialization.jsonObject(with: data))
        let payload = try JSONDecoder().decode(EffectivePolicyPayloadV9.self, from: data)
        guard try canonicalEffectivePolicyPayloadV9(payload) == data else { throw invalid() }
        return payload
    }

    /// Render the whole signed payload. Omission is the only representation of the default.
    public static func canonicalEffectivePolicyPayloadV9(_ payload: EffectivePolicyPayloadV9) throws
        -> Data
    {
        guard payload.schemaRevision == effectivePolicyPayloadSchemaRevisionV9 else { throw invalid() }
        let inherited = EffectivePolicyPayloadV6(
            schemaRevision: ManagedScriptV1Constants.effectivePolicyPayloadSchemaRevisionV6,
            formulae: payload.formulae, casks: payload.casks,
            forbiddenLicences: payload.forbiddenLicences,
            forbiddenPackages: payload.forbiddenPackages, allowedTaps: payload.allowedTaps,
            administratorContact: payload.administratorContact, upgradeSafety: payload.upgradeSafety,
            versionLockAssignment: payload.versionLockAssignment,
            versionCeilings: payload.versionCeilings,
            managedScripts: payload.managedScripts)
        // Semantic reuse only. Keep the inherited canonical representation of nullable deadlines.
        let bytes = try EffectivePolicyProtocolV6.canonicalEffectivePolicyPayloadV6(inherited)
        guard var object = try JSONSerialization.jsonObject(with: bytes) as? [String: Any] else {
            throw invalid()
        }
        object["schemaRevision"] = payload.schemaRevision
        object["localHomebrewWrites"] = payload.localHomebrewWrites?.rawValue
        let canonical = try V4JSON.canonical(object)
        guard canonical.count <= EffectivePolicyV2Generated.canonicalPayloadBytes else {
            throw invalid()
        }
        return canonical
    }

    /// Validate the final signed transport, including its complete wire budget.
    public static func encodeEffectivePolicyV9(
        _ value: EffectivePolicyEnvelopeV9, capabilities: Set<String>
    ) throws -> Data {
        let payload = try boundPayload(value, capabilities: capabilities)
        guard !value.signatures.isEmpty,
            value.signatures.count <= EffectivePolicyV2Generated.maximumSignatures,
            value.signatures.last?.epoch == value.signingKeyEpoch
        else { throw invalid() }
        for (index, signature) in value.signatures.enumerated() {
            guard signature.epoch <= EffectivePolicyV2Generated.maximumSafeInteger,
                index == 0 || value.signatures[index - 1].epoch < signature.epoch
            else { throw invalid() }
            _ = try DeviceAuthenticationProtocolV2.validateP1363Signature(signature.signature)
        }
        var object = try V4JSON.object(value)
        object["payload"] = try JSONSerialization.jsonObject(with: payload)
        let bytes = try V4JSON.canonical(object)
        try EffectivePolicyProtocolV6.preflight(bytes)
        return bytes
    }

    /// Build the existing signature frame with version 9, also before signatures exist.
    public static func buildEffectivePolicySignedBytesV9(
        _ value: EffectivePolicyEnvelopeV9, capabilities: Set<String>
    ) throws -> Data {
        _ = try boundPayload(value, capabilities: capabilities)
        return try V4JSON.frame([
            Data(EffectivePolicyProtocolV2.effectivePolicyDomain.utf8),
            Data([UInt8(effectivePolicyProtocolVersionV9)]), V4JSON.uuid(value.instanceId),
            V4JSON.uuid(value.deviceId), V4JSON.unsigned(value.baselineRevision),
            V4JSON.unsigned(value.effectiveRevision), V4JSON.unsigned(value.signingKeyEpoch),
            V4JSON.unsigned(value.issuedAt),
            DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
                value.canonicalPayloadSha256,
                expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes),
            V4JSON.unsigned(value.canonicalPayloadLength),
        ])
    }

    /// Verify the active signature with the supplied trusted key.
    public static func verifyEffectivePolicyV9(
        _ value: EffectivePolicyEnvelopeV9, publicKey: String, capabilities: Set<String>
    ) throws -> Bool {
        _ = try encodeEffectivePolicyV9(value, capabilities: capabilities)
        let bytes = try buildEffectivePolicySignedBytesV9(value, capabilities: capabilities)
        guard let signature = value.signatures.last else { throw invalid() }
        let key = try P256.Signing.PublicKey(
            x963Representation: DeviceAuthenticationProtocolV2.validateP256PublicKey(publicKey))
        let parsed = try P256.Signing.ECDSASignature(
            rawRepresentation: DeviceAuthenticationProtocolV2.validateP1363Signature(signature.signature))
        return key.isValidSignature(parsed, for: bytes)
    }

    private static func boundPayload(
        _ value: EffectivePolicyEnvelopeV9, capabilities: Set<String>
    ) throws -> Data {
        let p = value.payload
        guard value.schemaId == effectivePolicySchemaIdV9,
            value.protocolVersion == effectivePolicyProtocolVersionV9,
            [value.baselineRevision, value.effectiveRevision, value.signingKeyEpoch, value.issuedAt]
                .allSatisfy({ $0 <= EffectivePolicyV2Generated.maximumSafeInteger }),
            capabilities.contains(localHomebrewWritesReaderCapabilityV1),
            p.upgradeSafety == nil
                || capabilities.contains(ReaderCapabilitiesProtocolV1.upgradeSafetyReader),
            p.versionCeilings == nil || capabilities.contains(versionCeilingsEnforcementCapabilityV1),
            p.managedScripts == nil || capabilities.contains(managedScriptsReaderCapabilityV2)
        else { throw invalid() }
        if let assignment = p.versionLockAssignment {
            guard capabilities.contains(VersionLockProtocolV1.capability),
                assignment.effectiveRevision == value.effectiveRevision
            else { throw invalid() }
        }
        _ = try V4JSON.uuid(value.instanceId)
        _ = try V4JSON.uuid(value.deviceId)
        let canonical = try canonicalEffectivePolicyPayloadV9(p)
        let digest = try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            value.canonicalPayloadSha256, expectedByteCount: EffectivePolicyV2Generated.payloadDigestBytes
        )
        guard UInt64(canonical.count) == value.canonicalPayloadLength,
            Data(BrewMDMCryptoSHA256.hash(data: canonical)) == digest
        else { throw invalid() }
        return canonical
    }

    private static func invalid() -> EffectivePolicyProtocolError { .invalidEnvelope }

    private static let payloadShape: V4JSON.Shape = {
        guard case .object(var fields, var optional) = EffectivePolicyProtocolV6.payloadShape else {
            preconditionFailure("unexpected effective-policy payload shape")
        }
        fields["localHomebrewWrites"] = .leaf
        optional.insert("localHomebrewWrites")
        return .object(fields, optional: optional)
    }()
    private static let envelopeShape: V4JSON.Shape = {
        guard case .object(var fields, let optional) = EffectivePolicyProtocolV6.envelopeShape else {
            preconditionFailure("unexpected effective-policy envelope shape")
        }
        fields["payload"] = payloadShape
        return .object(fields, optional: optional)
    }()
}
