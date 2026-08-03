import CryptoKit
import Foundation

public enum EffectivePolicyProtocolError: String, Error, Equatable, Sendable {
    case invalidJSON = "invalid-json"
    case duplicateKey = "duplicate-key"
    case limitExceeded = "limit-exceeded"
    case invalidPolicy = "invalid-policy"
    case invalidEnvelope = "invalid-envelope"
    case invalidTrust = "invalid-trust"
    case invalidTransition = "invalid-transition"
    case invalidSignature = "invalid-signature"
    case rollback
    case equivocation
}

public enum PolicyAdmissionV1: String, Codable, Sendable {
    case open
    case allowlist
}

public struct EffectivePolicyRulesV1: Codable, Equatable, Sendable {
    public var admission: PolicyAdmissionV1
    public var allowed: [String]
    public var required: [String]
    public var prohibited: [String]

    public init(admission: PolicyAdmissionV1, allowed: [String], required: [String], prohibited: [String]) {
        self.admission = admission
        self.allowed = allowed
        self.required = required
        self.prohibited = prohibited
    }
}

public struct EffectivePolicyPayloadV1: Codable, Equatable, Sendable {
    public let schemaRevision: String
    public var formulae: EffectivePolicyRulesV1
    public var casks: EffectivePolicyRulesV1

    public init(
        schemaRevision: String = "brewmdm.effective-policy/v1",
        formulae: EffectivePolicyRulesV1,
        casks: EffectivePolicyRulesV1
    ) {
        self.schemaRevision = schemaRevision
        self.formulae = formulae
        self.casks = casks
    }
}

public struct EffectivePolicySignatureV1: Codable, Equatable, Sendable {
    public var epoch: UInt64
    public var signature: String

    public init(epoch: UInt64, signature: String) {
        self.epoch = epoch
        self.signature = signature
    }
}

public struct EffectivePolicyEnvelopeV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt8
    public var organizationId: String
    public var deviceId: String
    public var baselineRevision: UInt64
    public var effectiveRevision: UInt64
    public var signingKeyEpoch: UInt64
    public var issuedAt: UInt64
    public var payload: EffectivePolicyPayloadV1
    public var canonicalPayloadSha256: String
    public var canonicalPayloadLength: UInt64
    public var signatures: [EffectivePolicySignatureV1]

    public init(
        schemaId: String = "urn:brewmdm:protocol:effective-policy:v1",
        protocolVersion: UInt8 = 1,
        organizationId: String,
        deviceId: String,
        baselineRevision: UInt64,
        effectiveRevision: UInt64,
        signingKeyEpoch: UInt64,
        issuedAt: UInt64,
        payload: EffectivePolicyPayloadV1,
        canonicalPayloadSha256: String,
        canonicalPayloadLength: UInt64,
        signatures: [EffectivePolicySignatureV1]
    ) {
        self.schemaId = schemaId
        self.protocolVersion = protocolVersion
        self.organizationId = organizationId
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

public struct PolicyTrustBootstrapV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt8
    public var organizationId: String
    public var deviceId: String
    public var deviceKeyFingerprint: String
    public var deviceAuthorityVersion: UInt64
    public var canonicalOrigin: String
    public var policyKeyEpoch: UInt64
    public var policyRootPublicKey: String
    public var policyRootFingerprint: String
    public var signature: String

    public init(
        schemaId: String = "urn:brewmdm:protocol:policy-trust-bootstrap:v1",
        protocolVersion: UInt8 = 1,
        organizationId: String,
        deviceId: String,
        deviceKeyFingerprint: String,
        deviceAuthorityVersion: UInt64,
        canonicalOrigin: String,
        policyKeyEpoch: UInt64,
        policyRootPublicKey: String,
        policyRootFingerprint: String,
        signature: String
    ) {
        self.schemaId = schemaId
        self.protocolVersion = protocolVersion
        self.organizationId = organizationId
        self.deviceId = deviceId
        self.deviceKeyFingerprint = deviceKeyFingerprint
        self.deviceAuthorityVersion = deviceAuthorityVersion
        self.canonicalOrigin = canonicalOrigin
        self.policyKeyEpoch = policyKeyEpoch
        self.policyRootPublicKey = policyRootPublicKey
        self.policyRootFingerprint = policyRootFingerprint
        self.signature = signature
    }
}

public struct PolicyTrustBootstrapContextV1: Equatable, Sendable {
    public var organizationId: String
    public var deviceId: String
    public var activeDeviceKeyFingerprint: String
    public var deviceAuthorityVersion: UInt64
    public var canonicalOrigin: String
    public var expectedPolicyKeyEpoch: UInt64

    public init(
        organizationId: String,
        deviceId: String,
        activeDeviceKeyFingerprint: String,
        deviceAuthorityVersion: UInt64,
        canonicalOrigin: String,
        expectedPolicyKeyEpoch: UInt64
    ) {
        self.organizationId = organizationId
        self.deviceId = deviceId
        self.activeDeviceKeyFingerprint = activeDeviceKeyFingerprint
        self.deviceAuthorityVersion = deviceAuthorityVersion
        self.canonicalOrigin = canonicalOrigin
        self.expectedPolicyKeyEpoch = expectedPolicyKeyEpoch
    }
}

public struct PolicyPinnedTrustV1: Equatable, Sendable {
    public var organizationId: String
    public var deviceId: String
    public var policyKeyEpoch: UInt64
    public var policyRootPublicKey: String
    public var policyRootFingerprint: String

    public init(organizationId: String, deviceId: String, policyKeyEpoch: UInt64, policyRootPublicKey: String, policyRootFingerprint: String) {
        self.organizationId = organizationId
        self.deviceId = deviceId
        self.policyKeyEpoch = policyKeyEpoch
        self.policyRootPublicKey = policyRootPublicKey
        self.policyRootFingerprint = policyRootFingerprint
    }
}

public struct PolicyTrustTransitionV1: Codable, Equatable, Sendable {
    public let schemaId: String
    public let protocolVersion: UInt8
    public var organizationId: String
    public var currentKeyEpoch: UInt64
    public var currentKeyFingerprint: String
    public var nextKeyEpoch: UInt64
    public var nextPolicyRootPublicKey: String
    public var nextKeyFingerprint: String
    public let schemaRevision: String
    public var rootSignature: String
    public var newKeyProof: String

    public init(
        schemaId: String = "urn:brewmdm:protocol:policy-trust-transition:v1",
        protocolVersion: UInt8 = 1,
        organizationId: String,
        currentKeyEpoch: UInt64,
        currentKeyFingerprint: String,
        nextKeyEpoch: UInt64,
        nextPolicyRootPublicKey: String,
        nextKeyFingerprint: String,
        schemaRevision: String = "brewmdm.policy-trust-transition/v1",
        rootSignature: String,
        newKeyProof: String
    ) {
        self.schemaId = schemaId
        self.protocolVersion = protocolVersion
        self.organizationId = organizationId
        self.currentKeyEpoch = currentKeyEpoch
        self.currentKeyFingerprint = currentKeyFingerprint
        self.nextKeyEpoch = nextKeyEpoch
        self.nextPolicyRootPublicKey = nextPolicyRootPublicKey
        self.nextKeyFingerprint = nextKeyFingerprint
        self.schemaRevision = schemaRevision
        self.rootSignature = rootSignature
        self.newKeyProof = newKeyProof
    }
}

public struct PolicyEvaluationInputV1: Equatable, Sendable {
    public var formulae: [String]
    public var casks: [String]
    public var requestedFormulae: [String]
    public var requestedCasks: [String]
    public var containsLocalPathInstall: Bool

    public init(formulae: [String], casks: [String], requestedFormulae: [String], requestedCasks: [String], containsLocalPathInstall: Bool) {
        self.formulae = formulae
        self.casks = casks
        self.requestedFormulae = requestedFormulae
        self.requestedCasks = requestedCasks
        self.containsLocalPathInstall = containsLocalPathInstall
    }
}

public enum PolicyPackageKindV1: String, Codable, Sendable {
    case formula
    case cask
}

public struct PolicyPackageEvaluationInputV1: Equatable, Sendable {
    public var kind: PolicyPackageKindV1
    public var identity: String?
    public var isLocalPath: Bool

    public init(kind: PolicyPackageKindV1, identity: String?, isLocalPath: Bool) {
        self.kind = kind
        self.identity = identity
        self.isLocalPath = isLocalPath
    }
}

public enum PolicyPackageAdmissionV1: String, Codable, Equatable, Sendable {
    case admitted
    case denied
}

public struct PolicyEvaluationResultV1: Equatable, Sendable {
    public var prohibitedFormulae: [String]
    public var prohibitedCasks: [String]
    public var missingRequiredFormulae: [String]
    public var missingRequiredCasks: [String]
    public var deniedFormulae: [String]
    public var deniedCasks: [String]
    public var localPathInstallDenied: Bool

    public init(prohibitedFormulae: [String], prohibitedCasks: [String], missingRequiredFormulae: [String], missingRequiredCasks: [String], deniedFormulae: [String], deniedCasks: [String], localPathInstallDenied: Bool) {
        self.prohibitedFormulae = prohibitedFormulae
        self.prohibitedCasks = prohibitedCasks
        self.missingRequiredFormulae = missingRequiredFormulae
        self.missingRequiredCasks = missingRequiredCasks
        self.deniedFormulae = deniedFormulae
        self.deniedCasks = deniedCasks
        self.localPathInstallDenied = localPathInstallDenied
    }
}

public struct PolicyMonotonicStateV1: Equatable, Sendable {
    public var signingKeyEpoch: UInt64
    public var baselineRevision: UInt64
    public var effectiveRevision: UInt64
    public var authenticatedEnvelopeDigest: String
    public var canonicalPayloadSha256: String
    public var authenticatedEnvelopeBytes: Data
    public var canonicalPayloadBytes: Data

    public init(signingKeyEpoch: UInt64, baselineRevision: UInt64, effectiveRevision: UInt64, authenticatedEnvelopeDigest: String, canonicalPayloadSha256: String, authenticatedEnvelopeBytes: Data, canonicalPayloadBytes: Data) {
        self.signingKeyEpoch = signingKeyEpoch
        self.baselineRevision = baselineRevision
        self.effectiveRevision = effectiveRevision
        self.authenticatedEnvelopeDigest = authenticatedEnvelopeDigest
        self.canonicalPayloadSha256 = canonicalPayloadSha256
        self.authenticatedEnvelopeBytes = authenticatedEnvelopeBytes
        self.canonicalPayloadBytes = canonicalPayloadBytes
    }
}

public enum PolicyMonotonicUpdateV1: Equatable, Sendable {
    case accepted
    case idempotent
}

public enum EffectivePolicyProtocolV1 {
    public static let effectivePolicyDomain = "brewmdm.effective-policy"
    public static let bootstrapDomain = "brewmdm.policy-trust-bootstrap"
    public static let transitionDomain = "brewmdm.policy-trust-transition"
    public static let transitionProofDomain = "brewmdm.policy-trust-transition-proof"
    public static let maximumBytes = 1_048_576
    private static let maximumSafeInteger: UInt64 = 9_007_199_254_740_991

    public static func encodeCanonicalBase64URL(_ bytes: Data) -> String {
        DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(bytes)
    }

    public static func keyFingerprint(_ publicKey: String) throws -> String {
        let bytes = try DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey)
        return encodeCanonicalBase64URL(Data(SHA256.hash(bytes)))
    }

    public static func validate(_ payload: EffectivePolicyPayloadV1) throws {
        guard payload.schemaRevision == "brewmdm.effective-policy/v1" else { throw invalidPolicy() }
        try validate(payload.formulae)
        try validate(payload.casks)
        _ = try canonicalPayloadBytes(payload)
    }

    public static func canonicalPayloadBytes(_ payload: EffectivePolicyPayloadV1) throws -> Data {
        guard payload.schemaRevision == "brewmdm.effective-policy/v1" else { throw invalidPolicy() }
        try validate(payload.formulae)
        try validate(payload.casks)
        let text = "{\"casks\":\(canonicalRules(payload.casks)),\"formulae\":\(canonicalRules(payload.formulae)),\"schemaRevision\":\"brewmdm.effective-policy/v1\"}"
        let data = Data(text.utf8)
        guard data.count <= maximumBytes else { throw EffectivePolicyProtocolError.limitExceeded }
        return data
    }

    public static func buildSignedBytes(_ envelope: EffectivePolicyEnvelopeV1) throws -> Data {
        let payloadBytes = try canonicalPayloadBytes(envelope.payload)
        try validateEnvelope(envelope, canonicalPayload: payloadBytes)
        return try framed([
            Data(effectivePolicyDomain.utf8),
            Data([1]),
            try uuidBytes(envelope.organizationId),
            try uuidBytes(envelope.deviceId),
            unsigned64(envelope.baselineRevision),
            unsigned64(envelope.effectiveRevision),
            unsigned64(envelope.signingKeyEpoch),
            unsigned64(envelope.issuedAt),
            try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(envelope.canonicalPayloadSha256, expectedByteCount: 32),
            unsigned64(envelope.canonicalPayloadLength),
        ])
    }

    public static func verifyEffectivePolicy(_ envelope: EffectivePolicyEnvelopeV1, policyRootPublicKey: String) throws -> Bool {
        let signedBytes = try buildSignedBytes(envelope)
        guard let signature = envelope.signatures.last, signature.epoch == envelope.signingKeyEpoch else {
            throw EffectivePolicyProtocolError.invalidSignature
        }
        return try verify(publicKey: policyRootPublicKey, signature: signature.signature, signedBytes: signedBytes)
    }

    /// Verifies an envelope only against the caller's already-pinned trust state.
    /// A prior root cannot authorize a bundle after a successful transition.
    public static func verifyEffectivePolicy(_ envelope: EffectivePolicyEnvelopeV1, pinned: PolicyPinnedTrustV1) throws -> Bool {
        guard envelope.organizationId == pinned.organizationId,
              envelope.deviceId == pinned.deviceId,
              envelope.signingKeyEpoch == pinned.policyKeyEpoch,
              try keyFingerprint(pinned.policyRootPublicKey) == pinned.policyRootFingerprint
        else { throw EffectivePolicyProtocolError.invalidTrust }
        return try verifyEffectivePolicy(envelope, policyRootPublicKey: pinned.policyRootPublicKey)
    }

    public static func buildBootstrapBytes(_ bootstrap: PolicyTrustBootstrapV1) throws -> Data {
        try validateBootstrapFields(bootstrap)
        return try framed([
            Data(bootstrapDomain.utf8), Data([1]), try uuidBytes(bootstrap.organizationId), try uuidBytes(bootstrap.deviceId),
            try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(bootstrap.deviceKeyFingerprint, expectedByteCount: 32),
            unsigned64(bootstrap.deviceAuthorityVersion), try originBytes(bootstrap.canonicalOrigin), unsigned64(bootstrap.policyKeyEpoch),
            try DeviceAuthenticationProtocolV1.validateP256PublicKey(bootstrap.policyRootPublicKey),
            try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(bootstrap.policyRootFingerprint, expectedByteCount: 32),
        ])
    }

    public static func verifyBootstrap(_ bootstrap: PolicyTrustBootstrapV1, context: PolicyTrustBootstrapContextV1) throws -> PolicyPinnedTrustV1 {
        try validateBootstrapFields(bootstrap)
        guard bootstrap.organizationId == context.organizationId,
              bootstrap.deviceId == context.deviceId,
              bootstrap.deviceKeyFingerprint == context.activeDeviceKeyFingerprint,
              bootstrap.deviceAuthorityVersion == context.deviceAuthorityVersion,
              bootstrap.canonicalOrigin == context.canonicalOrigin,
              bootstrap.policyKeyEpoch == context.expectedPolicyKeyEpoch,
              try keyFingerprint(bootstrap.policyRootPublicKey) == bootstrap.policyRootFingerprint,
              try verify(publicKey: bootstrap.policyRootPublicKey, signature: bootstrap.signature, signedBytes: buildBootstrapBytes(bootstrap))
        else { throw EffectivePolicyProtocolError.invalidTrust }
        return PolicyPinnedTrustV1(organizationId: bootstrap.organizationId, deviceId: bootstrap.deviceId, policyKeyEpoch: bootstrap.policyKeyEpoch, policyRootPublicKey: bootstrap.policyRootPublicKey, policyRootFingerprint: bootstrap.policyRootFingerprint)
    }

    public static func buildTransitionBytes(_ transition: PolicyTrustTransitionV1, proofOfPossession: Bool = false) throws -> Data {
        try validateTransitionFields(transition)
        return try framed([
            Data((proofOfPossession ? transitionProofDomain : transitionDomain).utf8), Data([1]), try uuidBytes(transition.organizationId),
            unsigned64(transition.currentKeyEpoch), try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(transition.currentKeyFingerprint, expectedByteCount: 32),
            unsigned64(transition.nextKeyEpoch), try DeviceAuthenticationProtocolV1.validateP256PublicKey(transition.nextPolicyRootPublicKey),
            try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(transition.nextKeyFingerprint, expectedByteCount: 32),
            Data(transition.schemaRevision.utf8),
        ])
    }

    public static func verifyTransition(_ transition: PolicyTrustTransitionV1, pinned: PolicyPinnedTrustV1) throws -> PolicyPinnedTrustV1 {
        try validateTransitionFields(transition)
        guard transition.nextPolicyRootPublicKey != pinned.policyRootPublicKey else {
            throw EffectivePolicyProtocolError.invalidTransition
        }
        guard transition.organizationId == pinned.organizationId,
              transition.currentKeyEpoch == pinned.policyKeyEpoch,
              transition.currentKeyFingerprint == pinned.policyRootFingerprint,
              transition.nextKeyEpoch == pinned.policyKeyEpoch + 1,
              try keyFingerprint(transition.nextPolicyRootPublicKey) == transition.nextKeyFingerprint,
              try verify(publicKey: pinned.policyRootPublicKey, signature: transition.rootSignature, signedBytes: buildTransitionBytes(transition)),
              try verify(publicKey: transition.nextPolicyRootPublicKey, signature: transition.newKeyProof, signedBytes: buildTransitionBytes(transition, proofOfPossession: true))
        else { throw EffectivePolicyProtocolError.invalidTrust }
        return PolicyPinnedTrustV1(organizationId: transition.organizationId, deviceId: pinned.deviceId, policyKeyEpoch: transition.nextKeyEpoch, policyRootPublicKey: transition.nextPolicyRootPublicKey, policyRootFingerprint: transition.nextKeyFingerprint)
    }

    public static func evaluate(_ payload: EffectivePolicyPayloadV1, input: PolicyEvaluationInputV1) throws -> PolicyEvaluationResultV1 {
        try validate(payload)
        let formulae = evaluate(payload.formulae, present: input.formulae, requested: input.requestedFormulae)
        let casks = evaluate(payload.casks, present: input.casks, requested: input.requestedCasks)
        return PolicyEvaluationResultV1(
            prohibitedFormulae: formulae.prohibited,
            prohibitedCasks: casks.prohibited,
            missingRequiredFormulae: formulae.missing,
            missingRequiredCasks: casks.missing,
            deniedFormulae: sortedUnique(formulae.denied + (input.containsLocalPathInstall ? input.requestedFormulae.filter { !isIdentity($0) } : [])),
            deniedCasks: casks.denied,
            localPathInstallDenied: input.containsLocalPathInstall
        )
    }

    /// The portable evaluator contract. Inputs are already resolved canonical
    /// identities (including dependencies); it performs no Homebrew operation.
    public static func evaluateEffectivePolicyPackage(_ payload: EffectivePolicyPayloadV1, input: PolicyPackageEvaluationInputV1) throws -> PolicyPackageAdmissionV1 {
        try validate(payload)
        guard !input.isLocalPath, let identity = input.identity, isIdentity(identity) else { return .denied }
        let rules = input.kind == .formula ? payload.formulae : payload.casks
        guard !rules.prohibited.contains(identity), rules.admission == .open || rules.allowed.contains(identity) else { return .denied }
        return .admitted
    }

    public static func evaluateResolvedCollection(_ payload: EffectivePolicyPayloadV1, inputs: [PolicyPackageEvaluationInputV1]) throws -> [PolicyPackageAdmissionV1] {
        try inputs.map { try evaluateEffectivePolicyPackage(payload, input: $0) }
    }

    /// Evaluates only protocol monotonicity. Persistence remains caller-owned and
    /// must atomically bind the authenticated envelope digest and payload digest.
    public static func assessMonotonicUpdate(previous: PolicyMonotonicStateV1?, candidate: PolicyMonotonicStateV1) throws -> PolicyMonotonicUpdateV1 {
        guard candidate.signingKeyEpoch <= maximumSafeInteger, candidate.baselineRevision <= maximumSafeInteger,
              candidate.effectiveRevision <= maximumSafeInteger,
              try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(candidate.authenticatedEnvelopeDigest, expectedByteCount: 32).count == 32,
              try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(candidate.canonicalPayloadSha256, expectedByteCount: 32).count == 32,
              candidate.authenticatedEnvelopeDigest == encodeCanonicalBase64URL(Data(SHA256.hash(candidate.authenticatedEnvelopeBytes))),
              candidate.canonicalPayloadSha256 == encodeCanonicalBase64URL(Data(SHA256.hash(candidate.canonicalPayloadBytes)))
        else { throw EffectivePolicyProtocolError.invalidEnvelope }
        guard let previous else { return .accepted }
        guard candidate.signingKeyEpoch >= previous.signingKeyEpoch,
              candidate.baselineRevision >= previous.baselineRevision,
              candidate.effectiveRevision >= previous.effectiveRevision
        else { throw EffectivePolicyProtocolError.rollback }
        let sameCoordinates = candidate.signingKeyEpoch == previous.signingKeyEpoch
            && candidate.baselineRevision == previous.baselineRevision
            && candidate.effectiveRevision == previous.effectiveRevision
        guard sameCoordinates || candidate.effectiveRevision > previous.effectiveRevision
        else { throw EffectivePolicyProtocolError.rollback }
        guard !sameCoordinates || (candidate.authenticatedEnvelopeDigest == previous.authenticatedEnvelopeDigest
            && candidate.canonicalPayloadSha256 == previous.canonicalPayloadSha256
            && candidate.authenticatedEnvelopeBytes == previous.authenticatedEnvelopeBytes
            && candidate.canonicalPayloadBytes == previous.canonicalPayloadBytes)
        else { throw EffectivePolicyProtocolError.equivocation }
        return sameCoordinates ? .idempotent : .accepted
    }

    /// Byte-first JSON ingress. It rejects BOMs, invalid UTF-8, duplicate decoded
    /// names, depth/node excess and outer payloads over one MiB before Foundation decodes.
    public static func decodePayload(from data: Data) throws -> EffectivePolicyPayloadV1 {
        try preflight(data)
        let object = try jsonObject(data)
        guard let root = object as? [String: Any], Set(root.keys) == ["schemaRevision", "formulae", "casks"] else { throw invalidPolicy() }
        let formulae = try decodeRules(root["formulae"])
        let casks = try decodeRules(root["casks"])
        let payload = EffectivePolicyPayloadV1(schemaRevision: try string(root["schemaRevision"]), formulae: formulae, casks: casks)
        try validate(payload)
        return payload
    }

    public static func decodeEffectivePolicyEnvelope(from data: Data) throws -> EffectivePolicyEnvelopeV1 {
        try preflight(data)
        let object = try rootObject(data, keys: [
            "schemaId", "protocolVersion", "organizationId", "deviceId", "baselineRevision", "effectiveRevision",
            "signingKeyEpoch", "issuedAt", "payload", "canonicalPayloadSha256", "canonicalPayloadLength", "signatures",
        ])
        let payloadData: Data
        do { payloadData = try JSONSerialization.data(withJSONObject: try objectValue(object, "payload")) }
        catch { throw invalidPolicy() }
        let signatures = try signatureList(object["signatures"])
        let envelope = EffectivePolicyEnvelopeV1(
            schemaId: try string(object["schemaId"]), protocolVersion: try uint8(object["protocolVersion"]),
            organizationId: try string(object["organizationId"]), deviceId: try string(object["deviceId"]),
            baselineRevision: try uint64(object["baselineRevision"]), effectiveRevision: try uint64(object["effectiveRevision"]),
            signingKeyEpoch: try uint64(object["signingKeyEpoch"]), issuedAt: try uint64(object["issuedAt"]),
            payload: try decodePayload(from: payloadData), canonicalPayloadSha256: try string(object["canonicalPayloadSha256"]),
            canonicalPayloadLength: try uint64(object["canonicalPayloadLength"]), signatures: signatures
        )
        _ = try buildSignedBytes(envelope)
        return envelope
    }

    public static func decodeBootstrap(from data: Data) throws -> PolicyTrustBootstrapV1 {
        try preflight(data)
        let object = try rootObject(data, keys: [
            "schemaId", "protocolVersion", "organizationId", "deviceId", "deviceKeyFingerprint", "deviceAuthorityVersion",
            "canonicalOrigin", "policyKeyEpoch", "policyRootPublicKey", "policyRootFingerprint", "signature",
        ])
        let bootstrap = PolicyTrustBootstrapV1(
            schemaId: try string(object["schemaId"]), protocolVersion: try uint8(object["protocolVersion"]),
            organizationId: try string(object["organizationId"]), deviceId: try string(object["deviceId"]),
            deviceKeyFingerprint: try string(object["deviceKeyFingerprint"]), deviceAuthorityVersion: try uint64(object["deviceAuthorityVersion"]),
            canonicalOrigin: try string(object["canonicalOrigin"]), policyKeyEpoch: try uint64(object["policyKeyEpoch"]),
            policyRootPublicKey: try string(object["policyRootPublicKey"]), policyRootFingerprint: try string(object["policyRootFingerprint"]),
            signature: try string(object["signature"])
        )
        _ = try buildBootstrapBytes(bootstrap)
        return bootstrap
    }

    public static func decodeTransition(from data: Data) throws -> PolicyTrustTransitionV1 {
        try preflight(data)
        let object = try rootObject(data, keys: [
            "schemaId", "protocolVersion", "organizationId", "currentKeyEpoch", "currentKeyFingerprint", "nextKeyEpoch",
            "nextPolicyRootPublicKey", "nextKeyFingerprint", "schemaRevision", "rootSignature", "newKeyProof",
        ])
        let transition = PolicyTrustTransitionV1(
            schemaId: try string(object["schemaId"]), protocolVersion: try uint8(object["protocolVersion"]),
            organizationId: try string(object["organizationId"]), currentKeyEpoch: try uint64(object["currentKeyEpoch"]),
            currentKeyFingerprint: try string(object["currentKeyFingerprint"]), nextKeyEpoch: try uint64(object["nextKeyEpoch"]),
            nextPolicyRootPublicKey: try string(object["nextPolicyRootPublicKey"]), nextKeyFingerprint: try string(object["nextKeyFingerprint"]),
            schemaRevision: try string(object["schemaRevision"]), rootSignature: try string(object["rootSignature"]), newKeyProof: try string(object["newKeyProof"])
        )
        _ = try buildTransitionBytes(transition)
        return transition
    }

    private static func validate(_ rules: EffectivePolicyRulesV1) throws {
        for values in [rules.allowed, rules.required, rules.prohibited] {
            guard values.count <= 4_096, values.allSatisfy(isIdentity), values == sortedUnique(values) else { throw invalidPolicy() }
        }
        guard (rules.admission == .open && rules.allowed.isEmpty) || rules.admission == .allowlist else { throw invalidPolicy() }
        let allowed = Set(rules.allowed)
        let required = Set(rules.required)
        let prohibited = Set(rules.prohibited)
        guard required.isDisjoint(with: prohibited),
              rules.admission != .allowlist || required.isSubset(of: allowed)
        else { throw invalidPolicy() }
    }

    private static func validateEnvelope(_ envelope: EffectivePolicyEnvelopeV1, canonicalPayload: Data) throws {
        guard envelope.schemaId == "urn:brewmdm:protocol:effective-policy:v1", envelope.protocolVersion == 1,
              envelope.baselineRevision <= maximumSafeInteger, envelope.effectiveRevision <= maximumSafeInteger,
              envelope.signingKeyEpoch <= maximumSafeInteger, envelope.issuedAt <= maximumSafeInteger,
              envelope.canonicalPayloadLength == UInt64(canonicalPayload.count), canonicalPayload.count <= maximumBytes,
              envelope.canonicalPayloadSha256 == encodeCanonicalBase64URL(Data(SHA256.hash(canonicalPayload))),
              !envelope.signatures.isEmpty, envelope.signatures.count <= 16, envelope.signatures.map(\.epoch) == envelope.signatures.map(\.epoch).sorted(),
              Set(envelope.signatures.map(\.epoch)).count == envelope.signatures.count,
              envelope.signatures.last?.epoch == envelope.signingKeyEpoch
        else { throw EffectivePolicyProtocolError.invalidEnvelope }
        _ = try uuidBytes(envelope.organizationId)
        _ = try uuidBytes(envelope.deviceId)
        for signature in envelope.signatures { _ = try DeviceAuthenticationProtocolV1.validateP1363Signature(signature.signature) }
    }

    private static func validateBootstrapFields(_ bootstrap: PolicyTrustBootstrapV1) throws {
        guard bootstrap.schemaId == "urn:brewmdm:protocol:policy-trust-bootstrap:v1", bootstrap.protocolVersion == 1,
              bootstrap.deviceAuthorityVersion <= maximumSafeInteger, bootstrap.policyKeyEpoch <= maximumSafeInteger
        else { throw EffectivePolicyProtocolError.invalidTrust }
        _ = try uuidBytes(bootstrap.organizationId)
        _ = try uuidBytes(bootstrap.deviceId)
        _ = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(bootstrap.deviceKeyFingerprint, expectedByteCount: 32)
        _ = try originBytes(bootstrap.canonicalOrigin)
        _ = try DeviceAuthenticationProtocolV1.validateP256PublicKey(bootstrap.policyRootPublicKey)
        _ = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(bootstrap.policyRootFingerprint, expectedByteCount: 32)
        _ = try DeviceAuthenticationProtocolV1.validateP1363Signature(bootstrap.signature)
    }

    private static func validateTransitionFields(_ transition: PolicyTrustTransitionV1) throws {
        guard transition.schemaId == "urn:brewmdm:protocol:policy-trust-transition:v1", transition.protocolVersion == 1,
              transition.schemaRevision == "brewmdm.policy-trust-transition/v1", transition.currentKeyEpoch <= maximumSafeInteger,
              transition.nextKeyEpoch <= maximumSafeInteger, transition.currentKeyEpoch < maximumSafeInteger,
              transition.nextKeyEpoch == transition.currentKeyEpoch + 1
        else { throw EffectivePolicyProtocolError.invalidTrust }
        _ = try uuidBytes(transition.organizationId)
        _ = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(transition.currentKeyFingerprint, expectedByteCount: 32)
        _ = try DeviceAuthenticationProtocolV1.validateP256PublicKey(transition.nextPolicyRootPublicKey)
        _ = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(transition.nextKeyFingerprint, expectedByteCount: 32)
        guard try keyFingerprint(transition.nextPolicyRootPublicKey) == transition.nextKeyFingerprint else {
            throw EffectivePolicyProtocolError.invalidTrust
        }
        _ = try DeviceAuthenticationProtocolV1.validateP1363Signature(transition.rootSignature)
        _ = try DeviceAuthenticationProtocolV1.validateP1363Signature(transition.newKeyProof)
    }

    private static func evaluate(_ rules: EffectivePolicyRulesV1, present: [String], requested: [String]) -> (prohibited: [String], missing: [String], denied: [String]) {
        let presentSet = Set(present)
        let prohibited = sortedUnique(present.filter { rules.prohibited.contains($0) })
        let missing = sortedUnique(rules.required.filter { !presentSet.contains($0) })
        let denied = sortedUnique(requested.filter { identity in
            !isIdentity(identity) || rules.prohibited.contains(identity) || (rules.admission == .allowlist && !rules.allowed.contains(identity))
        })
        return (prohibited, missing, denied)
    }

    private static func canonicalRules(_ rules: EffectivePolicyRulesV1) -> String {
        "{\"admission\":\"\(rules.admission.rawValue)\",\"allowed\":\(jsonArray(rules.allowed)),\"prohibited\":\(jsonArray(rules.prohibited)),\"required\":\(jsonArray(rules.required))}"
    }

    private static func jsonArray(_ values: [String]) -> String { "[\(values.map { "\"\($0)\"" }.joined(separator: ","))]" }

    private static func verify(publicKey: String, signature: String, signedBytes: Data) throws -> Bool {
        let key = try P256.Signing.PublicKey(x963Representation: DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey))
        let p1363 = try P256.Signing.ECDSASignature(rawRepresentation: DeviceAuthenticationProtocolV1.validateP1363Signature(signature))
        return key.isValidSignature(p1363, for: signedBytes)
    }

    private static func framed(_ frames: [Data]) throws -> Data {
        var output = Data()
        for frame in frames {
            guard frame.count <= Int(UInt16.max) else { throw EffectivePolicyProtocolError.invalidEnvelope }
            output.append(UInt8(frame.count >> 8)); output.append(UInt8(frame.count & 0xFF)); output.append(frame)
        }
        return output
    }

    private static func unsigned64(_ value: UInt64) -> Data { Data(stride(from: 56, through: 0, by: -8).map { UInt8((value >> UInt64($0)) & 0xFF) }) }

    private static func uuidBytes(_ value: String) throws -> Data {
        let bytes = Array(value.utf8)
        guard bytes.count == 36, [8, 13, 18, 23].allSatisfy({ bytes[$0] == 0x2D }),
              bytes.enumerated().allSatisfy({ [8, 13, 18, 23].contains($0.offset) || ($0.element >= 0x30 && $0.element <= 0x39) || ($0.element >= 0x61 && $0.element <= 0x66) })
        else { throw EffectivePolicyProtocolError.invalidEnvelope }
        let hexadecimal = bytes.enumerated().compactMap { index, byte in
            [8, 13, 18, 23].contains(index) ? nil : byte
        }
        var output = Data()
        output.reserveCapacity(16)
        for offset in stride(from: 0, to: hexadecimal.count, by: 2) {
            let high = hexadecimal[offset]
            let low = hexadecimal[offset + 1]
            let highValue = high <= 0x39 ? high - 0x30 : high - 0x61 + 10
            let lowValue = low <= 0x39 ? low - 0x30 : low - 0x61 + 10
            output.append(highValue << 4 | lowValue)
        }
        return output
    }

    private static func originBytes(_ value: String) throws -> Data {
        guard value.hasPrefix("https://"), value.utf8.count > 8, value.utf8.count <= 253 else {
            throw EffectivePolicyProtocolError.invalidTrust
        }
        let authority = String(value.dropFirst("https://".count))
        let components = authority.split(separator: ":", omittingEmptySubsequences: false)
        guard components.count == 1 || components.count == 2, let host = components.first, !host.isEmpty else {
            throw EffectivePolicyProtocolError.invalidTrust
        }
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.allSatisfy(isCanonicalHostLabel) else { throw EffectivePolicyProtocolError.invalidTrust }
        if components.count == 2 {
            guard let port = components.last, !port.isEmpty, port.utf8.count <= 5,
                  port.utf8.first != 0x30, port.utf8.allSatisfy({ $0 >= 0x30 && $0 <= 0x39 }),
                  let number = UInt16(port), number != 443
            else { throw EffectivePolicyProtocolError.invalidTrust }
        }
        return Data(value.utf8)
    }

    private static func isCanonicalHostLabel(_ label: Substring) -> Bool {
        let bytes = label.utf8
        guard (1...63).contains(bytes.count), let first = bytes.first, let last = bytes.last,
              isLowerAlphanumeric(first), isLowerAlphanumeric(last)
        else { return false }
        return bytes.allSatisfy { isLowerAlphanumeric($0) || $0 == 0x2D }
    }

    private static func isLowerAlphanumeric(_ byte: UInt8) -> Bool {
        (0x61...0x7A).contains(byte) || (0x30...0x39).contains(byte)
    }

    private static func isIdentity(_ value: String) -> Bool {
        let parts = value.split(separator: "/", omittingEmptySubsequences: false)
        guard parts.count == 3 else { return false }
        let owner = parts[0].utf8
        let repository = parts[1].utf8
        let token = parts[2].utf8
        func startsAlphanumeric(_ first: UInt8?) -> Bool { guard let first else { return false }; return (0x61...0x7A).contains(first) || (0x30...0x39).contains(first) }
        guard (1...39).contains(owner.count), (1...99).contains(repository.count), (1...128).contains(token.count), startsAlphanumeric(owner.first), startsAlphanumeric(repository.first), startsAlphanumeric(token.first) else { return false }
        return owner.allSatisfy { ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2D }
            && repository.allSatisfy { ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2D }
            && token.allSatisfy { ($0 >= 0x61 && $0 <= 0x7A) || ($0 >= 0x30 && $0 <= 0x39) || [0x2B, 0x40, 0x2E, 0x5F, 0x2D].contains($0) }
    }

    private static func sortedUnique(_ values: [String]) -> [String] { Array(Set(values)).sorted { Array($0.utf8).lexicographicallyPrecedes(Array($1.utf8)) } }

    private static func decodeRules(_ value: Any?) throws -> EffectivePolicyRulesV1 {
        guard let object = value as? [String: Any], Set(object.keys) == ["admission", "allowed", "required", "prohibited"], let admission = PolicyAdmissionV1(rawValue: try string(object["admission"])) else { throw invalidPolicy() }
        return EffectivePolicyRulesV1(admission: admission, allowed: try strings(object["allowed"]), required: try strings(object["required"]), prohibited: try strings(object["prohibited"]))
    }

    private static func strings(_ value: Any?) throws -> [String] { guard let values = value as? [Any] else { throw invalidPolicy() }; return try values.map(string) }
    private static func string(_ value: Any?) throws -> String { guard let value = value as? String, !value.isEmpty else { throw invalidPolicy() }; return value }
    private static func uint8(_ value: Any?) throws -> UInt8 { let value = try uint64(value); guard value <= UInt64(UInt8.max) else { throw invalidPolicy() }; return UInt8(value) }
    private static func uint64(_ value: Any?) throws -> UInt64 {
        guard let number = value as? NSNumber, String(cString: number.objCType) != "c", number.doubleValue.rounded() == number.doubleValue,
              number.doubleValue >= 0, number.doubleValue <= Double(maximumSafeInteger)
        else { throw invalidPolicy() }
        return number.uint64Value
    }
    private static func objectValue(_ object: [String: Any], _ key: String) throws -> Any { guard let value = object[key] else { throw invalidPolicy() }; return value }
    private static func rootObject(_ data: Data, keys: [String]) throws -> [String: Any] {
        guard let object = try jsonObject(data) as? [String: Any], Set(object.keys) == Set(keys) else { throw invalidPolicy() }
        return object
    }
    private static func signatureList(_ value: Any?) throws -> [EffectivePolicySignatureV1] {
        guard let values = value as? [Any], !values.isEmpty else { throw invalidPolicy() }
        return try values.map { value in
            guard let object = value as? [String: Any], Set(object.keys) == ["epoch", "signature"] else { throw invalidPolicy() }
            return EffectivePolicySignatureV1(epoch: try uint64(object["epoch"]), signature: try string(object["signature"]))
        }
    }
    private static func jsonObject(_ data: Data) throws -> Any { do { return try JSONSerialization.jsonObject(with: data) } catch { throw EffectivePolicyProtocolError.invalidJSON } }
    private static func invalidPolicy() -> EffectivePolicyProtocolError { .invalidPolicy }

    private static func preflight(_ data: Data) throws {
        guard data.count <= maximumBytes else { throw EffectivePolicyProtocolError.limitExceeded }
        guard !data.starts(with: [0xEF, 0xBB, 0xBF]), String(data: data, encoding: .utf8) != nil else { throw EffectivePolicyProtocolError.invalidJSON }
        var parser = PolicyJSONPreflight(bytes: Array(data)); try parser.document()
    }
}

private struct PolicyJSONPreflight {
    let bytes: [UInt8]; var position = 0; var nodes = 0
    mutating func document() throws { whitespace(); try value(depth: 0); whitespace(); guard position == bytes.count else { throw EffectivePolicyProtocolError.invalidJSON } }
    mutating func value(depth: Int) throws {
        nodes += 1; guard nodes <= 4_096, let byte = current else { throw nodes > 4_096 ? EffectivePolicyProtocolError.limitExceeded : .invalidJSON }
        switch byte {
        case 0x7B: try object(depth: depth + 1)
        case 0x5B: try array(depth: depth + 1)
        case 0x22: _ = try string()
        case 0x74: try literal([0x74, 0x72, 0x75, 0x65])
        case 0x66: try literal([0x66, 0x61, 0x6C, 0x73, 0x65])
        case 0x6E: try literal([0x6E, 0x75, 0x6C, 0x6C])
        case 0x2D, 0x30...0x39: try number()
        default: throw EffectivePolicyProtocolError.invalidJSON
        }
    }
    mutating func object(depth: Int) throws { guard depth <= 8 else { throw EffectivePolicyProtocolError.limitExceeded }; position += 1; whitespace(); if take(0x7D) { return }; var keys = Set<Data>(); while true { let key = try string(); guard keys.insert(key).inserted else { throw EffectivePolicyProtocolError.duplicateKey }; whitespace(); guard take(0x3A) else { throw EffectivePolicyProtocolError.invalidJSON }; whitespace(); try value(depth: depth); whitespace(); if take(0x7D) { return }; guard take(0x2C) else { throw EffectivePolicyProtocolError.invalidJSON }; whitespace() } }
    mutating func array(depth: Int) throws { guard depth <= 8 else { throw EffectivePolicyProtocolError.limitExceeded }; position += 1; whitespace(); if take(0x5D) { return }; while true { try value(depth: depth); whitespace(); if take(0x5D) { return }; guard take(0x2C) else { throw EffectivePolicyProtocolError.invalidJSON }; whitespace() } }
    mutating func string() throws -> Data { guard take(0x22) else { throw EffectivePolicyProtocolError.invalidJSON }; var result = Data(); while let byte = current { position += 1; switch byte { case 0x22: return result; case 0x00...0x1F: throw EffectivePolicyProtocolError.invalidJSON; case 0x5C: guard let escaped = current else { throw EffectivePolicyProtocolError.invalidJSON }; position += 1; switch escaped { case 0x22, 0x2F, 0x5C: result.append(escaped); case 0x62: result.append(0x08); case 0x66: result.append(0x0C); case 0x6E: result.append(0x0A); case 0x72: result.append(0x0D); case 0x74: result.append(0x09); case 0x75: try unicode(into: &result); default: throw EffectivePolicyProtocolError.invalidJSON }; default: result.append(byte) } }; throw EffectivePolicyProtocolError.invalidJSON }
    mutating func unicode(into result: inout Data) throws { let first = try hex(); let scalar: UInt32; if (0xD800...0xDBFF).contains(first) { guard take(0x5C), take(0x75) else { throw EffectivePolicyProtocolError.invalidJSON }; let second = try hex(); guard (0xDC00...0xDFFF).contains(second) else { throw EffectivePolicyProtocolError.invalidJSON }; scalar = 0x10000 + ((first - 0xD800) << 10) + second - 0xDC00 } else { guard !(0xDC00...0xDFFF).contains(first), let scalarValue = UnicodeScalar(first) else { throw EffectivePolicyProtocolError.invalidJSON }; scalar = scalarValue.value }; guard let unicode = UnicodeScalar(scalar), !(0xFDD0...0xFDEF).contains(scalar), scalar & 0xFFFF != 0xFFFE, scalar & 0xFFFF != 0xFFFF else { throw EffectivePolicyProtocolError.invalidJSON }; result.append(contentsOf: String(unicode).utf8) }
    mutating func hex() throws -> UInt32 { var result: UInt32 = 0; for _ in 0..<4 { guard let byte = current else { throw EffectivePolicyProtocolError.invalidJSON }; let digit: UInt32; switch byte { case 0x30...0x39: digit = UInt32(byte - 0x30); case 0x41...0x46: digit = UInt32(byte - 0x41 + 10); case 0x61...0x66: digit = UInt32(byte - 0x61 + 10); default: throw EffectivePolicyProtocolError.invalidJSON }; position += 1; result = result << 4 | digit }; return result }
    mutating func number() throws { if take(0x2D), current == nil { throw EffectivePolicyProtocolError.invalidJSON }; if take(0x30) { if let current, (0x30...0x39).contains(current) { throw EffectivePolicyProtocolError.invalidJSON } } else { guard let digit = current, (0x31...0x39).contains(digit) else { throw EffectivePolicyProtocolError.invalidJSON }; position += 1; while let digit = current, (0x30...0x39).contains(digit) { position += 1 } }; if take(0x2E) { guard let digit = current, (0x30...0x39).contains(digit) else { throw EffectivePolicyProtocolError.invalidJSON }; while let digit = current, (0x30...0x39).contains(digit) { position += 1 } }; if current == 0x65 || current == 0x45 { position += 1; _ = take(0x2B) || take(0x2D); guard let digit = current, (0x30...0x39).contains(digit) else { throw EffectivePolicyProtocolError.invalidJSON }; while let digit = current, (0x30...0x39).contains(digit) { position += 1 } } }
    mutating func literal(_ expected: [UInt8]) throws { guard position + expected.count <= bytes.count, Array(bytes[position..<(position + expected.count)]) == expected else { throw EffectivePolicyProtocolError.invalidJSON }; position += expected.count }
    mutating func whitespace() { while let byte = current, [0x20, 0x09, 0x0A, 0x0D].contains(byte) { position += 1 } }
    mutating func take(_ byte: UInt8) -> Bool { guard current == byte else { return false }; position += 1; return true }
    var current: UInt8? { position < bytes.count ? bytes[position] : nil }
}
