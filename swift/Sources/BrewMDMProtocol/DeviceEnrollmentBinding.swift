import Foundation

/// What a client knows without reading its binding: the server origin in its local configuration,
/// and the platform and custody it was built for.
public struct DeviceEnrollmentBindingContextV5: Equatable, Sendable {
    public let origin: String
    public let platform: String
    public let deviceIdentityCustody: String

    public init(origin: String, platform: String, deviceIdentityCustody: String) {
        self.origin = origin
        self.platform = platform
        self.deviceIdentityCustody = deviceIdentityCustody
    }
}

/// The signed record a device keeps of the server and enrolment it belongs to.
public enum DeviceEnrollmentBindingProtocolV5 {
    /// The first signed frame of a local binding.
    public static let domain = "brewmdm.enrollment-binding"

    private typealias Shared = DeviceEnrollmentCommitmentProtocolV1
    private typealias Limits = DeviceEnrollmentCommitmentV1Limits
    private typealias BindingLimits = DeviceEnrollmentBindingV5Limits

    /// Builds the binding for a completed claim. It refuses a receipt that does not match the held
    /// claim, so no caller can bind an unchecked one. `publicKey` is the device key that signed the
    /// commitment.
    public static func makeBinding(
        origin: String, approvalSource: DeviceEnrollmentApprovalSourceV5, publicKey: String,
        held: DeviceEnrollmentHeldClaimV2, receipt: DeviceEnrollmentReceiptV2
    ) throws -> DeviceEnrollmentBindingV5 {
        do {
            try DeviceEnrollmentReceiptProtocolV2.requireMatch(held: held, receipt: receipt)
            let value = DeviceEnrollmentBindingV5(
                protocolVersion: DeviceEnrollmentBindingV5.currentProtocolVersion, origin: origin,
                instanceId: receipt.instanceId, claimId: receipt.claimId, deviceId: receipt.deviceId,
                keyId: receipt.keyId, deviceKeyFingerprint: try fingerprint(publicKey),
                deviceAuthorityVersion: receipt.deviceAuthorityVersion,
                expectedPolicyKeyEpoch: receipt.expectedPolicyKeyEpoch, platform: receipt.platform,
                deviceIdentityCustody: receipt.deviceIdentityCustody, homebrewPrefix: receipt.homebrewPrefix,
                approvalSource: approvalSource.rawValue
            )
            _ = try buildSignedBytes(value)
            return value
        } catch { throw invalid() }
    }

    /// Returns the bytes the device key signs.
    public static func buildSignedBytes(_ value: DeviceEnrollmentBindingV5) throws -> Data {
        do {
            guard value.protocolVersion == DeviceEnrollmentBindingV5.currentProtocolVersion,
                EffectivePolicyProtocolV2.isCanonicalHTTPSOrigin(value.origin),
                let source = DeviceEnrollmentApprovalSourceV5(rawValue: value.approvalSource),
                same(source.rawValue, value.approvalSource)
            else { throw invalid() }
            try Shared.positive(value.deviceAuthorityVersion)
            if let epoch = value.expectedPolicyKeyEpoch { try Shared.positive(epoch) }
            try DeviceEnrollmentCommitmentProtocolV2.requireEqualCustody(
                claimPlatform: value.platform, claimCustody: value.deviceIdentityCustody,
                triples: [
                    DeviceCustodyTripleV2(
                        platform: value.platform, deviceIdentityCustody: value.deviceIdentityCustody,
                        homebrewPrefix: value.homebrewPrefix
                    )
                ]
            )
            let frames: [Data] = [
                Data(domain.utf8), Data([value.protocolVersion]), Data(value.origin.utf8),
                try Shared.uuid(value.instanceId), try Shared.uuid(value.claimId),
                try Shared.uuid(value.deviceId), try Shared.uuid(value.keyId),
                try Shared.fixed(value.deviceKeyFingerprint, Limits.digestBytes),
                try Shared.integer(value.deviceAuthorityVersion),
                try value.expectedPolicyKeyEpoch.map(Shared.integer) ?? Data(),
                Data(value.platform.utf8), Data(value.deviceIdentityCustody.utf8),
                Data(value.homebrewPrefix.utf8), Data(value.approvalSource.utf8),
            ]
            return try Shared.frame(frames)
        } catch { throw invalid() }
    }

    /// Accepts only the v5 layout. A signer that admits bindings uses it to check the bytes before it
    /// signs them.
    public static func parseSignedBytes(_ data: Data) throws -> DeviceEnrollmentBindingV5 {
        do {
            let frames = try Shared.parseFrames(data, maximumCount: BindingLimits.signedFrames)
            guard frames.count == BindingLimits.signedFrames, frames[0] == Data(domain.utf8),
                frames[1].count == 1, let version = frames[1].first
            else { throw invalid() }
            let value = DeviceEnrollmentBindingV5(
                protocolVersion: version, origin: try Shared.utf8(frames[2]),
                instanceId: try Shared.uuidText(frames[3]), claimId: try Shared.uuidText(frames[4]),
                deviceId: try Shared.uuidText(frames[5]), keyId: try Shared.uuidText(frames[6]),
                deviceKeyFingerprint: try Shared.encodedFixed(frames[7], Limits.digestBytes),
                deviceAuthorityVersion: try Shared.readInteger(frames[8]),
                expectedPolicyKeyEpoch: frames[9].isEmpty ? nil : try Shared.readInteger(frames[9]),
                platform: try Shared.utf8(frames[10]), deviceIdentityCustody: try Shared.utf8(frames[11]),
                homebrewPrefix: try Shared.utf8(frames[12]), approvalSource: try Shared.utf8(frames[13])
            )
            guard try buildSignedBytes(value) == data else { throw invalid() }
            return value
        } catch { throw invalid() }
    }

    /// Returns the stored record: the signed bytes, then the raw signature. It refuses a signature
    /// that `publicKey` does not verify. Normalise a signature to low S first.
    public static func encodeRecord(
        _ value: DeviceEnrollmentBindingV5, publicKey: String, signature: String
    ) throws -> Data {
        do {
            let signed = try buildSignedBytes(value)
            try requireKey(value, publicKey: publicKey, signature: signature, signed: signed)
            return signed + (try Shared.fixed(signature, Limits.signatureBytes))
        } catch { throw invalid() }
    }

    /// Reads a stored record back. `publicKey` must come from the device's key custodian at the time
    /// of the read, and `context` from the client itself. Nothing in the record is usable unless this
    /// returns.
    public static func openRecord(
        _ record: Data, publicKey: String, context: DeviceEnrollmentBindingContextV5
    ) throws -> DeviceEnrollmentBindingV5 {
        do {
            let signatureBytes = Int(Limits.signatureBytes)
            guard record.count <= BindingLimits.recordBytes, record.count > signatureBytes else { throw invalid() }
            let signed = Data(record.dropLast(signatureBytes))
            let signature = try Shared.encodedFixed(Data(record.suffix(signatureBytes)), Limits.signatureBytes)
            let value = try parseSignedBytes(signed)
            try requireKey(value, publicKey: publicKey, signature: signature, signed: signed)
            guard same(value.origin, context.origin), same(value.platform, context.platform),
                same(value.deviceIdentityCustody, context.deviceIdentityCustody)
            else { throw invalid() }
            return value
        } catch { throw invalid() }
    }

    private static func requireKey(
        _ value: DeviceEnrollmentBindingV5, publicKey: String, signature: String, signed: Data
    ) throws {
        guard same(try fingerprint(publicKey), value.deviceKeyFingerprint),
            try Shared.verifyFramedSignature(publicKey: publicKey, signature: signature, preimage: signed)
        else { throw invalid() }
    }

    private static func fingerprint(_ publicKey: String) throws -> String {
        let key = try DeviceAuthenticationProtocolV2.validateP256PublicKey(publicKey)
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(Data(BrewMDMCryptoSHA256.hash(data: key)))
    }

    /// Compares bytes. `String` equality would also accept canonically equivalent text.
    private static func same(_ left: String, _ right: String) -> Bool { left.utf8.elementsEqual(right.utf8) }

    private static func invalid() -> DeviceEnrollmentCommitmentProtocolError { .invalidProtocol }
}
