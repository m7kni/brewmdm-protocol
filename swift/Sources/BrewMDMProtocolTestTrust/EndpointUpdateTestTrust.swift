import BrewMDMProtocol
import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Optional verification entry points for protocol vectors signed by roots marked `test-only`.
/// Production endpoint targets must not link this product.
public enum EndpointUpdateTestTrustV1 {
    public static func verifyManifestTestVector(_ value: EndpointUpdateManifestV1) throws -> Bool {
        let signedBytes = try EndpointUpdateProtocolV1.manifestSignedBytes(value)
        guard
            let root = EndpointUpdateTrustRootsV1.projectReleaseRoots.first(where: {
                $0.id == value.projectTrustRootId && $0.eligibility == "test-only"
            })
        else { return false }
        return try verify(
            signature: value.signature,
            signedBytes: signedBytes,
            publicKey: root.publicKey
        )
    }

    public static func verifyRollbackDirectiveTestVector(_ value: RollbackDirectiveV1) throws -> Bool {
        let signedBytes = try EndpointUpdateProtocolV1.rollbackDirectiveSignedBytes(value)
        guard
            let root = EndpointUpdateTrustRootsV1.rollbackRoots.first(where: {
                $0.id == value.rollbackTrustRootId && $0.eligibility == "test-only"
            })
        else { return false }
        return try verify(
            signature: value.signature,
            signedBytes: signedBytes,
            publicKey: root.publicKey
        )
    }

    private static func verify(signature: String, signedBytes: Data, publicKey: String) throws -> Bool {
        do {
            let keyData = try DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey)
            let key = try P256.Signing.PublicKey(x963Representation: keyData)
            let signatureData = try DeviceAuthenticationProtocolV1.validateP1363Signature(signature)
            let p1363 = try P256.Signing.ECDSASignature(rawRepresentation: signatureData)
            return key.isValidSignature(p1363, for: signedBytes)
        } catch {
            throw EndpointUpdateProtocolError.invalidEnvelope
        }
    }
}
