import Foundation

#if canImport(CryptoKit)
import CryptoKit

typealias BrewMDMCryptoSHA256 = CryptoKit.SHA256
#else
import Crypto

typealias BrewMDMCryptoSHA256 = Crypto.SHA256
#endif

enum P256Verification {
    // Some callers validate the frame or signature only after the key has been parsed.
    static func verify(
        publicKey: Data, signature: @autoclosure () throws -> Data,
        signedBytes: @autoclosure () throws -> Data
    ) throws -> Bool {
        try verify(
            publicKey: publicKey,
            parsedSignature: P256.Signing.ECDSASignature(rawRepresentation: signature()),
            signedBytes: signedBytes())
    }

    static func verify(
        publicKey: Data, parsedSignature: @autoclosure () throws -> P256.Signing.ECDSASignature,
        signedBytes: @autoclosure () throws -> Data
    ) throws -> Bool {
        let key = try P256.Signing.PublicKey(x963Representation: publicKey)
        return key.isValidSignature(try parsedSignature(), for: try signedBytes())
    }
}
