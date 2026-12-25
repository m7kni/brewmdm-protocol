import BrewMDMProtocol
import Foundation
import XCTest

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class EffectivePolicyV3LockPresenceTests: XCTestCase {
    func testSignedLockPresence() throws {
        typealias V = CodecV4Vectors
        let cases = try V.cases(V.json("vectors/effective-policy-v3-lock-presence.json"))
        XCTAssertEqual(cases.count, 2)
        let key = P256.Signing.PrivateKey()
        let publicKey = DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(
            key.publicKey.x963Representation)
        let capabilities: Set<String> = [VersionLockProtocolV1.capability]
        for c in cases {
            let id = try V.text(c, "id")
            var raw = try XCTUnwrap(c["bundle"] as? [String: Any])
            let initial = try VersionLockProtocolV1.decodeEffectivePolicyV3(
                V.encoded(raw), capabilities: capabilities)
            XCTAssertEqual(initial.payload.versionLockAssignment != nil, id == "assigned", id)
            XCTAssertEqual(initial.payload.allowedTaps, [], id)
            XCTAssertEqual(
                try VersionLockProtocolV1.canonicalEffectivePolicyPayloadV3(initial.payload),
                try V.data(c, "canonicalPayload"), id)
            let preimage = try VersionLockProtocolV1.buildEffectivePolicySignedBytesV3(
                initial, capabilities: capabilities)
            XCTAssertEqual(preimage, try V.hex(V.text(c, "signedBytesHex")), id)
            let signature = try DeviceAuthenticationProtocolV1.normalizeP1363Signature(
                DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(
                    key.signature(for: preimage).rawRepresentation))
            raw["signatures"] = [["epoch": initial.signingKeyEpoch, "signature": signature]]
            let encoded = try V.encoded(raw)
            var bundle = try VersionLockProtocolV1.decodeEffectivePolicyV3(encoded, capabilities: capabilities)
            XCTAssertTrue(
                try VersionLockProtocolV1.verifyEffectivePolicyV3(
                    bundle, publicKey: publicKey, capabilities: capabilities), id)
            bundle.effectiveRevision += 1
            if id == "assigned" {
                XCTAssertThrowsError(try VersionLockProtocolV1.decodeEffectivePolicyV3(encoded, capabilities: []))
                XCTAssertThrowsError(
                    try VersionLockProtocolV1.buildEffectivePolicySignedBytesV3(bundle, capabilities: capabilities))
            } else {
                XCTAssertFalse(
                    try VersionLockProtocolV1.verifyEffectivePolicyV3(
                        bundle, publicKey: publicKey, capabilities: capabilities))
                for field in ["versionLockAssignment", "VersionLockAssignment"] {
                    var payload = try XCTUnwrap(raw["payload"] as? [String: Any])
                    payload[field] = NSNull()
                    var malformed = raw
                    malformed["payload"] = payload
                    XCTAssertThrowsError(
                        try VersionLockProtocolV1.decodeEffectivePolicyV3(
                            V.encoded(malformed), capabilities: capabilities), field)
                }
            }
        }
    }
}
