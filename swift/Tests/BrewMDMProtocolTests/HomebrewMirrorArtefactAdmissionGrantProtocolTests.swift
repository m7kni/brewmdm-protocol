import Foundation
import XCTest

@testable import BrewMDMProtocol

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class HomebrewMirrorArtefactAdmissionGrantProtocolTests: XCTestCase {
    private var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private func data(_ path: String) throws -> Data {
        try Data(contentsOf: repositoryRoot.appendingPathComponent(path))
    }

    private func json(_ path: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: data(path)) as? [String: Any])
    }

    private func body(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    private func hexString(_ bytes: Data) -> String {
        let digits = Array("0123456789abcdef".utf8)
        var out: [UInt8] = []
        out.reserveCapacity(bytes.count * 2)
        for byte in bytes {
            out.append(digits[Int(byte >> 4)])
            out.append(digits[Int(byte & 0x0F)])
        }
        return String(decoding: out, as: UTF8.self)
    }

    private func splitFrames(_ bytes: Data, count: Int) throws -> [Data] {
        let raw = Array(bytes)
        var offset = 0
        var frames: [Data] = []
        while offset < raw.count {
            XCTAssertLessThan(frames.count, count)
            XCTAssertLessThanOrEqual(offset + 2, raw.count)
            let length = (Int(raw[offset]) << 8) | Int(raw[offset + 1])
            offset += 2
            XCTAssertLessThanOrEqual(offset + length, raw.count)
            frames.append(Data(raw[offset..<(offset + length)]))
            offset += length
        }
        XCTAssertEqual(frames.count, count)
        return frames
    }

    private func pinnedTrust(_ object: [String: Any]) throws -> PolicyPinnedTrustV2 {
        PolicyPinnedTrustV2(
            instanceId: try XCTUnwrap(object["instanceId"] as? String),
            deviceId: try XCTUnwrap(object["deviceId"] as? String),
            policyKeyEpoch: try XCTUnwrap((object["policyKeyEpoch"] as? NSNumber)?.uint64Value),
            policyRootPublicKey: try XCTUnwrap(object["policyRootPublicKey"] as? String),
            policyRootFingerprint: try XCTUnwrap(object["policyRootFingerprint"] as? String)
        )
    }

    func testSharedValidVectorsDecodeFrameAndVerify() throws {
        let valid = try json("vectors/valid/homebrew-mirror-artefact-admission-grant-v1.json")
        XCTAssertEqual(
            try XCTUnwrap(valid["domain"] as? String),
            HomebrewMirrorArtefactAdmissionGrantV1Schema.domain
        )
        let rootPublicKey = try XCTUnwrap(valid["rootPublicKey"] as? String)
        let rootFingerprint = try XCTUnwrap(valid["rootFingerprint"] as? String)
        XCTAssertEqual(try EffectivePolicyProtocolV2.keyFingerprint(rootPublicKey), rootFingerprint)

        let trust = try pinnedTrust(try XCTUnwrap(valid["pinnedTrust"] as? [String: Any]))
        let boundaryTrust = try pinnedTrust(
            try XCTUnwrap(valid["boundaryPinnedTrust"] as? [String: Any])
        )

        let entries: [(String, PolicyPinnedTrustV2)] = [
            ("install", trust),
            ("upgrade", trust),
            ("boundary", boundaryTrust),
        ]

        for (name, entryTrust) in entries {
            let entry = try XCTUnwrap(valid[name] as? [String: Any], name)
            let grantBody = Data(try XCTUnwrap(entry["grantBodyUTF8"] as? String, name).utf8)
            let expectedFrames = try XCTUnwrap(entry["signedFramesHex"] as? [String], name)
            let expectedSignedHex = try XCTUnwrap(entry["signedBytesHex"] as? String, name)
            let expectedDigest = try XCTUnwrap(entry["signedBytesSha256"] as? String, name)

            let grant = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(grantBody)
            XCTAssertTrue(HomebrewMirrorArtefactAdmissionGrantProtocolV1.valid(grant), name)
            let encoded = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.encode(grant)
            XCTAssertEqual(encoded, grantBody, name)

            let signedBytes = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.buildSignedBytes(grant)
            XCTAssertEqual(hexString(signedBytes), expectedSignedHex, name)
            let digest = Data(BrewMDMCryptoSHA256.hash(data: signedBytes))
            XCTAssertEqual(
                DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(digest),
                expectedDigest,
                name
            )
            let frames = try splitFrames(
                signedBytes,
                count: Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.signedFrames)
            )
            XCTAssertEqual(frames.map(hexString), expectedFrames, name)

            // Unsigned grant builds the exact same preimage while valid/encode refuse it.
            var unsigned = grant
            unsigned.signature = ""
            XCTAssertEqual(
                try HomebrewMirrorArtefactAdmissionGrantProtocolV1.buildSignedBytes(unsigned),
                signedBytes,
                name
            )
            XCTAssertFalse(HomebrewMirrorArtefactAdmissionGrantProtocolV1.valid(unsigned), name)
            XCTAssertThrowsError(try HomebrewMirrorArtefactAdmissionGrantProtocolV1.encode(unsigned), name)

            // Protocol signature and offline pinned-trust verification.
            XCTAssertTrue(
                try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                    grant,
                    policyRootPublicKey: rootPublicKey
                ),
                name
            )
            XCTAssertTrue(
                try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                    grant,
                    pinned: entryTrust,
                    nowUnixSeconds: grant.expiresAt - 1
                ),
                name
            )

            // Independent CryptoKit / swift-crypto verification against the fixture preimage.
            let rawKey = try DeviceAuthenticationProtocolV1.validateP256PublicKey(rootPublicKey)
            let rawSig = try DeviceAuthenticationProtocolV1.validateP1363Signature(grant.signature)
            let key = try P256.Signing.PublicKey(x963Representation: rawKey)
            let sig = try P256.Signing.ECDSASignature(rawRepresentation: rawSig)
            XCTAssertTrue(key.isValidSignature(sig, for: signedBytes), name)
        }
    }

    func testGeneratedLimitsAreTheLimitsFileAndBoundsAreApplied() throws {
        let limits = try json("schema/homebrew-mirror-artefact-admission-grant-limits.v1.json")
        let generated: [String: UInt64] = [
            "formatVersion": HomebrewMirrorArtefactAdmissionGrantLimitsV1.formatVersion,
            "protocolVersion": HomebrewMirrorArtefactAdmissionGrantLimitsV1.protocolVersion,
            "ingressBytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.ingressBytes,
            "nestingDepth": HomebrewMirrorArtefactAdmissionGrantLimitsV1.nestingDepth,
            "grantAggregateJsonNodes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.grantAggregateJsonNodes,
            "signedFrames": HomebrewMirrorArtefactAdmissionGrantLimitsV1.signedFrames,
            "frameLengthBytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.frameLengthBytes,
            "maximumSafeInteger": HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumSafeInteger,
            "maximumTimestampSeconds": HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumTimestampSeconds,
            "maximumLifetimeSeconds": HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumLifetimeSeconds,
            "maximumClockSkewSeconds": HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumClockSkewSeconds,
            "uuidBytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.uuidBytes,
            "uuidUTF8Bytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.uuidUTF8Bytes,
            "sha256Bytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.sha256Bytes,
            "sha256Base64URLUTF8Bytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.sha256Base64URLUTF8Bytes,
            "artefactSHA256HexUTF8Bytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.artefactSHA256HexUTF8Bytes,
            "operationUTF8Bytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.operationUTF8Bytes,
            "formulaNameUTF8Bytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.formulaNameUTF8Bytes,
            "bottleTagUTF8Bytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.bottleTagUTF8Bytes,
            "mirrorURLUTF8Bytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.mirrorURLUTF8Bytes,
            "signatureBytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.signatureBytes,
            "p1363SignatureTextBytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.p1363SignatureTextBytes,
            "unsignedIntegerFrameBytes": HomebrewMirrorArtefactAdmissionGrantLimitsV1.unsignedIntegerFrameBytes,
        ]
        XCTAssertEqual(limits.count, generated.count)
        for (key, value) in limits {
            XCTAssertEqual((value as? NSNumber)?.uint64Value, generated[key], key)
        }

        let valid = try json("vectors/valid/homebrew-mirror-artefact-admission-grant-v1.json")
        let install = try XCTUnwrap(valid["install"] as? [String: Any])
        let text = try XCTUnwrap(install["grantBodyUTF8"] as? String)
        let trust = try pinnedTrust(try XCTUnwrap(valid["pinnedTrust"] as? [String: Any]))

        // Ingress bound applied at exact limit and limit + 1.
        let atBound =
            text
            + String(
                repeating: " ",
                count: Int(HomebrewMirrorArtefactAdmissionGrantLimitsV1.ingressBytes) - text.utf8.count
            )
        let grant = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(Data(atBound.utf8))
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(Data((atBound + " ").utf8))
        )

        // Leading UTF-8 BOM and trailing token refused.
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(
                Data([0xEF, 0xBB, 0xBF]) + Data(text.utf8)
            )
        )
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(Data((text + " {}").utf8))
        )

        // Offline clock bounds: half-open expiry and future-issue skew.
        XCTAssertTrue(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: trust,
                nowUnixSeconds: grant.expiresAt - 1
            )
        )
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: trust,
                nowUnixSeconds: grant.expiresAt
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewMirrorArtefactAdmissionGrantProtocolError, .expired)
        }
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: trust,
                nowUnixSeconds: grant.expiresAt + 1
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewMirrorArtefactAdmissionGrantProtocolError, .expired)
        }
        XCTAssertTrue(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: trust,
                nowUnixSeconds: grant.issuedAt
                    - HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumClockSkewSeconds
            )
        )
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: trust,
                nowUnixSeconds: grant.issuedAt
                    - HomebrewMirrorArtefactAdmissionGrantLimitsV1.maximumClockSkewSeconds - 1
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewMirrorArtefactAdmissionGrantProtocolError, .futureIssued)
        }

        // Pinned trust mismatches fail closed.
        var wrongInstance = trust
        wrongInstance.instanceId = "018f3f66-2bd9-7b70-8000-0000000000ff"
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: wrongInstance,
                nowUnixSeconds: grant.issuedAt
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewMirrorArtefactAdmissionGrantProtocolError, .invalidTrust)
        }

        var wrongDevice = trust
        wrongDevice.deviceId = "018f3f66-2bd9-7b70-8000-0000000000fe"
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: wrongDevice,
                nowUnixSeconds: grant.issuedAt
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewMirrorArtefactAdmissionGrantProtocolError, .invalidTrust)
        }

        var wrongEpoch = trust
        wrongEpoch.policyKeyEpoch += 1
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: wrongEpoch,
                nowUnixSeconds: grant.issuedAt
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewMirrorArtefactAdmissionGrantProtocolError, .invalidTrust)
        }

        var wrongFingerprint = trust
        wrongFingerprint.policyRootFingerprint = grant.offerDigest
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: wrongFingerprint,
                nowUnixSeconds: grant.issuedAt
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewMirrorArtefactAdmissionGrantProtocolError, .invalidTrust)
        }

        let otherKey =
            "BJwQv2nTGpeMFQg1DTLCf7xgTB82hpgFfhlYKQ3leExYcA0UzGKGdjIOuzTQatH7nr6gMK4DFsrrE4jzR0gZZVQ"
        var otherTrust = trust
        otherTrust.policyRootPublicKey = otherKey
        otherTrust.policyRootFingerprint = try EffectivePolicyProtocolV2.keyFingerprint(otherKey)
        XCTAssertFalse(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                grant,
                pinned: otherTrust,
                nowUnixSeconds: grant.issuedAt
            )
        )
    }

    func testSharedInvalidAndAll23TamperVectorsAreRefused() throws {
        let valid = try json("vectors/valid/homebrew-mirror-artefact-admission-grant-v1.json")
        let invalid = try json("vectors/invalid/homebrew-mirror-artefact-admission-grant-v1.json")
        let rootPublicKey = try XCTUnwrap(valid["rootPublicKey"] as? String)
        let install = try XCTUnwrap(valid["install"] as? [String: Any])
        let base = try XCTUnwrap(install["grant"] as? [String: Any])
        let validGrant = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(try body(base))
        let originalPreimage = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.buildSignedBytes(
            validGrant
        )

        // Missing each required member.
        for member in try XCTUnwrap(invalid["requiredMembers"] as? [String]) {
            var candidate = base
            candidate.removeValue(forKey: member)
            XCTAssertThrowsError(
                try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(try body(candidate)),
                "missing \(member)"
            )
        }

        // All 56 decode-invalid cases (including lifetime > 900, expiresAt <= issuedAt, pad bits, high-S).
        let decodeCases = try XCTUnwrap(invalid["decodeInvalidCases"] as? [[String: Any]])
        XCTAssertEqual(decodeCases.count, 56)
        var highSSig = ""
        for item in decodeCases {
            let id = try XCTUnwrap(item["id"] as? String)
            let mutation = try XCTUnwrap(item["mutation"] as? [String: Any])
            if id == "high-s-signature" {
                highSSig = try XCTUnwrap(mutation["signature"] as? String)
            }
            var candidate = base
            for (key, value) in mutation { candidate[key] = value }
            XCTAssertThrowsError(
                try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(try body(candidate)),
                id
            )
        }

        // High-S signature must also throw invalidSignature directly on verify.
        var highSGrant = validGrant
        highSGrant.signature = highSSig
        XCTAssertThrowsError(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                highSGrant,
                policyRootPublicKey: rootPublicKey
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewMirrorArtefactAdmissionGrantProtocolError, .invalidSignature)
        }

        // All 6 raw wire fixtures.
        for name in [
            "homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
            "homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
            "homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
            "homebrew-mirror-artefact-admission-grant-escaped-member.raw",
            "homebrew-mirror-artefact-admission-grant-nested-member.raw",
            "homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
        ] {
            XCTAssertThrowsError(
                try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(data("vectors/invalid/\(name)")),
                name
            )
        }

        // All 23 single-frame tampering mutations must decode cleanly and fail verification.
        let tamperCases = try XCTUnwrap(invalid["tamperSignatureCases"] as? [[String: Any]])
        XCTAssertEqual(
            UInt64(tamperCases.count),
            HomebrewMirrorArtefactAdmissionGrantLimitsV1.signedFrames
        )
        for item in tamperCases {
            let id = try XCTUnwrap(item["id"] as? String)
            let frame = try XCTUnwrap((item["frame"] as? NSNumber)?.intValue)
            var candidate = base
            for (key, value) in try XCTUnwrap(item["mutation"] as? [String: Any]) {
                candidate[key] = value
            }
            let decoded = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(try body(candidate))
            if frame >= 3 {
                let mutatedPreimage = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.buildSignedBytes(
                    decoded
                )
                XCTAssertNotEqual(mutatedPreimage, originalPreimage, id)
            }
            XCTAssertFalse(
                try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                    decoded,
                    policyRootPublicKey: rootPublicKey
                ),
                id
            )
        }

        // Cross-domain effective-policy:v2 signature produced by the same key must decode and fail verification.
        var crossDomain = validGrant
        crossDomain.signature = try XCTUnwrap(
            invalid["crossDomainEffectivePolicySignature"] as? String
        )
        let encodedCross = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.encode(crossDomain)
        let decodedCross = try HomebrewMirrorArtefactAdmissionGrantProtocolV1.decode(encodedCross)
        XCTAssertFalse(
            try HomebrewMirrorArtefactAdmissionGrantProtocolV1.verify(
                decodedCross,
                policyRootPublicKey: rootPublicKey
            )
        )
    }
}
