import BrewMDMProtocol
import Foundation
import XCTest

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class ReaderCapabilitiesV2Tests: XCTestCase {
    typealias V = CodecV4Vectors
    private func fixture() throws -> ([String: Any], [[String: Any]]) {
        let corpus = try V.corpus("reader-capability-candidate-v2", "valid")
        return (corpus, try V.cases(corpus))
    }
    private func envelope(_ c: [String: Any]) throws -> DeviceAuthenticationSignedEnvelopeV2 {
        let o = try XCTUnwrap(c["envelope"] as? [String: Any])
        XCTAssertEqual(o["protocolVersion"] as? Int, 2)
        return try DeviceAuthenticationSignedEnvelopeV2(
            instanceId: V.text(o, "instanceId"),
            proofKind: XCTUnwrap(DeviceAuthenticationProofKindV2(rawValue: V.text(o, "proofKind"))),
            challenge: V.text(o, "challenge"), challengeId: V.text(o, "challengeId"),
            deviceId: V.text(o, "deviceId"),
            keyId: V.text(o, "keyId"), method: V.text(o, "method"),
            registeredRoute: V.text(o, "registeredRoute"),
            issuedAt: XCTUnwrap(o["issuedAt"] as? UInt64),
            expiresAt: XCTUnwrap(o["expiresAt"] as? UInt64), bodyDigest: V.text(o, "bodyDigest"))
    }
    func testAllSharedSignedCandidates() throws {
        let (corpus, cases) = try fixture()
        XCTAssertEqual(cases.count, 5)
        for c in cases {
            let id = try V.text(c, "id")
            let raw = try V.data(c, "rawJson")
            let value: ReaderCapabilityCandidateV2
            do { value = try ReaderCapabilitiesProtocolV2.decode(raw) } catch {
                XCTFail("genuine tagged candidate refused: \(id): \(error)")
                continue
            }
            let expected = try JSONDecoder().decode(
                ReaderCapabilityCandidateV2.self, from: V.encoded(XCTUnwrap(c["candidate"])))
            XCTAssertEqual(value, expected, id)
            let digest = try ReaderCapabilitiesProtocolV2.bodyDigest(raw)
            XCTAssertEqual(digest, try V.text(c, "bodyDigest"), id)
            XCTAssertEqual(digest, V.hash(raw), id)
            let set = value.readerCapabilities ?? []
            let setDigest = try ReaderCapabilitiesProtocolV2.digest(set)
            XCTAssertEqual(setDigest, try V.text(c, "setDigest"), id)
            var independent = Data()
            for part in ["brewmdm.reader-capabilities/v1"] + set {
                independent.append(UInt8(part.utf8.count >> 8))
                independent.append(UInt8(part.utf8.count & 255))
                independent.append(contentsOf: part.utf8)
            }
            XCTAssertEqual(independent, try V.hex(V.text(c, "setPreimageHex")), id)
            XCTAssertEqual(
                SHA256.hash(data: independent).map { String(format: "%02x", $0) }.joined(), setDigest, id)
            XCTAssertEqual(
                try ReaderCapabilitiesProtocolV2.decode(ReaderCapabilitiesProtocolV2.encode(value)), value,
                id)
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV1.decode(raw), id)
            let proof = try envelope(c)
            let signed = try DeviceAuthenticationProtocolV2.buildSignedBytes(proof)
            XCTAssertEqual(signed, try V.hex(V.text(c, "signedBytesHex")), id)
            let frames = try XCTUnwrap(c["signatureFrames"] as? [String])
            XCTAssertEqual(frames.count, Int(DeviceAuthenticationV2Limits.signedFrames))
            XCTAssertEqual(frames[1], "02")
            try V.checkFrames(signed, expected: frames)
            XCTAssertEqual(proof.bodyDigest, digest)
            XCTAssertEqual(proof.deviceId, value.deviceId)
            XCTAssertEqual(proof.keyId, value.keyId)
            let signature = try V.text(c, "signature")
            let key = try V.text(corpus, "publicKey")
            XCTAssertTrue(
                try DeviceAuthenticationProtocolV2.verifySignature(
                    publicKey: key, signature: signature, envelope: proof), id)
            XCTAssertTrue(try V.verify(signed, signature: signature, key: key), id)
        }
    }
    func testEverySharedRefusalAndExactBodyProofSubstitution() throws {
        let (valid, sources) = try fixture()
        let cases = try V.cases(V.corpus("reader-capability-candidate-v2", "invalid"))
        XCTAssertEqual(cases.count, 23)
        for c in cases {
            let id = try V.text(c, "id")
            let operation = try V.text(c, "operation")
            let raw = try V.raw(
                c, valid: sources, registry: "schema/device-authentication-limits.v2.json",
                bound: "authenticationIngressBytes")
            switch operation {
            case "decode":
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.decode(raw), id)
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.bodyDigest(raw), id)
            case "verify", "locked-digest":
                let sourceId = try V.text(c, "lockedSourceId")
                let locked = try XCTUnwrap(sources.first { $0["id"] as? String == sourceId })
                let proof = try envelope(c)
                XCTAssertEqual(proof.bodyDigest, V.hash(raw), id)
                XCTAssertNotEqual(proof.bodyDigest, try V.text(locked, "bodyDigest"), id)
                let rawObject = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
                if rawObject["schemaId"] == nil {
                    XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.decode(raw), id)
                    XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.bodyDigest(raw), id)
                } else {
                    XCTAssertEqual(try ReaderCapabilitiesProtocolV2.bodyDigest(raw), proof.bodyDigest, id)
                }
                let signed = try DeviceAuthenticationProtocolV2.buildSignedBytes(proof)
                XCTAssertEqual(signed, try V.hex(V.text(c, "signedBytesHex")), id)
                var frames = try XCTUnwrap(locked["signatureFrames"] as? [String])
                frames[frames.count - 1] = Data(SHA256.hash(data: raw)).map { String(format: "%02x", $0) }
                    .joined()
                try V.checkFrames(signed, expected: frames)
                var expectedProof = try envelope(locked)
                expectedProof.bodyDigest = proof.bodyDigest
                XCTAssertEqual(proof, expectedProof, "only exact body digest changes: \(id)")
                let key = try V.text(valid, "publicKey")
                let signature = try V.text(c, "signature")
                let verified = try DeviceAuthenticationProtocolV2.verifySignature(
                    publicKey: key, signature: signature, envelope: proof)
                XCTAssertEqual(verified, operation == "locked-digest", id)
                XCTAssertEqual(
                    try V.verify(signed, signature: signature, key: key), operation == "locked-digest", id)
                // The data verifier cannot grant a pending session: even a genuinely signed
                // alternative has to fail the retained challenge's exact-original digest.
                XCTAssertFalse(verified && proof.bodyDigest == locked["bodyDigest"] as? String, id)
            default: XCTFail("unknown candidate descriptor operation: \(operation)")
            }
        }
    }
    func testProducerEmptyOmissionLegacyDigestAndRegistryIngress() throws {
        let (_, cases) = try fixture()
        let c = try XCTUnwrap(cases.first)
        var value = try JSONDecoder().decode(
            ReaderCapabilityCandidateV2.self, from: V.data(c, "rawJson"))
        for set: [String]? in [nil, []] {
            value.readerCapabilities = set
            let raw = try ReaderCapabilitiesProtocolV2.encode(value)
            XCTAssertFalse(String(decoding: raw, as: UTF8.self).contains("readerCapabilities"))
            XCTAssertNil(try ReaderCapabilitiesProtocolV2.decode(raw).readerCapabilities)
        }
        for set in [[], [ReaderCapabilitiesProtocolV1.upgradeSafetyReader]] {
            XCTAssertEqual(
                try ReaderCapabilitiesProtocolV2.digest(set), try ReaderCapabilitiesProtocolV1.digest(set))
        }
        XCTAssertThrowsError(
            try ReaderCapabilitiesProtocolV1.digest([versionCeilingsEnforcementCapabilityV1]))
        for set in [
            [versionCeilingsEnforcementCapabilityV1, ReaderCapabilitiesProtocolV1.upgradeSafetyReader],
            [versionCeilingsEnforcementCapabilityV1, versionCeilingsEnforcementCapabilityV1], ["unknown"],
            ["version-ceilings-enforcement/v1\u{301}"],
        ] {
            value.readerCapabilities = set
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.encode(value))
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.digest(set))
        }
        value.readerCapabilities = nil
        value.schemaId = ""
        XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.encode(value))
        let bound = try XCTUnwrap(
            V.json("schema/device-authentication-limits.v2.json")["authenticationIngressBytes"] as? Int)
        let raw = try V.data(cases[3], "rawJson")
        for n in [bound, bound + 1] {
            let padded = raw + Data(repeating: 32, count: n - raw.count)
            if n == bound {
                XCTAssertNoThrow(try ReaderCapabilitiesProtocolV2.decode(padded))
                XCTAssertEqual(try ReaderCapabilitiesProtocolV2.bodyDigest(padded), V.hash(padded))
            } else {
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.decode(padded))
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.bodyDigest(padded))
            }
        }
        XCTAssertEqual(cases[3]["setDigest"] as? String, cases[4]["setDigest"] as? String)
        XCTAssertNotEqual(
            try ReaderCapabilitiesProtocolV2.bodyDigest(V.data(cases[3], "rawJson")),
            try ReaderCapabilitiesProtocolV2.bodyDigest(V.data(cases[4], "rawJson")))
    }

    func testManagedTapTrustReaderCandidateSharedVectors() throws {
        let cases = try V.cases(V.json("vectors/reader-capability-candidate-v3.json"))
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            let id = try V.text(c, "id")
            let raw = try V.data(c, "rawJson")
            let version = try XCTUnwrap(c["readerVersion"] as? Int)
            let expected = c["capabilities"] as? [String] ?? []
            if version == 1 {
                XCTAssertEqual(
                    try ReaderCapabilitiesProtocolV1.decode(raw).readerCapabilities, expected, id)
            } else {
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV1.decode(raw), id)
            }
            if version == 2 {
                XCTAssertEqual(
                    try ReaderCapabilitiesProtocolV2.decode(raw).readerCapabilities, expected, id)
            } else {
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.decode(raw), id)
            }
            guard version == 3 else {
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV3.decode(raw), id)
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV3.bodyDigest(raw), id)
                continue
            }
            let decoded = try ReaderCapabilitiesProtocolV3.decode(raw)
            XCTAssertEqual(decoded.readerCapabilities ?? [], expected, id)
            XCTAssertEqual(
                try ReaderCapabilitiesProtocolV3.decode(ReaderCapabilitiesProtocolV3.encode(decoded)),
                decoded,
                id)
            let digest = try ReaderCapabilitiesProtocolV3.bodyDigest(raw)
            XCTAssertEqual(digest, V.hash(raw), id)
            var framed = Data()
            for field in ["brewmdm.reader-capabilities/v1"] + expected {
                framed.append(UInt8(field.utf8.count >> 8))
                framed.append(UInt8(field.utf8.count & 255))
                framed.append(contentsOf: field.utf8)
            }
            XCTAssertEqual(
                try ReaderCapabilitiesProtocolV3.digest(expected),
                SHA256.hash(data: framed).map { String(format: "%02x", $0) }.joined(), id)
            guard id == "tap-trust-only" else { continue }
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.digest(expected))
            let limits = try V.json("schema/device-authentication-limits.v2.json")
            let limit = try XCTUnwrap(limits["authenticationIngressBytes"] as? Int)
            let maxCount = try XCTUnwrap(limits["maximumReaderCapabilities"] as? Int)
            let exact = raw + Data(repeating: 32, count: limit - raw.count)
            XCTAssertEqual(try ReaderCapabilitiesProtocolV3.decode(exact), decoded)
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV3.bodyDigest(exact + Data([32])))
            var overCount = decoded
            let repeated = try XCTUnwrap(expected.first)
            overCount.readerCapabilities = Array(repeating: repeated, count: maxCount + 1)
            XCTAssertThrowsError(
                try ReaderCapabilitiesProtocolV3.digest(overCount.readerCapabilities ?? []))
            XCTAssertThrowsError(
                try ReaderCapabilitiesProtocolV3.bodyDigest(JSONEncoder().encode(overCount)))
            let (old, oldCases) = try fixture()
            let control = try XCTUnwrap(oldCases.first)
            let key = try V.text(old, "publicKey")
            let signature = try V.text(control, "signature")
            var proof = try envelope(control)
            XCTAssertTrue(
                try DeviceAuthenticationProtocolV2.verifySignature(
                    publicKey: key, signature: signature, envelope: proof))
            proof.bodyDigest = digest
            XCTAssertFalse(
                try DeviceAuthenticationProtocolV2.verifySignature(
                    publicKey: key, signature: signature, envelope: proof))
        }
    }

    func testManagedScriptsReaderCandidateSharedVectors() throws {
        let cases = try V.cases(V.json("vectors/reader-capability-candidate-v4.json"))
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            let id = try V.text(c, "id")
            let raw = try V.data(c, "rawJson")
            let version = try XCTUnwrap(c["readerVersion"] as? Int)
            let expected = c["capabilities"] as? [String] ?? []
            if version == 1 {
                XCTAssertEqual(
                    try ReaderCapabilitiesProtocolV1.decode(raw).readerCapabilities, expected, id)
            } else {
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV1.decode(raw), id)
            }
            if version == 2 {
                XCTAssertEqual(
                    try ReaderCapabilitiesProtocolV2.decode(raw).readerCapabilities, expected, id)
            } else {
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.decode(raw), id)
            }
            if version == 3 {
                XCTAssertEqual(
                    try ReaderCapabilitiesProtocolV3.decode(raw).readerCapabilities, expected, id)
            } else {
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV3.decode(raw), id)
            }
            guard version == 4 else {
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV4.decode(raw), id)
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV4.bodyDigest(raw), id)
                continue
            }
            let decoded = try ReaderCapabilitiesProtocolV4.decode(raw)
            XCTAssertEqual(decoded.readerCapabilities ?? [], expected, id)
            XCTAssertEqual(
                try ReaderCapabilitiesProtocolV4.decode(ReaderCapabilitiesProtocolV4.encode(decoded)),
                decoded,
                id)
            let digest = try ReaderCapabilitiesProtocolV4.bodyDigest(raw)
            XCTAssertEqual(digest, V.hash(raw), id)
            var framed = Data()
            for field in ["brewmdm.reader-capabilities/v1"] + expected {
                framed.append(UInt8(field.utf8.count >> 8))
                framed.append(UInt8(field.utf8.count & 255))
                framed.append(contentsOf: field.utf8)
            }
            XCTAssertEqual(
                try ReaderCapabilitiesProtocolV4.digest(expected),
                SHA256.hash(data: framed).map { String(format: "%02x", $0) }.joined(), id)
            guard id == "scripts-only" else { continue }
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.digest(expected))
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV3.digest(expected))
            for schemaId in [readerCapabilityCandidateSchemaIdV2, readerCapabilityCandidateSchemaIdV3] {
                let earlier = ReaderCapabilityCandidateV2(
                    schemaId: schemaId, deviceId: decoded.deviceId, keyId: decoded.keyId,
                    readerCapabilities: expected)
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.encode(earlier), schemaId)
                XCTAssertThrowsError(
                    try ReaderCapabilitiesProtocolV3.encode(
                        ReaderCapabilityCandidateV3(
                            schemaId: schemaId, deviceId: decoded.deviceId, keyId: decoded.keyId,
                            readerCapabilities: expected)),
                    schemaId)
            }
            let limits = try V.json("schema/device-authentication-limits.v2.json")
            let limit = try XCTUnwrap(limits["authenticationIngressBytes"] as? Int)
            let maxCount = try XCTUnwrap(limits["maximumReaderCapabilities"] as? Int)
            let exact = raw + Data(repeating: 32, count: limit - raw.count)
            XCTAssertEqual(try ReaderCapabilitiesProtocolV4.decode(exact), decoded)
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV4.bodyDigest(exact + Data([32])))
            var overCount = decoded
            let repeated = try XCTUnwrap(expected.first)
            overCount.readerCapabilities = Array(repeating: repeated, count: maxCount + 1)
            XCTAssertThrowsError(
                try ReaderCapabilitiesProtocolV4.digest(overCount.readerCapabilities ?? []))
            XCTAssertThrowsError(
                try ReaderCapabilitiesProtocolV4.bodyDigest(JSONEncoder().encode(overCount)))
            let (old, oldCases) = try fixture()
            let control = try XCTUnwrap(oldCases.first)
            let key = try V.text(old, "publicKey")
            let signature = try V.text(control, "signature")
            var proof = try envelope(control)
            XCTAssertTrue(
                try DeviceAuthenticationProtocolV2.verifySignature(
                    publicKey: key, signature: signature, envelope: proof))
            proof.bodyDigest = digest
            XCTAssertFalse(
                try DeviceAuthenticationProtocolV2.verifySignature(
                    publicKey: key, signature: signature, envelope: proof))
        }
    }

    func testVersionLockReaderCandidateSharedVectors() throws {
        let corpus = try V.json("vectors/reader-capability-candidate-v5.json")
        let cases = try V.cases(corpus)
        XCTAssertFalse(cases.isEmpty)
        let earlier: [(Data) throws -> Void] = [
            { _ = try ReaderCapabilitiesProtocolV1.decode($0) },
            { _ = try ReaderCapabilitiesProtocolV2.decode($0) },
            { _ = try ReaderCapabilitiesProtocolV3.decode($0) },
            { _ = try ReaderCapabilitiesProtocolV4.decode($0) },
        ]
        let earlierDigests = [
            ReaderCapabilitiesProtocolV1.digest, ReaderCapabilitiesProtocolV2.digest,
            ReaderCapabilitiesProtocolV3.digest, ReaderCapabilitiesProtocolV4.digest,
        ]
        for c in cases {
            let id = try V.text(c, "id")
            let raw = try V.data(c, "rawJson")
            let version = try XCTUnwrap(c["readerVersion"] as? Int)
            for (index, decode) in earlier.enumerated() {
                if version == index + 1 {
                    XCTAssertNoThrow(try decode(raw), id)
                } else {
                    XCTAssertThrowsError(try decode(raw), id)
                }
            }
            if version != 0 {
                let values = try XCTUnwrap(c["capabilities"] as? [String])
                XCTAssertEqual(try ReaderCapabilitiesProtocolV5.digest(values), try V.text(c, "setDigest"), id)
                if version < 5 {
                    XCTAssertEqual(try ReaderCapabilitiesProtocolV5.digest(values), try earlierDigests[version - 1](values), id)
                }
            }
            guard version == 5 else {
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV5.decode(raw), id)
                XCTAssertThrowsError(try ReaderCapabilitiesProtocolV5.bodyDigest(raw), id)
                continue
            }
            var decoded = try ReaderCapabilitiesProtocolV5.decode(raw)
            XCTAssertEqual(decoded.readerCapabilities, try XCTUnwrap(c["capabilities"] as? [String]), id)
            let encoded = try ReaderCapabilitiesProtocolV5.encode(decoded)
            XCTAssertEqual(try ReaderCapabilitiesProtocolV5.decode(encoded), decoded, id)
            let digest = try ReaderCapabilitiesProtocolV5.bodyDigest(raw)
            XCTAssertEqual(digest, try V.text(c, "bodyDigest"), id)
            guard id == "lock-only" else { continue }
            let proof = try envelope(corpus)
            XCTAssertEqual(proof.bodyDigest, digest)
            XCTAssertEqual(proof.deviceId, decoded.deviceId)
            XCTAssertEqual(proof.keyId, decoded.keyId)
            XCTAssertEqual(
                try DeviceAuthenticationProtocolV2.buildSignedBytes(proof),
                try V.hex(V.text(corpus, "signedBytesHex")))
            XCTAssertNotEqual(try ReaderCapabilitiesProtocolV5.bodyDigest(encoded), digest)
            let (oldCorpus, oldCases) = try fixture()
            let old = try XCTUnwrap(oldCases.first)
            let oldKey = try V.text(oldCorpus, "publicKey")
            let oldSignature = try V.text(old, "signature")
            var oldProof = try envelope(old)
            XCTAssertTrue(
                try DeviceAuthenticationProtocolV2.verifySignature(
                    publicKey: oldKey, signature: oldSignature, envelope: oldProof))
            oldProof.bodyDigest = digest
            XCTAssertFalse(
                try DeviceAuthenticationProtocolV2.verifySignature(
                    publicKey: oldKey, signature: oldSignature, envelope: oldProof))
            let limit = Int(DeviceAuthenticationV2Limits.authenticationIngressBytes)
            let exact = raw + Data(repeating: 32, count: limit - raw.count)
            XCTAssertEqual(try ReaderCapabilitiesProtocolV5.decode(exact), decoded)
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV5.bodyDigest(exact + Data([32])))
            for previousDigest in earlierDigests {
                XCTAssertThrowsError(try previousDigest(decoded.readerCapabilities))
            }
            let lock = try XCTUnwrap(decoded.readerCapabilities.first)
            decoded.readerCapabilities = Array(
                repeating: lock, count: Int(DeviceAuthenticationV2Limits.maximumReaderCapabilities) + 1)
            XCTAssertThrowsError(
                try ReaderCapabilitiesProtocolV5.bodyDigest(JSONEncoder().encode(decoded)))
            decoded.readerCapabilities = []
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV5.encode(decoded))
        }
    }
}
