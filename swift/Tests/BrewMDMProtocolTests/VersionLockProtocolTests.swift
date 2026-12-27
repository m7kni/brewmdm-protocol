import Foundation
import Testing

@testable import BrewMDMProtocol

private struct VersionLockVector: Decodable {
    var publicKey: String
    var manifestDigest: String
    var manifest: VersionLockVisibilityManifestV1
    var linuxManifest: VersionLockVisibilityManifestV1
    var linuxManifestDigest: String
    var invalidLinuxManifests: [String]
    var receipt: VersionLockApplicationReceiptV1
    var signedBytesHex: String
    var ampersandGeneratorVersion: String
    var ampersandManifestDigest: String
}
private func versionLockVector() throws -> VersionLockVector {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    return try JSONDecoder().decode(VersionLockVector.self, from: Data(contentsOf: root.appendingPathComponent("vectors/valid/version-lock-visibility-v1.json")))
}
@Suite struct VersionLockProtocolTests {
    @Test func platformDependenciesAndAvailability() throws {
        let vector = try versionLockVector()
        var shuffled = vector.linuxManifest
        for index in shuffled.formulae.indices {
            shuffled.formulae[index].platformDetails?.reverse()
        }
        let bytes = try VersionLockProtocolV1.canonicalManifestBytes(shuffled)
        let decoded = try VersionLockProtocolV1.decodeManifest(bytes)
        #expect(try VersionLockProtocolV1.manifestDigest(decoded) == vector.linuxManifestDigest)
        let formula = try #require(decoded.formulae.first { $0.identity == "homebrew/core/yq" })
        let details = try #require(formula.platformDetails)
        #expect(
            details.filter { $0.os == "linux" } == [
                VersionLockPlatformDetailV1(os: "linux", architecture: "arm64", dependencies: ["homebrew/core/libyaml"]),
                VersionLockPlatformDetailV1(os: "linux", architecture: "x86_64", dependencies: [], unavailableReason: "no bottle for this architecture"),
            ])
        #expect(!vector.invalidLinuxManifests.isEmpty)
        for invalid in vector.invalidLinuxManifests {
            #expect(throws: VersionLockProtocolError.self) { try VersionLockProtocolV1.decodeManifest(Data(invalid.utf8)) }
        }
    }

    @Test func unavailableOnEveryDeclaredPlatform() throws {
        var manifest = try versionLockVector().linuxManifest
        manifest.platforms = [VersionLockPlatformV1(os: "linux", architecture: "arm64")]
        let reason = String(repeating: "x", count: Int(VersionLockVisibilityLimitsV1.reasonUtf8Bytes))
        let detail = VersionLockPlatformDetailV1(os: "linux", architecture: "arm64", dependencies: [], unavailableReason: reason)
        manifest.formulae = [VersionLockFormulaV1(identity: "homebrew/core/yq", version: "4.44.3", revision: 1, dependencies: [], bottles: [], platformDetails: [detail])]
        let bytes = try VersionLockProtocolV1.canonicalManifestBytes(manifest)
        #expect(try VersionLockProtocolV1.decodeManifest(bytes) == manifest)
        manifest.formulae[0].platformDetails?[0].unavailableReason = reason + "x"
        #expect(throws: VersionLockProtocolError.self) { try VersionLockProtocolV1.canonicalManifestBytes(manifest) }
    }

    @Test func sharedManifestAndReceiptVectors() throws {
        let v = try versionLockVector()
        let encoded = try JSONEncoder().encode(v.receipt)
        #expect(try VersionLockProtocolV1.decodeReceipt(encoded) == v.receipt)
        #expect(try VersionLockProtocolV1.manifestDigest(v.manifest) == v.manifestDigest)
        #expect(try VersionLockProtocolV1.buildReceiptSignedBytes(v.receipt) == Data(versionLockHex: v.signedBytesHex))
        #expect(try VersionLockProtocolV1.verifyReceipt(v.receipt, publicKey: v.publicKey))
        var badFingerprint = v.receipt
        badFingerprint.deviceKeyFingerprint = String(badFingerprint.deviceKeyFingerprint.dropLast()) + "5"
        #expect(throws: VersionLockProtocolError.self) { try VersionLockProtocolV1.decodeReceipt(try JSONEncoder().encode(badFingerprint)) }
        var badSignature = v.receipt
        badSignature.signature.value = String(badSignature.signature.value.dropLast()) + "x"
        #expect(throws: VersionLockProtocolError.self) { try VersionLockProtocolV1.decodeReceipt(try JSONEncoder().encode(badSignature)) }
    }
    @Test func signedFieldsAreCovered() throws {
        let v = try versionLockVector()
        var changed = v.receipt
        changed.effectiveRevision += 1
        #expect(try !VersionLockProtocolV1.verifyReceipt(changed, publicKey: v.publicKey))
    }
    @Test func ampersandCanonicalBytesAndASCIIHex() throws {
        let v = try versionLockVector()
        var manifest = v.manifest
        manifest.generatorVersion = v.ampersandGeneratorVersion
        let canonical = try VersionLockProtocolV1.canonicalManifestBytes(manifest)
        #expect(canonical.range(of: Data(" & ".utf8)) != nil)
        #expect(canonical.range(of: Data("\\u0026".utf8)) == nil)
        #expect(try VersionLockProtocolV1.manifestDigest(manifest) == v.ampersandManifestDigest)
        manifest.brewfileSourceDigest = String(repeating: "١", count: Int(VersionLockVisibilityLimitsV1.digestBytes * 2))
        #expect(throws: VersionLockProtocolError.self) { try VersionLockProtocolV1.canonicalManifestBytes(manifest) }
        manifest = v.manifest
        manifest.snapshot.tapCommit = String(repeating: "١", count: Int(VersionLockVisibilityLimitsV1.tapCommitHexCharacters))
        #expect(throws: VersionLockProtocolError.self) { try VersionLockProtocolV1.canonicalManifestBytes(manifest) }
    }
    @Test func effectivePolicyV3InheritsStrictEnvelopeValidation() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let source = try Data(contentsOf: root.appendingPathComponent("vectors/valid/effective-policy-v2.json"))
        let document = try #require(try JSONSerialization.jsonObject(with: source) as? [String: Any])
        var bundle = try #require(document["bundle"] as? [String: Any])
        var payload = try #require(bundle["payload"] as? [String: Any])
        bundle["schemaId"] = "urn:brewmdm:protocol:effective-policy:v3"
        bundle["protocolVersion"] = 3
        payload["schemaRevision"] = "brewmdm.effective-policy/v3"
        payload["versionLockAssignment"] = [
            "schemaId": "urn:brewmdm:protocol:version-lock-assignment:v1", "schemaVersion": 1,
            "semantic": "advisory-desired-state",
            "requiredConsumerCapability": "version-locking-visibility/v1",
            "effectiveRevision": try #require(bundle["effectiveRevision"]),
            "manifestDigest": String(repeating: "a", count: 64), "snapshotId": "snapshot-1",
            "issuedAt": "2026-08-29T21:00:00Z",
        ]
        let payloadData = try JSONSerialization.data(withJSONObject: payload)
        let typedPayload = try JSONDecoder().decode(EffectivePolicyPayloadV3.self, from: payloadData)
        let canonical = try VersionLockProtocolV1.canonicalEffectivePolicyPayloadV3(typedPayload)
        var wrongRevision = typedPayload
        wrongRevision.schemaRevision = "brewmdm.effective-policy/v2"
        #expect(throws: VersionLockProtocolError.self) {
            try VersionLockProtocolV1.canonicalEffectivePolicyPayloadV3(wrongRevision)
        }
        bundle["payload"] = payload
        bundle["canonicalPayloadLength"] = canonical.count
        bundle["canonicalPayloadSha256"] = EffectivePolicyProtocolV2.encodeCanonicalBase64URL(
            Data(SHA256.hash(canonical)))
        let encoded = try JSONSerialization.data(
            withJSONObject: bundle, options: [.sortedKeys, .withoutEscapingSlashes])
        #expect(throws: VersionLockProtocolError.self) {
            try VersionLockProtocolV1.decodeEffectivePolicyV3(encoded, capabilities: [])
        }
        let decoded = try VersionLockProtocolV1.decodeEffectivePolicyV3(
            encoded,
            capabilities: [
                "version-locking-visibility/v1"
            ])
        #expect(decoded.protocolVersion == 3)
        let signed = try VersionLockProtocolV1.buildEffectivePolicySignedBytesV3(
            decoded, capabilities: ["version-locking-visibility/v1"])
        #expect(signed[EffectivePolicyProtocolV2.effectivePolicyDomain.utf8.count + 4] == 3)
        let encodedText = String(decoding: encoded, as: UTF8.self)
        for (from, to) in [
            ("\"protocolVersion\":3", "\"protocolVersion\":3.0"),
            ("\"baselineRevision\":7", "\"baselineRevision\":7e0"),
            ("\"baselineRevision\":7", "\"baselineRevision\":-0"),
            ("\"schemaVersion\":1", "\"schemaVersion\":1.0"),
            ("\"protocolVersion\":3", "\"\\u0070rotocolVersion\":3"),
            ("\"schemaVersion\":1", "\"\\u0073chemaVersion\":1"),
        ] {
            #expect(encodedText.components(separatedBy: from).count - 1 == 1)
            let range = try #require(encodedText.range(of: from))
            var mutated = encodedText
            mutated.replaceSubrange(range, with: to)
            #expect(throws: VersionLockProtocolError.self) {
                try VersionLockProtocolV1.decodeEffectivePolicyV3(
                    Data(mutated.utf8), capabilities: ["version-locking-visibility/v1"])
            }
        }
        bundle["canonicalPayloadLength"] = 1
        let stale = try JSONSerialization.data(withJSONObject: bundle)
        #expect(throws: VersionLockProtocolError.self) {
            try VersionLockProtocolV1.decodeEffectivePolicyV3(
                stale, capabilities: ["version-locking-visibility/v1"])
        }
    }
}
extension Data {
    fileprivate init(versionLockHex: String) throws {
        self.init()
        var i = versionLockHex.startIndex
        while i < versionLockHex.endIndex {
            let j = versionLockHex.index(i, offsetBy: 2)
            guard let b = UInt8(versionLockHex[i..<j], radix: 16) else { throw VersionLockProtocolError.invalidProtocol }
            append(b)
            i = j
        }
    }
}
