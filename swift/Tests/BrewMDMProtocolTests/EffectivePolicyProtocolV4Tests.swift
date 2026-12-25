import BrewMDMProtocol
import Foundation
import XCTest

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

// Shared literals are independently signed, never built or re-signed by these tests.
enum CodecV4Vectors {
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    static func json(_ path: String) throws -> [String: Any] {
        try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent(path)))
                as? [String: Any])
    }
    static func corpus(_ family: String, _ disposition: String) throws -> [String: Any] {
        try json("vectors/\(disposition)/\(family).json")
    }
    static func cases(_ corpus: [String: Any]) throws -> [[String: Any]] {
        try XCTUnwrap(corpus["cases"] as? [[String: Any]])
    }
    static func text(_ c: [String: Any], _ key: String) throws -> String {
        try XCTUnwrap(c[key] as? String)
    }
    static func data(_ c: [String: Any], _ key: String) throws -> Data {
        Data(try text(c, key).utf8)
    }
    static func encoded(_ object: Any) throws -> Data {
        try JSONSerialization.data(
            withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }
    static func hex(_ text: String) throws -> Data {
        let bytes = Array(text.utf8)
        guard bytes.count.isMultiple(of: 2) else { throw NSError(domain: "hex", code: 1) }
        return try Data(
            stride(from: 0, to: bytes.count, by: 2).map {
                try XCTUnwrap(UInt8(String(decoding: bytes[$0...($0 + 1)], as: UTF8.self), radix: 16))
            })
    }
    static func replacingBytes(_ data: Data, _ original: String, with replacement: String) throws
        -> Data
    {
        let range = try XCTUnwrap(data.range(of: Data(original.utf8)))
        var result = data
        result.replaceSubrange(range, with: Data(replacement.utf8))
        return result
    }
    static func hash(_ data: Data) -> String {
        DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(data: data)))
    }
    static func raw(_ c: [String: Any], valid: [[String: Any]], registry: String, bound: String)
        throws -> Data
    {
        if let recipe = c["recipe"] as? [String: Any] {
            XCTAssertEqual(try text(recipe, "kind"), "pad-original")
            XCTAssertEqual(try text(recipe, "registry"), registry)
            XCTAssertEqual(try text(recipe, "bound"), bound)
            let sourceId = try text(recipe, "sourceId")
            let source = try XCTUnwrap(valid.first { $0["id"] as? String == sourceId })
            let limit = try XCTUnwrap(json(registry)[bound] as? Int)
            let delta = try XCTUnwrap(recipe["delta"] as? Int)
            let raw = try data(source, "rawJson")
            return raw + Data(repeating: 0x20, count: limit + delta - raw.count)
        }
        if let h = c["rawHex"] as? String { return try hex(h) }
        return try data(c, "rawJson")
    }
    static func checkFrames(_ bytes: Data, expected: [String]) throws {
        let raw = Array(bytes)
        var offset = 0
        for (index, h) in expected.enumerated() {
            XCTAssertLessThanOrEqual(offset + 2, raw.count)
            guard offset + 2 <= raw.count else { return XCTFail("short frame \(index)") }
            let length = Int(raw[offset]) * 256 + Int(raw[offset + 1])
            offset += 2
            guard offset + length <= raw.count else { return XCTFail("short frame body") }
            XCTAssertEqual(Data(raw[offset..<(offset + length)]), try hex(h), "frame \(index)")
            offset += length
        }
        XCTAssertEqual(offset, raw.count, "trailing frames")
    }
    static func verify(_ bytes: Data, signature: String, key: String) throws -> Bool {
        let publicKey = try P256.Signing.PublicKey(
            x963Representation: DeviceAuthenticationProtocolV2.validateP256PublicKey(key))
        let sig = try P256.Signing.ECDSASignature(
            rawRepresentation: DeviceAuthenticationProtocolV2.validateP1363Signature(signature))
        return publicKey.isValidSignature(sig, for: bytes)
    }
    static func nodes(_ value: Any) -> Int {
        if let d = value as? [String: Any] { return 1 + d.values.map(nodes).reduce(0, +) }
        if let a = value as? [Any] { return 1 + a.map(nodes).reduce(0, +) }
        return 1
    }
}

final class EffectivePolicyProtocolV4Tests: XCTestCase {
    typealias V = CodecV4Vectors
    private func fixture() throws -> ([String: Any], [[String: Any]]) {
        let corpus = try V.corpus("effective-policy-v4", "valid")
        return (corpus, try V.cases(corpus))
    }
    private func capabilities(_ c: [String: Any]) -> Set<String> {
        Set(c["capabilities"] as? [String] ?? [versionCeilingsEnforcementCapabilityV1])
    }
    private func payload(_ c: [String: Any]) throws -> EffectivePolicyPayloadV4 {
        try JSONDecoder().decode(EffectivePolicyEnvelopeV4.self, from: V.data(c, "rawJson")).payload
    }
    func testAllSharedSignedVectors() throws {
        let (corpus, cases) = try fixture()
        XCTAssertEqual(cases.count, 12)
        for c in cases {
            let id = try V.text(c, "id")
            let caps = capabilities(c)
            let raw = try V.data(c, "rawJson")
            let value: EffectivePolicyEnvelopeV4
            do {
                value = try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(raw, capabilities: caps)
            } catch {
                XCTFail("genuine signed v4 refused: \(id): \(error)")
                continue
            }
            let canonical = try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(value.payload)
            XCTAssertEqual(canonical, try V.data(c, "canonicalPayload"), id)
            XCTAssertEqual(canonical, try V.hex(V.text(c, "canonicalPayloadHex")), id)
            XCTAssertEqual(value.canonicalPayloadLength, UInt64(canonical.count), id)
            XCTAssertEqual(value.canonicalPayloadSha256, V.hash(canonical), id)
            let signed = try EffectivePolicyProtocolV4.buildEffectivePolicySignedBytesV4(
                value, capabilities: caps)
            XCTAssertEqual(signed, try V.hex(V.text(c, "signedBytesHex")), id)
            let frames = try XCTUnwrap(c["signatureFrames"] as? [String])
            XCTAssertEqual(frames.count, 10)
            XCTAssertEqual(frames[1], "04")
            try V.checkFrames(signed, expected: frames)
            let signature = try V.text(c, "signature")
            let key = try V.text(corpus, "publicKey")
            XCTAssertTrue(
                try EffectivePolicyProtocolV4.verifyEffectivePolicyV4(
                    value, publicKey: key, capabilities: caps), id)
            XCTAssertTrue(try V.verify(signed, signature: signature, key: key), id)
            XCTAssertEqual(
                try JSONDecoder().decode(EffectivePolicyPayloadV4.self, from: canonical), value.payload)
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(raw, capabilities: []), id)
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV2.decodeEffectivePolicyEnvelope(from: raw), id)
            XCTAssertThrowsError(
                try VersionLockProtocolV1.decodeEffectivePolicyV3(raw, capabilities: caps), id)
        }
    }
    func testEverySharedRefusal() throws {
        let (valid, sources) = try fixture()
        let cases = try V.cases(V.corpus("effective-policy-v4", "invalid"))
        XCTAssertEqual(cases.count, 55)
        for c in cases {
            let id = try V.text(c, "id")
            let operation = try V.text(c, "operation")
            let raw = try V.raw(
                c, valid: sources, registry: "schema/effective-policy-limits.v1.json",
                bound: "outerIngressBytes")
            let caps = capabilities(c)
            switch operation {
            case "decode":
                XCTAssertThrowsError(
                    try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(raw, capabilities: caps), id)
            case "verify":
                if let preimage = c["signedBytesHex"] as? String {
                    let source = try XCTUnwrap(
                        sources.first { $0["rawJson"] as? String == c["rawJson"] as? String })
                    var frames = try XCTUnwrap(source["signatureFrames"] as? [String])
                    XCTAssertEqual(frames[1], "04")
                    frames[1] = "03"
                    try V.checkFrames(V.hex(preimage), expected: frames)
                    XCTAssertTrue(
                        try V.verify(
                            V.hex(preimage), signature: V.text(c, "signature"), key: V.text(valid, "publicKey")),
                        "negative preimage must be genuinely signed: \(id)")
                }
                switch try V.text(c, "expectedFailure") {
                case "signature":
                    var value = try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(raw, capabilities: caps)
                    // This descriptor supplies the alternative signature separately from
                    // rawJson (in particular the genuine frame03 signature).
                    value.signatures[value.signatures.count - 1].signature = try V.text(c, "signature")
                    XCTAssertFalse(
                        try EffectivePolicyProtocolV4.verifyEffectivePolicyV4(
                            value, publicKey: V.text(valid, "publicKey"), capabilities: caps), id)
                case "envelope":
                    XCTAssertThrowsError(
                        try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(raw, capabilities: caps), id)
                default: XCTFail("unknown verification refusal: \(id)")
                }
            default: XCTFail("unknown descriptor operation \(operation)")
            }
        }
    }
    func testOriginalMemberNamesAreExactBeforeFoundation() throws {
        let (corpus, cases) = try fixture()
        let c = try XCTUnwrap(cases.first)
        let raw = try V.data(c, "rawJson")
        let caps = capabilities(c)
        let original = try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(raw, capabilities: caps)
        let key = try V.text(corpus, "publicKey")
        let member = "\"signingKeyEpoch\":\(original.signingKeyEpoch)"
        // Replacement is byte-based: neither test construction nor assertions may
        // silently equate the Kelvin sign with ASCII K.
        let aliases = ["signing\u{212A}eyEpoch", "signing\\u212AeyEpoch"]
        for alias in aliases {
            for spelling in [
                String(original.signingKeyEpoch), "\(original.signingKeyEpoch).0",
                "\(original.signingKeyEpoch)e0",
            ] {
                let altered = try V.replacingBytes(raw, member, with: "\"\(alias)\":\(spelling)")
                do {
                    let accepted = try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
                        altered, capabilities: caps)
                    let verified =
                        (try? EffectivePolicyProtocolV4.verifyEffectivePolicyV4(
                            accepted, publicKey: key, capabilities: caps)) == true
                    XCTFail(
                        "non-ASCII original key accepted: \(alias), integer=\(spelling), genuineSignatureVerified=\(verified)"
                    )
                } catch {
                    // Expected original-byte refusal, not a repaired Codable name.
                }
            }
            for aliasValue in [original.signingKeyEpoch, original.signingKeyEpoch + 1] {
                let extra = "\"\(alias)\":\(aliasValue)"
                for members in [member + "," + extra, extra + "," + member] {
                    let altered = try V.replacingBytes(raw, member, with: members)
                    XCTAssertThrowsError(
                        try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(altered, capabilities: caps),
                        "alias pair must not collapse: \(members)")
                }
            }
        }
        // Member names must be written plainly without escapes.
        for escaped in ["\\u0073igningKeyEpoch", "signing\\u004beyEpoch"] {
            let escapedRaw = try V.replacingBytes(
                raw, member, with: "\"\(escaped)\":\(original.signingKeyEpoch)")
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(escapedRaw, capabilities: caps),
                escaped)
        }
        // Escaped ASCII duplicates must still be duplicates, not a second field.
        let duplicate = try V.replacingBytes(
            raw, member, with: member + ",\"\\u0073igningKeyEpoch\":\(original.signingKeyEpoch)")
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(duplicate, capabilities: caps))
    }

    func testOriginalChecksumMustBeCanonicalBase64URLBytes() throws {
        let (_, cases) = try fixture()
        let c = try XCTUnwrap(cases.first { $0["id"] as? String == "cleared-stays-v4" })
        let raw = try V.data(c, "rawJson")
        let caps = capabilities(c)
        let original = try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(raw, capabilities: caps)
        let digest = original.canonicalPayloadSha256
        let digestBytes = try XCTUnwrap(
            V.json("schema/effective-policy-limits.v1.json")["payloadDigestBytes"] as? Int)
        let needle = "\"canonicalPayloadSha256\":\"\(digest)\""
        for kelvin in ["\u{212A}", "\\u212A"] {
            let changedDigest = try V.replacingBytes(Data(digest.utf8), "K", with: kelvin)
            let changed = try V.replacingBytes(
                raw, needle,
                with: "\"canonicalPayloadSha256\":\"\(String(decoding: changedDigest, as: UTF8.self))\"")
            // The required proof is the DECODER refusing the original non-base64url
            // spelling; refusal only in the later signed-byte builder is insufficient.
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(changed, capabilities: caps),
                "noncanonical original checksum accepted: \(kelvin)")
            let typed = try JSONDecoder().decode(EffectivePolicyEnvelopeV4.self, from: changed)
            XCTAssertNotEqual(Data(typed.canonicalPayloadSha256.utf8), Data(digest.utf8))
            XCTAssertThrowsError(
                try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
                    typed.canonicalPayloadSha256, expectedByteCount: digestBytes))
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV4.buildEffectivePolicySignedBytesV4(typed, capabilities: caps))
        }
        let escapedDigest = try V.replacingBytes(Data(digest.utf8), "K", with: "\\u004b")
        let sameDigest = try V.replacingBytes(
            raw, needle,
            with: "\"canonicalPayloadSha256\":\"\(String(decoding: escapedDigest, as: UTF8.self))\"")
        let accepted = try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
            sameDigest, capabilities: caps)
        XCTAssertEqual(Data(accepted.canonicalPayloadSha256.utf8), Data(digest.utf8))
    }

    func testRegistryAndOriginalEnvelopeBoundaries() throws {
        let (_, cases) = try fixture()
        let base = try XCTUnwrap(cases.first)
        let registry = try V.json("schema/package-version-order-limits.v1.json")
        var p = try payload(base)
        for key in ["comparisonTextUtf8Bytes", "maximumFormulaRevision", "versionCeilingsEntries"] {
            let bound = try XCTUnwrap(registry[key] as? Int)
            for n in [bound, bound + 1] {
                if key == "versionCeilingsEntries" {
                    p.versionCeilings = (0..<n).map {
                        VersionCeilingV1(
                            package: .init(kind: .formula, identity: String(format: "homebrew/core/pkg%04d", $0)),
                            maximumVersion: "1")
                    }
                } else {
                    p.versionCeilings = [
                        .init(
                            package: .init(kind: .formula, identity: "homebrew/core/git"),
                            maximumVersion: key == "comparisonTextUtf8Bytes"
                                ? String(repeating: "9", count: n) : "1_000\(n)")
                    ]
                }
                if n == bound {
                    XCTAssertNoThrow(try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(p), key)
                } else {
                    XCTAssertThrowsError(
                        try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(p), key)
                }
            }
        }
        let limits = try V.json("schema/effective-policy-limits.v1.json")
        let bytes = try XCTUnwrap(limits["outerIngressBytes"] as? Int)
        let raw = try V.data(base, "rawJson")
        for n in [bytes, bytes + 1] {
            let padded = raw + Data(repeating: 32, count: n - raw.count)
            if n == bytes {
                XCTAssertNoThrow(
                    try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
                        padded, capabilities: capabilities(base)))
            } else {
                XCTAssertThrowsError(
                    try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
                        padded, capabilities: capabilities(base)))
            }
        }
        let exact = try XCTUnwrap(cases.first { $0["id"] as? String == "original-node-budget-exact" })
        let bound = try XCTUnwrap(limits["aggregateJsonNodes"] as? Int)
        var object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: V.data(exact, "rawJson")) as? [String: Any])
        XCTAssertEqual(V.nodes(object), bound)
        var po = try XCTUnwrap(object["payload"] as? [String: Any])
        var formulae = try XCTUnwrap(po["formulae"] as? [String: Any])
        var required = try XCTUnwrap(formulae["required"] as? [String])
        required.append("homebrew/core/zzzz")
        formulae["required"] = required
        po["formulae"] = formulae
        object["payload"] = po
        XCTAssertEqual(V.nodes(object), bound + 1)
        // Digest/length independent of the producer, and no signing required for structural refusal.
        let canonical = try V.encoded(po)
        object["canonicalPayloadSha256"] = V.hash(canonical)
        object["canonicalPayloadLength"] = canonical.count
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(
                V.encoded(object), capabilities: capabilities(exact)))
        let value = try JSONDecoder().decode(EffectivePolicyEnvelopeV4.self, from: V.encoded(object))
        XCTAssertNoThrow(try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(value.payload))
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV4.buildEffectivePolicySignedBytesV4(
                value, capabilities: capabilities(exact)))
    }
    func testOriginalRequiredNullableDeadlineIsNotSynthesized() throws {
        let (_, cases) = try fixture()
        let c = try XCTUnwrap(cases.first { $0["id"] as? String == "visibility-independent" })
        let original = try V.data(c, "rawJson")
        XCTAssertNoThrow(
            try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(original, capabilities: capabilities(c))
        )
        var object = try XCTUnwrap(JSONSerialization.jsonObject(with: original) as? [String: Any])
        var po = try XCTUnwrap(object["payload"] as? [String: Any])
        var safety = try XCTUnwrap(po["upgradeSafety"] as? [String: Any])
        var packages = try XCTUnwrap(safety["packages"] as? [[String: Any]])
        XCTAssertTrue(packages[0]["deadlineAt"] is NSNull)
        packages[0].removeValue(forKey: "deadlineAt")
        safety["packages"] = packages
        po["upgradeSafety"] = safety
        object["payload"] = po
        let missing = try V.encoded(object)
        // Codable alone produces the same nil value and would validate the original
        // signed digest. Closure must refuse the ORIGINAL missing required member.
        let tolerant = try JSONDecoder().decode(EffectivePolicyEnvelopeV4.self, from: missing)
        XCTAssertNil(tolerant.payload.upgradeSafety!.packages[0].deadlineAt)
        XCTAssertEqual(
            try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(tolerant.payload),
            try V.data(c, "canonicalPayload"))
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(missing, capabilities: capabilities(c)))
    }

    func testOrdinaryJSONAllControlsAndExactUnicode() throws {
        let (_, cases) = try fixture()
        var p = try payload(XCTUnwrap(cases.first { $0["id"] as? String == "visibility-independent" }))
        let controls = (0..<32).map { String(UnicodeScalar($0)!) }.joined()
        let c1 = (127..<160).map { String(UnicodeScalar($0)!) }.joined()
        let suffix = "\"\\/<>&'\u{2028}\u{2029}é😀e\u{301}"
        p.upgradeSafety!.packages[0].targetVersion = controls + c1 + suffix
        var expected = ""
        let shorts = [8: "\\b", 9: "\\t", 10: "\\n", 12: "\\f", 13: "\\r"]
        for i in 0..<32 { expected += shorts[i] ?? String(format: "\\u%04x", i) }
        expected += c1 + "\\\"\\\\/<>&'\u{2028}\u{2029}é😀e\u{301}"
        let canonical = try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(p)
        XCTAssertTrue(
            String(decoding: canonical, as: UTF8.self).contains("\"targetVersion\":\"\(expected)\""))
        let round = try JSONDecoder().decode(EffectivePolicyPayloadV4.self, from: canonical)
        XCTAssertEqual(
            Data(round.upgradeSafety!.packages[0].targetVersion.utf8), Data((controls + c1 + suffix).utf8)
        )
        XCTAssertTrue(String(decoding: canonical, as: UTF8.self).contains("\"deadlineAt\":null"))
        let safe = try XCTUnwrap(
            V.json("schema/effective-policy-limits.v1.json")["maximumSafeInteger"] as? UInt64)
        p.upgradeSafety!.packages[0].deadlineAt = safe
        XCTAssertTrue(
            String(
                decoding: try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(p), as: UTF8.self
            ).contains("\"deadlineAt\":\(safe)"))
        // Swift canonical-equivalent String equality must not normalize signed text.
        p.upgradeSafety!.packages[0].targetVersion = "é"
        let composed = try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(p)
        p.upgradeSafety!.packages[0].targetVersion = "e\u{301}"
        XCTAssertNotEqual(composed, try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(p))
    }
    func testEscapedCanonicalAndFinalProducerByteBudgets() throws {
        let (_, cases) = try fixture()
        let c = try XCTUnwrap(cases.first)
        let limits = try V.json("schema/effective-policy-limits.v1.json")
        let bound = try XCTUnwrap(limits["canonicalPayloadBytes"] as? Int)
        let textBound = try XCTUnwrap(limits["upgradeSafetyTargetVersionUtf8Bytes"] as? Int)
        var object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: V.data(c, "rawJson")) as? [String: Any])
        var po = try XCTUnwrap(object["payload"] as? [String: Any])
        var packages: [[String: Any]] = (0..<((bound + textBound * 6 - 1) / (textBound * 6))).map {
            [
                "package": ["kind": "formula", "identity": String(format: "homebrew/core/pkg%04d", $0)],
                "targetVersion": "1", "upgradeRequirementId": object["instanceId"]!, "deadlineAt": NSNull(),
                "blockingBehavior": "proceed", "blockingProcesses": [],
            ] as [String: Any]
        }
        po["upgradeSafety"] = [
            "quietHours": ["timeZone": "Etc/UTC", "startMinute": 0, "endMinute": 0], "packages": packages,
        ]
        var remaining = bound - (try V.encoded(po)).count
        for i in packages.indices {
            let n = min(remaining / 6, textBound - 1)
            var target = "1" + String(repeating: "\u{1}", count: n)
            remaining -= n * 6
            if remaining < 6 {
                let fill = min(remaining, textBound - target.utf8.count)
                target += String(repeating: "1", count: fill)
                remaining -= fill
            }
            packages[i]["targetVersion"] = target
        }
        XCTAssertEqual(remaining, 0)
        var safety = try XCTUnwrap(po["upgradeSafety"] as? [String: Any])
        safety["packages"] = packages
        po["upgradeSafety"] = safety
        let independent = try V.encoded(po)
        XCTAssertEqual(independent.count, bound)
        var p = try JSONDecoder().decode(EffectivePolicyPayloadV4.self, from: independent)
        XCTAssertEqual(try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(p), independent)
        object["payload"] = po
        object["canonicalPayloadLength"] = bound
        object["canonicalPayloadSha256"] = V.hash(independent)
        let wire = try V.encoded(object)
        XCTAssertGreaterThan(wire.count, try XCTUnwrap(limits["outerIngressBytes"] as? Int))
        let value = try JSONDecoder().decode(EffectivePolicyEnvelopeV4.self, from: wire)
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV4.buildEffectivePolicySignedBytesV4(
                value, capabilities: capabilities(c)))
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV4.decodeEffectivePolicyV4(wire, capabilities: capabilities(c)))
        let index = try XCTUnwrap(
            p.upgradeSafety!.packages.firstIndex { $0.targetVersion.utf8.count < textBound })
        p.upgradeSafety!.packages[index].targetVersion += "1"
        XCTAssertThrowsError(try EffectivePolicyProtocolV4.canonicalEffectivePolicyPayloadV4(p))
    }
}
