import Foundation
import XCTest

@testable import BrewMDMProtocol

final class DeviceLifecycleProtocolTests: XCTestCase {
    func testGeneratedLimitsEqualTheLimitsFile() throws {
        let source = try lifecycleJSONObject("schema/device-lifecycle-limits.v1.json")
        func limit(_ key: String) throws -> Int {
            try XCTUnwrap(source[key] as? NSNumber, key).intValue
        }
        XCTAssertEqual(source.count, 20)
        XCTAssertEqual(DeviceLifecycleLimitsV1.rotationIngressBytes, try limit("rotationIngressBytes"))
        XCTAssertEqual(
            DeviceLifecycleLimitsV1.reEnrollmentIngressBytes, try limit("reEnrollmentIngressBytes"))
        XCTAssertEqual(DeviceLifecycleLimitsV1.nestingDepth, try limit("nestingDepth"))
        XCTAssertEqual(DeviceLifecycleLimitsV1.aggregateJsonNodes, try limit("aggregateJsonNodes"))
        XCTAssertEqual(
            DeviceLifecycleLimitsV1.reEnrollmentClaimLifetimeSeconds,
            try limit("reEnrollmentClaimLifetimeSeconds"))
    }

    func testDecodersApplyTheLimitsFileBounds() throws {
        let limits = DeviceLifecycleLimitsV1.self
        for (ingress, decode) in [
            (limits.rotationIngressBytes, { try DeviceLifecycleProtocolV1.decodeRotationTransport($0) }),
            (
                limits.reEnrollmentIngressBytes, { try DeviceLifecycleProtocolV1.decodeReEnrollmentTransport($0) }
            ),
        ] as [(Int, (Data) throws -> Any)] {
            let over = Data("{}".utf8) + Data(repeating: 0x20, count: ingress - 1)
            XCTAssertEqual(try lifecycleLimitCode(over, decode), "limit-exceeded")
            let exact = Data("{}".utf8) + Data(repeating: 0x20, count: ingress - 2)
            XCTAssertNotEqual(try lifecycleLimitCode(exact, decode), "limit-exceeded")
            func nest(_ depth: Int) -> Data {
                Data(("{\"a\":" + String(repeating: "[", count: depth - 1) + String(repeating: "]", count: depth - 1) + "}").utf8)
            }
            XCTAssertEqual(try lifecycleLimitCode(nest(limits.nestingDepth + 1), decode), "limit-exceeded")
            XCTAssertNotEqual(try lifecycleLimitCode(nest(limits.nestingDepth), decode), "limit-exceeded")
            func flat(_ nodes: Int) -> Data {
                Data(("{\"a\":[" + Array(repeating: "0", count: nodes - 2).joined(separator: ",") + "]}").utf8)
            }
            // A document of N nodes needs about 2N bytes, so a smaller ingress bound rejects on bytes first.
            if 2 * limits.aggregateJsonNodes + 8 <= ingress {
                XCTAssertEqual(try lifecycleLimitCode(flat(limits.aggregateJsonNodes + 1), decode), "limit-exceeded")
                XCTAssertNotEqual(try lifecycleLimitCode(flat(limits.aggregateJsonNodes), decode), "limit-exceeded")
            }
        }
    }

    func testSharedVectorsBuildParseAndVerifyAllFourGenuineProofs() throws {
        let vectors = try lifecycleJSONObject("vectors/valid/device-lifecycle-v1.json")
        XCTAssertEqual(try lifecycleString(vectors, "domain"), "brewmdm.device-lifecycle")
        let currentPublicKey = try lifecycleString(vectors, "currentPublicKey")
        let proposedPublicKey = try lifecycleString(vectors, "proposedPublicKey")
        let envelopes = try XCTUnwrap(vectors["envelopes"] as? [[String: Any]])
        XCTAssertEqual(envelopes.count, 4)

        for vector in envelopes {
            let id = try lifecycleString(vector, "id")
            let envelope = try lifecycleEnvelope(vector)
            let expectedHex = try lifecycleString(vector, "signedBytesHex")
            let signature = try lifecycleString(vector, "signature")
            let frames = try XCTUnwrap(vector["frames"] as? [[String: Any]])
            XCTAssertEqual(frames.count, 17, id)
            let bytes = try DeviceLifecycleProtocolV1.buildSignedBytes(envelope)
            XCTAssertEqual(lifecycleHex(bytes), expectedHex, id)
            XCTAssertEqual(try DeviceLifecycleProtocolV1.parseSignedBytes(bytes), envelope, id)
            let publicKey =
                envelope.proofKind == .deviceKeyRotationAuthorize
                ? currentPublicKey : proposedPublicKey
            XCTAssertTrue(
                try DeviceLifecycleProtocolV1.verifySignature(
                    publicKey: publicKey,
                    signature: signature,
                    envelope: envelope
                ),
                id
            )
        }
    }

    func testFingerprintRotationPairStageAndFreshnessBindings() throws {
        let vectors = try lifecycleJSONObject("vectors/valid/device-lifecycle-v1.json")
        let proposedPublicKey = try lifecycleString(vectors, "proposedPublicKey")
        XCTAssertEqual(
            try DeviceLifecycleProtocolV1.computeKeyFingerprint(publicKey: proposedPublicKey),
            try lifecycleString(vectors, "proposedKeyFingerprint")
        )
        let byID = try lifecycleEnvelopeMap(vectors)
        let authorize = try XCTUnwrap(byID["rotation-authorize"])
        var possession = try XCTUnwrap(byID["rotation-possession"])
        XCTAssertNoThrow(
            try DeviceLifecycleProtocolV1.validateRotationChallengePair(
                authorize: authorize,
                possession: possession
            )
        )
        possession.expectedGeneration += 1
        XCTAssertThrowsError(
            try DeviceLifecycleProtocolV1.validateRotationChallengePair(
                authorize: authorize,
                possession: possession
            )
        )

        let preApproval = try XCTUnwrap(byID["re-enrollment-possession"])
        var completion = try XCTUnwrap(byID["re-enrollment-completion"])
        XCTAssertEqual(preApproval.deviceId, DeviceLifecycleProtocolV1.zeroUUID)
        XCTAssertEqual(preApproval.currentKeyId, DeviceLifecycleProtocolV1.zeroUUID)
        XCTAssertEqual(preApproval.expectedAuthorityVersion, 0)
        XCTAssertEqual(preApproval.expectedGeneration, 0)
        completion.currentKeyId = DeviceLifecycleProtocolV1.zeroUUID
        XCTAssertThrowsError(try DeviceLifecycleProtocolV1.buildSignedBytes(completion))

        var zeroCounters = authorize
        zeroCounters.expectedAuthorityVersion = 0
        zeroCounters.expectedGeneration = 0
        XCTAssertNoThrow(try DeviceLifecycleProtocolV1.buildSignedBytes(zeroCounters))

        XCTAssertTrue(
            try DeviceLifecycleProtocolV1.isFresh(
                authorize,
                serverUnixSeconds: authorize.issuedAt
            )
        )
        XCTAssertTrue(
            try DeviceLifecycleProtocolV1.isFresh(
                authorize,
                serverUnixSeconds: authorize.expiresAt - 1
            )
        )
        XCTAssertFalse(
            try DeviceLifecycleProtocolV1.isFresh(
                authorize,
                serverUnixSeconds: authorize.expiresAt
            )
        )
    }

    func testStrictTransportAcceptsClosedMessagesAndRejectsSecretOrReplaySession() throws {
        let vectors = try lifecycleJSONObject("vectors/valid/device-lifecycle-v1.json")
        let messages = try XCTUnwrap(vectors["messages"] as? [String: [String: Any]])
        for (id, message) in messages {
            let data = try JSONSerialization.data(withJSONObject: message)
            if id.hasPrefix("reEnrollment") {
                XCTAssertNoThrow(try DeviceLifecycleProtocolV1.decodeReEnrollmentTransport(data), id)
            } else {
                XCTAssertNoThrow(try DeviceLifecycleProtocolV1.decodeRotationTransport(data), id)
            }
        }

        var secret = try XCTUnwrap(messages["reEnrollmentInitiation"])
        secret["claimSecret"] = "not-json-authority"
        XCTAssertThrowsError(
            try DeviceLifecycleProtocolV1.decodeReEnrollmentTransport(
                JSONSerialization.data(withJSONObject: secret)
            )
        )

        var replay = try XCTUnwrap(messages["rotationReplay"])
        replay["session"] = try XCTUnwrap(messages["rotationIssued"]?["session"])
        XCTAssertThrowsError(
            try DeviceLifecycleProtocolV1.decodeRotationTransport(
                JSONSerialization.data(withJSONObject: replay)
            )
        )

        let claim = try XCTUnwrap(messages["reEnrollmentClaimCreated"])
        let proof = try XCTUnwrap(claim["possessionProof"] as? [String: Any])
        XCTAssertEqual(
            try lifecycleInteger(claim, "expiresAt") - lifecycleInteger(proof, "issuedAt"),
            600
        )
        for expiresAt in [
            try lifecycleInteger(proof, "issuedAt") + 599,
            try lifecycleInteger(proof, "issuedAt") + 601,
        ] {
            var invalid = claim
            invalid["expiresAt"] = expiresAt
            XCTAssertThrowsError(
                try DeviceLifecycleProtocolV1.decodeReEnrollmentTransport(
                    JSONSerialization.data(withJSONObject: invalid)
                )
            )
        }
    }

    func testSharedMalformedFramesCryptoAndStrictRawIngressAreRejected() throws {
        let valid = try lifecycleJSONObject("vectors/valid/device-lifecycle-v1.json")
        let invalid = try lifecycleJSONObject("vectors/invalid/device-lifecycle-v1.json")
        let byID = try lifecycleEnvelopeVectorMap(valid)
        let cases = try XCTUnwrap(invalid["cases"] as? [[String: Any]])
        for vectorCase in cases {
            let id = try lifecycleString(vectorCase, "id")
            let operation = try lifecycleString(vectorCase, "operation")
            switch operation {
            case "decode-base64url":
                XCTAssertThrowsError(
                    try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
                        lifecycleString(vectorCase, "value"),
                        expectedByteCount: lifecycleInteger(vectorCase, "expectedByteCount")
                    ),
                    id
                )
            case "validate-public-key":
                XCTAssertThrowsError(
                    try DeviceAuthenticationProtocolV1.validateP256PublicKey(
                        lifecycleString(vectorCase, "value")
                    ),
                    id
                )
            case "validate-signature":
                XCTAssertThrowsError(
                    try DeviceAuthenticationProtocolV1.validateP1363Signature(
                        lifecycleString(vectorCase, "value")
                    ),
                    id
                )
            case "parse-signed-bytes":
                let source = try XCTUnwrap(byID[lifecycleString(vectorCase, "sourceEnvelope")])
                var bytes = try lifecycleData(hex: lifecycleString(source, "signedBytesHex"))
                if let drop = vectorCase["dropBytes"] as? NSNumber {
                    bytes.removeLast(drop.intValue)
                }
                if let append = vectorCase["appendHex"] as? String {
                    bytes.append(try lifecycleData(hex: append))
                }
                XCTAssertThrowsError(try DeviceLifecycleProtocolV1.parseSignedBytes(bytes), id)
            case "expiry-equality":
                var envelope = try lifecycleEnvelope(
                    XCTUnwrap(byID[lifecycleString(vectorCase, "sourceEnvelope")])
                )
                envelope.expiresAt = envelope.issuedAt
                XCTAssertThrowsError(try DeviceLifecycleProtocolV1.buildSignedBytes(envelope), id)
            case "reject-verification-uri":
                let messages = try XCTUnwrap(valid["messages"] as? [String: [String: Any]])
                var claim = try XCTUnwrap(messages["reEnrollmentClaimCreated"])
                claim["verificationUri"] = try lifecycleString(vectorCase, "value")
                XCTAssertThrowsError(
                    try DeviceLifecycleProtocolV1.decodeReEnrollmentTransport(
                        JSONSerialization.data(withJSONObject: claim)
                    ),
                    id
                ) { error in
                    XCTAssertEqual(
                        (error as? DeviceLifecycleProtocolError)?.rawValue,
                        try? lifecycleString(vectorCase, "expectedError"),
                        id
                    )
                }
            case "decode-rotation-raw", "decode-re-enrollment-raw":
                let source = try XCTUnwrap(vectorCase["source"] as? [String: Any])
                let data = try lifecycleRawData(source)
                XCTAssertThrowsError(
                    operation == "decode-rotation-raw"
                        ? try DeviceLifecycleProtocolV1.decodeRotationTransport(data)
                        : try DeviceLifecycleProtocolV1.decodeReEnrollmentTransport(data),
                    id
                ) { error in
                    XCTAssertEqual(
                        (error as? DeviceLifecycleProtocolError)?.rawValue,
                        try? lifecycleString(vectorCase, "expectedError"),
                        id
                    )
                }
            case "substitute", "verify-wrong-key":
                let source = try XCTUnwrap(byID[lifecycleString(vectorCase, "sourceEnvelope")])
                let envelope = try lifecycleEnvelope(source)
                let signature = try lifecycleString(source, "signature")
                if operation == "verify-wrong-key" {
                    XCTAssertFalse(
                        try DeviceLifecycleProtocolV1.verifySignature(
                            publicKey: lifecycleString(valid, "currentPublicKey"),
                            signature: signature,
                            envelope: envelope
                        ),
                        id
                    )
                } else {
                    var substituted = envelope
                    try lifecycleSubstitute(vectorCase, envelope: &substituted)
                    let publicKey =
                        envelope.proofKind == .deviceKeyRotationAuthorize
                        ? try lifecycleString(valid, "currentPublicKey")
                        : try lifecycleString(valid, "proposedPublicKey")
                    XCTAssertFalse(
                        try DeviceLifecycleProtocolV1.verifySignature(
                            publicKey: publicKey,
                            signature: signature,
                            envelope: substituted
                        ),
                        id
                    )
                }
            default:
                XCTFail("unknown invalid vector operation \(operation)")
            }
        }
    }
}

private func lifecycleEnvelope(_ vector: [String: Any]) throws -> DeviceLifecycleSignedEnvelopeV1 {
    let value = try XCTUnwrap(vector["envelope"] as? [String: Any])
    return DeviceLifecycleSignedEnvelopeV1(
        proofKind: try XCTUnwrap(
            DeviceLifecycleProofKindV1(rawValue: lifecycleString(value, "proofKind"))
        ),
        challenge: try lifecycleString(value, "challenge"),
        challengeId: try lifecycleString(value, "challengeId"),
        operationId: try lifecycleString(value, "operationId"),
        deviceId: try lifecycleString(value, "deviceId"),
        currentKeyId: try lifecycleString(value, "currentKeyId"),
        newKeyId: try lifecycleString(value, "newKeyId"),
        expectedAuthorityVersion: UInt64(try lifecycleInteger(value, "expectedAuthorityVersion")),
        expectedGeneration: UInt64(try lifecycleInteger(value, "expectedGeneration")),
        proposedKeyFingerprint: try lifecycleString(value, "proposedKeyFingerprint"),
        method: try lifecycleString(value, "method"),
        registeredRoute: try lifecycleString(value, "registeredRoute"),
        issuedAt: UInt64(try lifecycleInteger(value, "issuedAt")),
        expiresAt: UInt64(try lifecycleInteger(value, "expiresAt")),
        bodyDigest: try lifecycleString(value, "bodyDigest")
    )
}

private func lifecycleEnvelopeMap(
    _ vectors: [String: Any]
) throws -> [String: DeviceLifecycleSignedEnvelopeV1] {
    let values = try XCTUnwrap(vectors["envelopes"] as? [[String: Any]])
    return try Dictionary(
        uniqueKeysWithValues: values.map {
            (try lifecycleString($0, "id"), try lifecycleEnvelope($0))
        })
}

private func lifecycleEnvelopeVectorMap(
    _ vectors: [String: Any]
) throws -> [String: [String: Any]] {
    let values = try XCTUnwrap(vectors["envelopes"] as? [[String: Any]])
    return try Dictionary(
        uniqueKeysWithValues: values.map {
            (try lifecycleString($0, "id"), $0)
        })
}

private func lifecycleSubstitute(
    _ vector: [String: Any],
    envelope: inout DeviceLifecycleSignedEnvelopeV1
) throws {
    let field = try lifecycleString(vector, "field")
    switch field {
    case "proofKind":
        envelope.proofKind = try XCTUnwrap(
            DeviceLifecycleProofKindV1(rawValue: lifecycleString(vector, "value"))
        )
    case "deviceId": envelope.deviceId = try lifecycleString(vector, "value")
    case "registeredRoute": envelope.registeredRoute = try lifecycleString(vector, "value")
    case "bodyDigest": envelope.bodyDigest = try lifecycleString(vector, "value")
    case "expectedAuthorityVersion":
        envelope.expectedAuthorityVersion = UInt64(try lifecycleInteger(vector, "value"))
    case "expectedGeneration":
        envelope.expectedGeneration = UInt64(try lifecycleInteger(vector, "value"))
    case "proposedKeyFingerprint":
        envelope.proposedKeyFingerprint = try lifecycleString(vector, "value")
    default: throw LifecycleVectorError("unknown substitution field \(field)")
    }
}

private func lifecycleRawData(_ source: [String: Any]) throws -> Data {
    switch try lifecycleString(source, "kind") {
    case "raw-file":
        return try Data(
            contentsOf: lifecycleRootURL()
                .appendingPathComponent("vectors/invalid")
                .appendingPathComponent(try lifecycleString(source, "file"))
        )
    case "hex-bytes": return try lifecycleData(hex: lifecycleString(source, "hex"))
    case "generated-spaces":
        return Data(repeating: 0x20, count: try lifecycleInteger(source, "encodedBytes"))
    case "nested-arrays":
        let depth = try lifecycleInteger(source, "depth")
        return Data(
            (String(repeating: "[", count: depth) + "null"
                + String(repeating: "]", count: depth)).utf8)
    case "flat-zero-array":
        let count = try lifecycleInteger(source, "scalarNodes")
        return Data(("[" + Array(repeating: "0", count: count).joined(separator: ",") + "]").utf8)
    default: throw LifecycleVectorError("unknown raw source")
    }
}

private func lifecycleLimitCode(_ data: Data, _ decode: (Data) throws -> Any) throws -> String {
    do {
        _ = try decode(data)
        return "accepted"
    } catch let error as DeviceLifecycleProtocolError {
        return error.rawValue
    }
}

private func lifecycleJSONObject(_ path: String) throws -> [String: Any] {
    let data = try Data(contentsOf: lifecycleRootURL().appendingPathComponent(path))
    return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
}

private func lifecycleRootURL() -> URL {
    URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
}

private func lifecycleString(_ value: [String: Any], _ key: String) throws -> String {
    try XCTUnwrap(value[key] as? String, "missing string \(key)")
}

private func lifecycleInteger(_ value: [String: Any], _ key: String) throws -> Int {
    try XCTUnwrap(value[key] as? NSNumber, "missing integer \(key)").intValue
}

private func lifecycleData(hex: String) throws -> Data {
    guard hex.count.isMultiple(of: 2) else { throw LifecycleVectorError("odd hex") }
    var data = Data()
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        guard let byte = UInt8(hex[index..<next], radix: 16) else {
            throw LifecycleVectorError("invalid hex")
        }
        data.append(byte)
        index = next
    }
    return data
}

private func lifecycleHex(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

private struct LifecycleVectorError: Error {
    let message: String
    init(_ message: String) { self.message = message }
}
