import Foundation
import XCTest

@testable import BrewMDMProtocol

final class DeviceAuthenticationProtocolTests: XCTestCase {
    private let publicKey =
        "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW"
        + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
    private let lowSignature =
        "VR2mUo8IYDKk4TMEHvIgxEqI-CQukXsIrftWftQMQe8"
        + "6tqBMXz8InfGOvrW34kveywqN3aTi4nnfqlbwcT1E1A"
    private let highSignature =
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAF"
        + "_____gAAAAH__________3nN9VtOLz0J53OVhfjGSqQ"
    private let challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8"
    private let bodyDigest = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8"
    private let signedHex =
        "001d627265776d646d2e6465766963652d61757468656e7469636174696f6e"
        + "000101000e6465766963652d73657373696f6e"
        + "0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        + "001000112233445566778899aabbccddeeff"
        + "0010102132435465768798a9bacbdcedfe0f"
        + "0010ffeeddccbbaa99887766554433221100"
        + "0004504f535400202f6167656e742f76312f61757468656e7469636174696f6e2f73657373696f6e"
        + "0008000000006a7070000008000000006a70712c"
        + "0020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"

    private var envelope: DeviceAuthenticationSignedEnvelopeV1 {
        DeviceAuthenticationSignedEnvelopeV1(
            proofKind: .deviceSession,
            challenge: challenge,
            challengeId: "00112233-4455-6677-8899-aabbccddeeff",
            deviceId: "10213243-5465-7687-98a9-bacbdcedfe0f",
            keyId: "ffeeddcc-bbaa-9988-7766-554433221100",
            method: "POST",
            registeredRoute: "/agent/v1/authentication/session",
            issuedAt: 1_785_753_600,
            expiresAt: 1_785_753_900,
            bodyDigest: bodyDigest
        )
    }

    func testCanonicalBase64URLRejectsPaddingAlphabetAndNonCanonicalPadBits() throws {
        let decoded = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
            challenge,
            expectedByteCount: 32
        )
        XCTAssertEqual(decoded.hex, "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        XCTAssertEqual(DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(decoded), challenge)

        for invalid in [
            challenge + "=",
            String(challenge.dropLast()) + "/",
            String(challenge.dropLast()) + "9",
        ] {
            XCTAssertThrowsError(
                try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
                    invalid,
                    expectedByteCount: 32
                )
            )
        }
    }

    func testPublicKeyRequiresExactOnCurveUncompressedSEC1Bytes() throws {
        XCTAssertNoThrow(try DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey))
        XCTAssertThrowsError(
            try DeviceAuthenticationProtocolV1.validateP256PublicKey(String(publicKey.dropLast()))
        )

        var compressed = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
            publicKey,
            expectedByteCount: 65
        )
        compressed[0] = 0x02
        XCTAssertThrowsError(
            try DeviceAuthenticationProtocolV1.validateP256PublicKey(
                DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(compressed)
            )
        )

        var offCurve = compressed
        offCurve[0] = 0x04
        offCurve[64] ^= 0x01
        XCTAssertThrowsError(
            try DeviceAuthenticationProtocolV1.validateP256PublicKey(
                DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(offCurve)
            )
        )
    }

    func testSignatureRequiresExactLowSIEEEP1363Components() throws {
        XCTAssertNoThrow(try DeviceAuthenticationProtocolV1.validateP1363Signature(lowSignature))
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.validateP1363Signature("MAYCAQECAQE"))
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.validateP1363Signature(highSignature))

        var zeroR = Data(repeating: 0, count: 64)
        zeroR[63] = 1
        XCTAssertThrowsError(
            try DeviceAuthenticationProtocolV1.validateP1363Signature(
                DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(zeroR)
            )
        )

        var zeroS = Data(repeating: 0, count: 64)
        zeroS[31] = 1
        XCTAssertThrowsError(
            try DeviceAuthenticationProtocolV1.validateP1363Signature(
                DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(zeroS)
            )
        )
    }

    func testSwiftNormalizesAValidHighSComponentBeforeTransmission() throws {
        XCTAssertEqual(
            try DeviceAuthenticationProtocolV1.normalizeP1363Signature(highSignature),
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAF"
                + "_____gAAAAH__________3nN9VtOLz0J53OVhfjGSqA"
        )
        XCTAssertEqual(
            try DeviceAuthenticationProtocolV1.normalizeP1363Signature(lowSignature),
            lowSignature
        )
    }

    func testBuildsAndParsesHandDerivedFixedOrderLengthFramedBytes() throws {
        let bytes = try DeviceAuthenticationProtocolV1.buildSignedBytes(envelope)
        XCTAssertEqual(bytes.hex, signedHex)
        XCTAssertEqual(try DeviceAuthenticationProtocolV1.parseSignedBytes(bytes), envelope)
    }

    func testParserRejectsTruncatedOverlongAndAmbiguousFrames() throws {
        let bytes = try Data(hex: signedHex)
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.parseSignedBytes(bytes.dropLast()))
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.parseSignedBytes(bytes + Data([0])))

        var wrongDomainLength = bytes
        wrongDomainLength[1] = 0x1C
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.parseSignedBytes(wrongDomainLength))
    }

    func testSignedBytesBindEverySubstitutionBoundary() throws {
        let baseline = try DeviceAuthenticationProtocolV1.buildSignedBytes(envelope)
        var substitutions: [DeviceAuthenticationSignedEnvelopeV1] = []
        var value = envelope
        value.bodyDigest = "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0A"
        substitutions.append(value)
        value = envelope
        value.issuedAt += 1
        substitutions.append(value)
        value = envelope
        value.expiresAt += 1
        substitutions.append(value)

        for substitution in substitutions {
            XCTAssertNotEqual(
                try DeviceAuthenticationProtocolV1.buildSignedBytes(substitution),
                baseline
            )
        }
        value = envelope
        value.method = "PUT"
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.buildSignedBytes(value))
        value = envelope
        value.registeredRoute = "/agent/v1/devices/{device_id}"
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.buildSignedBytes(value))
    }

    func testFreshnessIsHalfOpenAndLifetimeMustIncrease() throws {
        XCTAssertTrue(
            try DeviceAuthenticationProtocolV1.isFresh(envelope, serverUnixSeconds: envelope.issuedAt)
        )
        XCTAssertTrue(
            try DeviceAuthenticationProtocolV1.isFresh(
                envelope,
                serverUnixSeconds: envelope.expiresAt - 1
            )
        )
        XCTAssertFalse(
            try DeviceAuthenticationProtocolV1.isFresh(
                envelope,
                serverUnixSeconds: envelope.expiresAt
            )
        )
        var invalid = envelope
        invalid.expiresAt = invalid.issuedAt
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.buildSignedBytes(invalid))
    }

    func testEnforcesExactProofKindMethodAndRegisteredRouteTuple() throws {
        var invalid = envelope
        invalid.proofKind = .enrollmentKeyPossession
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.buildSignedBytes(invalid))
        invalid = envelope
        invalid.method = "PUT"
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.buildSignedBytes(invalid))
        invalid = envelope
        invalid.registeredRoute = "/agent/v1/enrollment/complete"
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.buildSignedBytes(invalid))
        invalid.registeredRoute = "/"
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.buildSignedBytes(invalid))

        invalid = envelope
        invalid.proofKind = .enrollmentKeyPossession
        invalid.registeredRoute = "/agent/v1/enrollment/complete"
        XCTAssertNoThrow(try DeviceAuthenticationProtocolV1.buildSignedBytes(invalid))
    }

    func testAcceptsExactPositiveScalarUUIDAndTimestampBounds() throws {
        XCTAssertNoThrow(
            try DeviceAuthenticationProtocolV1.validateP1363Signature(
                "_____wAAAAD__________7zm-q2nF56E87nKwvxjJVB"
                    + "_____gAAAAH__________3nN9VtOLz0J53OVhfjGSqA"
            )
        )
        var bounded = envelope
        bounded.issuedAt = 253_402_300_798
        bounded.expiresAt = 253_402_300_799
        XCTAssertNoThrow(try DeviceAuthenticationProtocolV1.buildSignedBytes(bounded))
        bounded = envelope
        bounded.deviceId = bounded.deviceId.uppercased()
        XCTAssertThrowsError(try DeviceAuthenticationProtocolV1.buildSignedBytes(bounded))
    }

    func testGeneratedLimitsEqualTheLimitsFile() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("schema/device-authentication-limits.v1.json")
        let source = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        func limit(_ key: String) throws -> Int {
            try XCTUnwrap(source[key] as? NSNumber, key).intValue
        }
        XCTAssertEqual(source.count, 17)
        XCTAssertEqual(
            DeviceAuthenticationLimitsV1.enrollmentIngressBytes, try limit("enrollmentIngressBytes"))
        XCTAssertEqual(
            DeviceAuthenticationLimitsV1.authenticationIngressBytes,
            try limit("authenticationIngressBytes"))
        XCTAssertEqual(DeviceAuthenticationLimitsV1.nestingDepth, try limit("nestingDepth"))
        XCTAssertEqual(
            DeviceAuthenticationLimitsV1.aggregateJsonNodes, try limit("aggregateJsonNodes"))
    }

    func testDecodersApplyTheLimitsFileBounds() throws {
        func code(_ data: Data, _ decode: (Data) throws -> Any) -> String {
            do {
                _ = try decode(data)
                return "accepted"
            } catch let error as DeviceAuthenticationProtocolError {
                return error.rawValue
            } catch {
                return "other"
            }
        }
        let limits = DeviceAuthenticationLimitsV1.self
        let decoders: [(Int, (Data) throws -> Any)] = [
            (limits.enrollmentIngressBytes, { try DeviceAuthenticationProtocolV1.decodeEnrollmentTransport($0) }),
            (limits.authenticationIngressBytes, { try DeviceAuthenticationProtocolV1.decodeAuthenticationTransport($0) }),
        ]
        for (ingress, decode) in decoders {
            let padding = { (count: Int) in Data("{}".utf8) + Data(repeating: 0x20, count: count) }
            XCTAssertEqual(code(padding(ingress - 1), decode), "limit-exceeded")
            XCTAssertNotEqual(code(padding(ingress - 2), decode), "limit-exceeded")
            let nest = { (depth: Int) in
                Data(
                    ("{\"a\":" + String(repeating: "[", count: depth - 1)
                        + String(repeating: "]", count: depth - 1) + "}").utf8)
            }
            XCTAssertEqual(code(nest(limits.nestingDepth + 1), decode), "limit-exceeded")
            XCTAssertNotEqual(code(nest(limits.nestingDepth), decode), "limit-exceeded")
            let flat = { (nodes: Int) in
                Data(
                    ("{\"a\":[" + Array(repeating: "0", count: nodes - 2).joined(separator: ",")
                        + "]}").utf8)
            }
            // A document of N nodes needs about 2N bytes, so a smaller ingress bound rejects on bytes first.
            if 2 * limits.aggregateJsonNodes + 8 <= ingress {
                XCTAssertEqual(code(flat(limits.aggregateJsonNodes + 1), decode), "limit-exceeded")
                XCTAssertNotEqual(code(flat(limits.aggregateJsonNodes), decode), "limit-exceeded")
            }
        }
    }

    func testDecodesStrictBoundedEnrollmentAndAuthenticationJSONBytes() throws {
        let enrollment: [String: Any] = [
            "messageType": "interactive-claim-initiation",
            "protocolVersion": 1,
            "proposedDeviceName": "Studio Mac mini",
            "proposedPlacement": "lab/studio",
            "publicKey": publicKey,
        ]
        let authentication: [String: Any] = [
            "messageType": "proof-challenge",
            "protocolVersion": 1,
            "proofKind": envelope.proofKind.rawValue,
            "challenge": envelope.challenge,
            "challengeId": envelope.challengeId,
            "deviceId": envelope.deviceId,
            "keyId": envelope.keyId,
            "method": envelope.method,
            "registeredRoute": envelope.registeredRoute,
            "issuedAt": envelope.issuedAt,
            "expiresAt": envelope.expiresAt,
            "bodyDigest": envelope.bodyDigest,
        ]
        XCTAssertEqual(
            try DeviceAuthenticationProtocolV1.decodeEnrollmentTransport(
                JSONSerialization.data(withJSONObject: enrollment)
            )["messageType"] as? String,
            "interactive-claim-initiation"
        )
        XCTAssertEqual(
            try DeviceAuthenticationProtocolV1.decodeAuthenticationTransport(
                JSONSerialization.data(withJSONObject: authentication)
            )["registeredRoute"] as? String,
            "/agent/v1/authentication/session"
        )
        let enrollmentProof: [String: Any] = [
            "protocolVersion": 1,
            "claimId": envelope.challengeId,
            "proofKind": "enrollment-key-possession",
            "challenge": challenge,
            "challengeId": envelope.challengeId,
            "deviceId": envelope.deviceId,
            "keyId": envelope.keyId,
            "method": "POST",
            "registeredRoute": "/agent/v1/enrollment/complete",
            "issuedAt": envelope.issuedAt,
            "challengeExpiresAt": envelope.expiresAt,
            "bodyDigest": bodyDigest,
        ]
        var created = enrollmentProof
        created["messageType"] = "interactive-claim-created"
        created["claimSecret"] = challenge
        created["locatorCode"] = "01ABCDEF"
        created["verificationUri"] = "https://brewmdm.example/claim/01ABCDEF"
        created["expiresAt"] = envelope.expiresAt + 300
        XCTAssertEqual(
            try DeviceAuthenticationProtocolV1.decodeEnrollmentTransport(
                JSONSerialization.data(withJSONObject: created)
            )["messageType"] as? String,
            "interactive-claim-created"
        )
        var consumption = enrollmentProof
        consumption["messageType"] = "claim-consumption-challenge"
        XCTAssertEqual(
            try DeviceAuthenticationProtocolV1.decodeEnrollmentTransport(
                JSONSerialization.data(withJSONObject: consumption)
            )["messageType"] as? String,
            "claim-consumption-challenge"
        )
    }

    func testRawTransportRejectsUnknownFieldsAndNonregisteredTuple() throws {
        let enrollment: [String: Any] = [
            "messageType": "interactive-claim-initiation",
            "protocolVersion": 1,
            "proposedDeviceName": "Studio",
            "proposedPlacement": NSNull(),
            "publicKey": publicKey,
            "unknown": true,
        ]
        XCTAssertThrowsError(
            try DeviceAuthenticationProtocolV1.decodeEnrollmentTransport(
                JSONSerialization.data(withJSONObject: enrollment)
            )
        )
        let authentication: [String: Any] = [
            "messageType": "proof-challenge",
            "protocolVersion": 1,
            "proofKind": "device-session",
            "challenge": challenge,
            "challengeId": envelope.challengeId,
            "deviceId": envelope.deviceId,
            "keyId": envelope.keyId,
            "method": "POST",
            "registeredRoute": "/agent/v1/enrollment/complete",
            "issuedAt": envelope.issuedAt,
            "expiresAt": envelope.expiresAt,
            "bodyDigest": bodyDigest,
        ]
        XCTAssertThrowsError(
            try DeviceAuthenticationProtocolV1.decodeAuthenticationTransport(
                JSONSerialization.data(withJSONObject: authentication)
            )
        )
    }

    func testConsumesRepositoryValidVectorWithoutDerivingExpectedBytes() throws {
        let vector = try readVector("vectors/valid/device-authentication-v1.json")
        XCTAssertEqual(vector["domain"] as? String, "brewmdm.device-authentication")
        XCTAssertNoThrow(
            try DeviceAuthenticationProtocolV1.validateP256PublicKey(
                requiredString(vector, "publicKey")
            )
        )
        let envelopes = try XCTUnwrap(vector["envelopes"] as? [[String: Any]])
        XCTAssertEqual(
            try envelopes.map {
                [
                    try requiredString($0, "id"),
                    try requiredString(requiredObject($0, "envelope"), "registeredRoute"),
                ]
            },
            [
                ["enrollment-key-possession", "/agent/v1/enrollment/complete"],
                ["device-session", "/agent/v1/authentication/session"],
            ]
        )
        for item in envelopes {
            let itemId = try requiredString(item, "id")
            let itemEnvelope = try decodeEnvelope(requiredObject(item, "envelope"))
            let itemHex = try requiredString(item, "signedBytesHex")
            let itemSignature = try requiredString(item, "signature")
            let frames = try XCTUnwrap(item["frames"] as? [[String: Any]])
            XCTAssertEqual(frames.count, 12, itemId)
            XCTAssertEqual(
                frames.reduce(0) { $0 + 2 + ((try? requiredInteger($1, "length")) ?? 0) },
                itemHex.count / 2,
                itemId
            )
            XCTAssertEqual(
                try DeviceAuthenticationProtocolV1.buildSignedBytes(itemEnvelope).hex,
                itemHex,
                itemId
            )
            XCTAssertEqual(
                try DeviceAuthenticationProtocolV1.parseSignedBytes(Data(hex: itemHex)),
                itemEnvelope,
                itemId
            )
            XCTAssertEqual(
                Data(SHA256.hash(try Data(hex: itemHex))).hex,
                try requiredString(item, "signedBytesSha256Hex"),
                itemId
            )
            XCTAssertNoThrow(
                try DeviceAuthenticationProtocolV1.validateP1363Signature(itemSignature)
            )
            XCTAssertTrue(
                try DeviceAuthenticationProtocolV1.verifySignature(
                    publicKey: requiredString(vector, "publicKey"),
                    signature: itemSignature,
                    envelope: itemEnvelope
                ),
                itemId
            )

            var substitutions: [DeviceAuthenticationSignedEnvelopeV1] = []
            var substituted = itemEnvelope
            substituted.method = "PUT"
            substitutions.append(substituted)
            substituted = itemEnvelope
            substituted.registeredRoute = "/"
            substitutions.append(substituted)
            substituted = itemEnvelope
            substituted.bodyDigest = challenge
            substitutions.append(substituted)
            substituted = itemEnvelope
            if itemEnvelope.proofKind == .deviceSession {
                substituted.proofKind = .enrollmentKeyPossession
                substituted.registeredRoute = "/agent/v1/enrollment/complete"
            } else {
                substituted.proofKind = .deviceSession
                substituted.registeredRoute = "/agent/v1/authentication/session"
            }
            substitutions.append(substituted)
            for substitution in substitutions {
                XCTAssertFalse(
                    try DeviceAuthenticationProtocolV1.verifySignature(
                        publicKey: requiredString(vector, "publicKey"),
                        signature: itemSignature,
                        envelope: substitution
                    ),
                    "\(itemId) substitution"
                )
            }
        }
    }

    func testConsumesEverySharedInvalidVector() throws {
        let vector = try readVector("vectors/invalid/device-authentication-v1.json")
        let cases = try XCTUnwrap(vector["cases"] as? [[String: Any]])
        let expectedIds: Set<String> = [
            "padded-base64url",
            "compressed-sec1-key",
            "wrong-sec1-prefix",
            "off-curve-sec1-key",
            "der-signature",
            "zero-r-signature",
            "r-equals-order-signature",
            "zero-s-signature",
            "s-equals-order-signature",
            "high-s-signature",
            "truncated-frame",
            "trailing-frame-byte",
            "ambiguous-domain-length",
            "proof-kind-substitution",
            "challenge-substitution",
            "challenge-id-substitution",
            "device-id-substitution",
            "key-id-substitution",
            "method-substitution",
            "route-substitution",
            "issued-at-substitution",
            "expires-at-substitution",
            "body-digest-substitution",
            "expiry-equality",
            "raw-duplicate-decoded-key",
            "raw-unpaired-surrogate",
            "raw-invalid-utf8",
            "raw-authentication-over-limit",
            "raw-depth-at-limit",
            "raw-depth-over-limit",
            "raw-nodes-at-limit",
            "raw-nodes-over-limit",
            "verification-uri-bare-scheme",
            "verification-uri-ascii-space",
        ]
        XCTAssertEqual(Set(try cases.map { try requiredString($0, "id") }), expectedIds)
        let baseline = try Data(hex: signedHex)

        for vectorCase in cases {
            let id = try requiredString(vectorCase, "id")
            switch try requiredString(vectorCase, "operation") {
            case "validate-public-key":
                XCTAssertThrowsError(
                    try DeviceAuthenticationProtocolV1.validateP256PublicKey(
                        requiredString(vectorCase, "value")
                    ),
                    id
                )
            case "validate-signature":
                XCTAssertThrowsError(
                    try DeviceAuthenticationProtocolV1.validateP1363Signature(
                        requiredString(vectorCase, "value")
                    ),
                    id
                )
            case "decode-base64url":
                XCTAssertThrowsError(
                    try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
                        requiredString(vectorCase, "value"),
                        expectedByteCount: requiredInteger(vectorCase, "expectedByteCount")
                    ),
                    id
                )
            case "parse-signed-bytes":
                XCTAssertThrowsError(
                    try DeviceAuthenticationProtocolV1.parseSignedBytes(
                        Data(hex: requiredString(vectorCase, "valueHex"))
                    ),
                    id
                )
            case "substitute":
                var substituted = envelope
                let field = try requiredString(vectorCase, "field")
                if field == "proofKind" {
                    substituted.proofKind = try XCTUnwrap(
                        DeviceAuthenticationProofKindV1(
                            rawValue: requiredString(vectorCase, "value")
                        )
                    )
                } else if field == "challenge" {
                    substituted.challenge = try requiredString(vectorCase, "value")
                } else if field == "challengeId" {
                    substituted.challengeId = try requiredString(vectorCase, "value")
                } else if field == "deviceId" {
                    substituted.deviceId = try requiredString(vectorCase, "value")
                } else if field == "keyId" {
                    substituted.keyId = try requiredString(vectorCase, "value")
                } else if field == "method" {
                    substituted.method = try requiredString(vectorCase, "value")
                } else if field == "registeredRoute" {
                    substituted.registeredRoute = try requiredString(vectorCase, "value")
                } else if field == "issuedAt" {
                    substituted.issuedAt = UInt64(try requiredInteger(vectorCase, "value"))
                } else if field == "expiresAt" {
                    substituted.expiresAt = UInt64(try requiredInteger(vectorCase, "value"))
                } else if field == "bodyDigest" {
                    substituted.bodyDigest = try requiredString(vectorCase, "value")
                } else {
                    return XCTFail("\(id): unknown substitution field \(field)")
                }
                if let candidate = try? DeviceAuthenticationProtocolV1.buildSignedBytes(substituted) {
                    XCTAssertNotEqual(
                        candidate,
                        baseline,
                        id
                    )
                }
            case "expiry-equality":
                var invalid = envelope
                invalid.expiresAt = invalid.issuedAt
                XCTAssertThrowsError(
                    try DeviceAuthenticationProtocolV1.buildSignedBytes(invalid),
                    id
                )
            case "decode-authentication-raw", "decode-enrollment-raw":
                let source = try requiredObject(vectorCase, "source")
                let expectedError = try requiredString(vectorCase, "expectedError")
                let bytes: Data
                switch try requiredString(source, "kind") {
                case "raw-file":
                    bytes = try readRawVector(requiredString(source, "file"))
                case "hex-bytes":
                    bytes = try Data(hex: requiredString(source, "hex"))
                case "generated-spaces":
                    bytes = Data(
                        repeating: 0x20,
                        count: try requiredInteger(source, "encodedBytes")
                    )
                case "nested-arrays":
                    let depth = try requiredInteger(source, "depth")
                    bytes = Data(
                        (String(repeating: "[", count: depth)
                            + "null"
                            + String(repeating: "]", count: depth)).utf8)
                case "flat-zero-array":
                    let scalarNodes = try requiredInteger(source, "scalarNodes")
                    bytes = Data(("[" + Array(repeating: "0", count: scalarNodes).joined(separator: ",") + "]").utf8)
                default:
                    return XCTFail("\(id): unknown raw source")
                }
                do {
                    _ =
                        try
                        (requiredString(vectorCase, "operation") == "decode-authentication-raw"
                        ? DeviceAuthenticationProtocolV1.decodeAuthenticationTransport(bytes)
                        : DeviceAuthenticationProtocolV1.decodeEnrollmentTransport(bytes))
                    XCTFail("\(id): expected raw transport rejection")
                } catch {
                    XCTAssertEqual(
                        (error as? DeviceAuthenticationProtocolError)?.rawValue,
                        expectedError,
                        id
                    )
                }
            case "reject-verification-uri":
                let created: [String: Any] = [
                    "messageType": "interactive-claim-created",
                    "protocolVersion": 1,
                    "claimId": envelope.challengeId,
                    "claimSecret": challenge,
                    "locatorCode": "01ABCDEF",
                    "verificationUri": try requiredString(vectorCase, "value"),
                    "expiresAt": envelope.expiresAt + 300,
                    "proofKind": "enrollment-key-possession",
                    "challenge": challenge,
                    "challengeId": envelope.challengeId,
                    "deviceId": envelope.deviceId,
                    "keyId": envelope.keyId,
                    "method": "POST",
                    "registeredRoute": "/agent/v1/enrollment/complete",
                    "issuedAt": envelope.issuedAt,
                    "challengeExpiresAt": envelope.expiresAt,
                    "bodyDigest": bodyDigest,
                ]
                do {
                    _ = try DeviceAuthenticationProtocolV1.decodeEnrollmentTransport(
                        JSONSerialization.data(withJSONObject: created)
                    )
                    XCTFail("\(id): expected verification URI rejection")
                } catch {
                    XCTAssertEqual(
                        (error as? DeviceAuthenticationProtocolError)?.rawValue,
                        try requiredString(vectorCase, "expectedError"),
                        id
                    )
                }
            default:
                XCTFail("\(id): unknown operation")
            }
        }
    }

    private func readVector(_ relativePath: String) throws -> [String: Any] {
        var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<3 { root.deleteLastPathComponent() }
        let data = try Data(contentsOf: root.appendingPathComponent(relativePath))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func readRawVector(_ file: String) throws -> Data {
        var root = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        for _ in 0..<3 { root.deleteLastPathComponent() }
        return try Data(
            contentsOf: root.appendingPathComponent("vectors/invalid").appendingPathComponent(file)
        )
    }

    private func decodeEnvelope(_ value: [String: Any]) throws
        -> DeviceAuthenticationSignedEnvelopeV1
    {
        let kind = try XCTUnwrap(
            DeviceAuthenticationProofKindV1(rawValue: requiredString(value, "proofKind"))
        )
        return DeviceAuthenticationSignedEnvelopeV1(
            proofKind: kind,
            challenge: try requiredString(value, "challenge"),
            challengeId: try requiredString(value, "challengeId"),
            deviceId: try requiredString(value, "deviceId"),
            keyId: try requiredString(value, "keyId"),
            method: try requiredString(value, "method"),
            registeredRoute: try requiredString(value, "registeredRoute"),
            issuedAt: UInt64(try requiredInteger(value, "issuedAt")),
            expiresAt: UInt64(try requiredInteger(value, "expiresAt")),
            bodyDigest: try requiredString(value, "bodyDigest")
        )
    }

    private func requiredObject(_ value: [String: Any], _ key: String) throws -> [String: Any] {
        try XCTUnwrap(value[key] as? [String: Any], "missing object \(key)")
    }

    private func requiredString(_ value: [String: Any], _ key: String) throws -> String {
        try XCTUnwrap(value[key] as? String, "missing string \(key)")
    }

    private func requiredInteger(_ value: [String: Any], _ key: String) throws -> Int {
        try XCTUnwrap(value[key] as? NSNumber, "missing integer \(key)").intValue
    }
}

extension Data {
    fileprivate init(hex: String) throws {
        guard hex.count.isMultiple(of: 2) else { throw HexError.invalid }
        self.init()
        reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else { throw HexError.invalid }
            append(byte)
            index = next
        }
    }

    fileprivate var hex: String { map { String(format: "%02x", $0) }.joined() }
}

private enum HexError: Error { case invalid }
