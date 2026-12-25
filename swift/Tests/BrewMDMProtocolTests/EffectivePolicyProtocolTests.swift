import Foundation
import XCTest

@testable import BrewMDMProtocol

final class EffectivePolicyProtocolTests: XCTestCase {
    private let instanceId = "00112233-4455-6677-8899-aabbccddeeff"
    private let deviceId = "10213243-5465-7687-98a9-bacbdcedfe0f"

    func testCanonicalPayloadIsByteStableAndNumberFree() throws {
        let payload = policyPayload()

        XCTAssertEqual(
            String(decoding: try EffectivePolicyProtocolV2.canonicalPayloadBytes(payload), as: UTF8.self),
            #"{"casks":{"admission":"allowlist","allowed":["homebrew/cask/iterm2"],"prohibited":[],"required":[]},"formulae":{"admission":"open","allowed":[],"prohibited":["homebrew/core/wget"],"required":["homebrew/core/git"]},"schemaRevision":"brewmdm.effective-policy/v2"}"#
        )
    }

    func testCanonicalUpgradeSafetyEscapesTargetVersionAsJSONString() throws {
        var payload = policyPayload()
        let targetVersion = "2.0\"beta\\candidate\n1"
        payload.upgradeSafety = EffectivePolicyEnvelopeV2UpgradeSafety(
            quietHours: EffectivePolicyEnvelopeV2UpgradeSafetyQuietHours(
                startMinute: 60,
                endMinute: 120,
                timeZone: "Europe/London"
            ),
            packages: [
                EffectivePolicyEnvelopeV2UpgradeSafetyPackage(
                    package: EffectivePolicyEnvelopeV2PackageReference(
                        kind: .formula,
                        identity: "homebrew/core/git"
                    ),
                    targetVersion: targetVersion,
                    upgradeRequirementId: "00112233-4455-6677-8899-aabbccddeeff",
                    deadlineAt: 1_785_753_600,
                    blockingBehavior: .proceed,
                    blockingProcesses: []
                )
            ]
        )

        let canonical = try EffectivePolicyProtocolV2.canonicalPayloadBytes(payload)
        let object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: canonical) as? [String: Any]
        )
        let upgradeSafety = try XCTUnwrap(object["upgradeSafety"] as? [String: Any])
        let packages = try XCTUnwrap(upgradeSafety["packages"] as? [[String: Any]])

        XCTAssertEqual(packages.first?["targetVersion"] as? String, targetVersion)
        XCTAssertTrue(
            String(decoding: canonical, as: UTF8.self).contains(
                "\"deadlineAt\":1785753600,\"package\":{\"identity\":\"homebrew/core/git\",\"kind\":\"formula\"},\"targetVersion\":\"2.0\\\"beta\\\\candidate\\n1\",\"upgradeRequirementId\""
            )
        )
    }

    func testUpgradeSafetyDecodeMapsDecoderFailuresToInvalidPolicy() throws {
        let data = Data(
            #"{"schemaRevision":"brewmdm.effective-policy/v2","formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"upgradeSafety":{"quietHours":{"startMinute":0,"endMinute":0,"timeZone":"UTC"},"packages":[{"package":{"kind":"formula","identity":"homebrew/core/git"},"targetVersion":"1","upgradeRequirementId":"00112233-4455-6677-8899-aabbccddeeff","deadlineAt":null,"blockingBehavior":7,"blockingProcesses":[]}]}}"#
                .utf8)

        XCTAssertThrowsError(try EffectivePolicyProtocolV2.decodePayload(from: data)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .invalidPolicy)
        }
    }

    func testSharedCanonicalQuotingVectorIsRFC8785ByteForByte() throws {
        let vector = try policyVector()
        let quoting = try vectorObject(vector, "canonicalQuoting")
        let cases = try XCTUnwrap(quoting["cases"] as? [[String: Any]], "missing canonicalQuoting cases")
        XCTAssertEqual(cases.count, 17)
        let base = try vectorObject(try vectorObject(vector, "upgradeSafetyCanonicalization"), "payload")
        for entry in cases {
            let id = try vectorString(entry, "id")
            var object = base
            var upgradeSafety = try vectorObject(object, "upgradeSafety")
            var packages = try XCTUnwrap(upgradeSafety["packages"] as? [[String: Any]], id)
            packages[0]["targetVersion"] = try vectorString(entry, "targetVersion")
            upgradeSafety["packages"] = packages
            object["upgradeSafety"] = upgradeSafety
            let payload = try EffectivePolicyProtocolV2.decodePayload(
                from: JSONSerialization.data(withJSONObject: object)
            )
            let canonical = try EffectivePolicyProtocolV2.canonicalPayloadBytes(payload)

            XCTAssertEqual(
                String(decoding: canonical, as: UTF8.self), try vectorString(entry, "canonicalPayload"), id
            )
            XCTAssertEqual(UInt64(canonical.count), try vectorUInt64(entry, "canonicalPayloadLength"), id)
            XCTAssertEqual(
                EffectivePolicyProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(canonical))),
                try vectorString(entry, "canonicalPayloadSha256"),
                id
            )
        }
    }

    func testSharedCanonicalQuotingVectorHoldsForTheV3Writer() throws {
        let vector = try policyVector()
        let cases = try XCTUnwrap(
            try vectorObject(vector, "canonicalQuoting")["cases"] as? [[String: Any]], "missing canonicalQuoting cases"
        )
        XCTAssertEqual(cases.count, 17)
        let base = try vectorObject(try vectorObject(vector, "upgradeSafetyCanonicalization"), "payload")
        for entry in cases {
            let id = try vectorString(entry, "id")
            var object = base
            object["schemaRevision"] = "brewmdm.effective-policy/v3"
            var upgradeSafety = try vectorObject(object, "upgradeSafety")
            var packages = try XCTUnwrap(upgradeSafety["packages"] as? [[String: Any]], id)
            packages[0]["targetVersion"] = try vectorString(entry, "targetVersion")
            upgradeSafety["packages"] = packages
            object["upgradeSafety"] = upgradeSafety
            let payload = try JSONDecoder().decode(
                EffectivePolicyPayloadV3.self, from: JSONSerialization.data(withJSONObject: object)
            )
            let canonical = try VersionLockProtocolV1.canonicalEffectivePolicyPayloadV3(payload)
            // The v3 canonical payload differs from v2 only in its schemaRevision value.
            let expected = try vectorString(entry, "canonicalPayload").replacingOccurrences(
                of: "\"schemaRevision\":\"brewmdm.effective-policy/v2\"",
                with: "\"schemaRevision\":\"brewmdm.effective-policy/v3\""
            )
            XCTAssertNotEqual(expected, try vectorString(entry, "canonicalPayload"), id)
            XCTAssertEqual(String(decoding: canonical, as: UTF8.self), expected, id)
        }
    }

    func testSharedUpgradeSafetyCanonicalizationAndInvalidPayload() throws {
        let vector = try policyVector()
        let sample = try vectorObject(vector, "upgradeSafetyCanonicalization")
        let payloadObject = try vectorObject(sample, "payload")
        let payload = try EffectivePolicyProtocolV2.decodePayload(
            from: JSONSerialization.data(withJSONObject: payloadObject)
        )
        let canonical = try EffectivePolicyProtocolV2.canonicalPayloadBytes(payload)

        XCTAssertEqual(payload.schemaRevision, "brewmdm.effective-policy/v2")
        XCTAssertEqual(String(decoding: canonical, as: UTF8.self), try vectorString(sample, "canonicalPayload"))
        XCTAssertEqual(UInt64(canonical.count), try vectorUInt64(sample, "canonicalPayloadLength"))
        XCTAssertEqual(
            EffectivePolicyProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(canonical))),
            try vectorString(sample, "canonicalPayloadSha256")
        )

        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let invalidData = try Data(
            contentsOf: root.appendingPathComponent("vectors/invalid/effective-policy-v2.json")
        )
        let invalidCorpus = try XCTUnwrap(
            JSONSerialization.jsonObject(with: invalidData) as? [String: Any]
        )
        let invalidPayloads = try vectorObject(invalidCorpus, "payloads")
        for name in [
            "upgrade-safety-blocking-behavior-unknown",
            "upgrade-safety-packages-null",
            "upgrade-safety-blocking-processes-null",
        ] {
            let invalidPayload = try vectorObject(invalidPayloads, name)
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV2.decodePayload(
                    from: JSONSerialization.data(withJSONObject: invalidPayload)
                ),
                name
            ) { error in
                XCTAssertEqual(error as? EffectivePolicyProtocolError, .invalidPolicy)
            }
        }
    }

    func testSignedFrameBindsEveryEnvelopeAndCanonicalPayloadBoundary() throws {
        let envelope = policyEnvelope()
        let baseline = try EffectivePolicyProtocolV2.buildSignedBytes(envelope)

        var substitutions: [EffectivePolicyEnvelopeV2] = []
        var value = envelope
        value.instanceId = deviceId
        substitutions.append(value)
        value = envelope
        value.deviceId = instanceId
        substitutions.append(value)
        value = envelope
        value.baselineRevision += 1
        substitutions.append(value)
        value = envelope
        value.effectiveRevision += 1
        substitutions.append(value)
        value = envelope
        value.signingKeyEpoch += 1
        value.signatures[0].epoch += 1
        substitutions.append(value)
        value = envelope
        value.issuedAt += 1
        substitutions.append(value)

        for substitution in substitutions {
            XCTAssertNotEqual(try EffectivePolicyProtocolV2.buildSignedBytes(substitution), baseline)
        }
        value = envelope
        value.canonicalPayloadSha256 = String(repeating: "A", count: 43)
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.buildSignedBytes(value))
        value = envelope
        value.canonicalPayloadLength += 1
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.buildSignedBytes(value))
    }

    func testVerifierRequiresCurrentEpochSignatureAndRejectsOldOnly() throws {
        let policyRoot =
            "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW"
            + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
        var envelope = policyEnvelope()
        envelope.signatures = [
            EffectivePolicySignatureV2(epoch: 6, signature: String(repeating: "A", count: 86))
        ]

        XCTAssertThrowsError(
            try EffectivePolicyProtocolV2.verifyEffectivePolicy(
                envelope,
                policyRootPublicKey: policyRoot
            )
        )
    }

    func testBootstrapAndTransitionRequireCallerBoundMonotonicTrustInputs() throws {
        let root =
            "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW"
            + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
        let fingerprint = try EffectivePolicyProtocolV2.keyFingerprint(root)
        let context = PolicyTrustBootstrapContextV2(
            instanceId: instanceId,
            deviceId: deviceId,
            activeDeviceKeyFingerprint: fingerprint,
            deviceAuthorityVersion: 4,
            canonicalOrigin: "https://mdm.example.test",
            expectedPolicyKeyEpoch: 7
        )
        var bootstrap = PolicyTrustBootstrapV2(
            instanceId: instanceId,
            deviceId: deviceId,
            deviceKeyFingerprint: fingerprint,
            deviceAuthorityVersion: 4,
            canonicalOrigin: "https://mdm.example.test",
            policyKeyEpoch: 7,
            policyRootPublicKey: root,
            policyRootFingerprint: fingerprint,
            signature: String(repeating: "A", count: 86)
        )
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.verifyBootstrap(bootstrap, context: context))
        bootstrap.policyKeyEpoch = 6
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.verifyBootstrap(bootstrap, context: context))
        bootstrap.policyKeyEpoch = 7
        bootstrap.canonicalOrigin = "https://mdm.example.test:443"
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.buildBootstrapBytes(bootstrap))
        bootstrap.canonicalOrigin = "https://mdm.example.test:08080"
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.buildBootstrapBytes(bootstrap))
    }

    func testLiteralCrossLanguageEnvelopeBootstrapAndTransitionVectorsVerify() throws {
        let vector = try policyVector()
        let bundle = try vectorObject(vector, "bundle")
        let envelope = try EffectivePolicyProtocolV2.decodeEffectivePolicyEnvelope(
            from: JSONSerialization.data(withJSONObject: bundle)
        )
        let root = try vectorString(vector, "rootPublicKey")
        XCTAssertEqual(
            try EffectivePolicyProtocolV2.buildSignedBytes(envelope).hexadecimalString,
            try vectorString(try vectorObject(vector, "signedEnvelope"), "signedBytesHex")
        )
        XCTAssertTrue(try EffectivePolicyProtocolV2.verifyEffectivePolicy(envelope, policyRootPublicKey: root))

        let bootstrapObject = try vectorObject(vector, "bootstrap")
        let bootstrap = try EffectivePolicyProtocolV2.decodeBootstrap(from: JSONSerialization.data(withJSONObject: bootstrapObject))
        let pinned = try EffectivePolicyProtocolV2.verifyBootstrap(
            bootstrap,
            context: PolicyTrustBootstrapContextV2(
                instanceId: instanceId,
                deviceId: deviceId,
                activeDeviceKeyFingerprint: try vectorString(bootstrapObject, "deviceKeyFingerprint"),
                deviceAuthorityVersion: 9,
                canonicalOrigin: "https://control.brewmdm.example",
                expectedPolicyKeyEpoch: 3
            )
        )
        XCTAssertEqual(pinned.policyRootPublicKey, root)
        XCTAssertEqual(pinned.deviceId, deviceId)

        let transition = try EffectivePolicyProtocolV2.decodeTransition(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "transition"))
        )
        XCTAssertEqual(
            try EffectivePolicyProtocolV2.buildTransitionBytes(transition).hexadecimalString,
            try vectorString(try vectorObject(vector, "transitionSignedBytes"), "rootSignedBytesHex")
        )
        let postTransition = try EffectivePolicyProtocolV2.verifyTransition(transition, pinned: pinned)
        XCTAssertEqual(postTransition.policyKeyEpoch, 4)
        XCTAssertEqual(postTransition.deviceId, deviceId)
    }

    func testSplitOriginBootstrapRequiresLocalAPIContextDespiteValidSignatures() throws {
        let vector = try policyVector()
        let split = try vectorObject(vector, "splitOriginBootstrap")
        let cases = try XCTUnwrap(split["cases"] as? [[String: Any]])
        XCTAssertFalse(cases.isEmpty)
        // Fixed local signed-binding context, never learned from response/approval URI.
        let context = PolicyTrustBootstrapContextV2(
            instanceId: instanceId,
            deviceId: deviceId,
            activeDeviceKeyFingerprint: "H4b9N5Y3edC-Hkk-S0DCgh9EK_QTth1dsZWowRfAQU0",
            deviceAuthorityVersion: 9,
            canonicalOrigin: "https://device.brewmdm.example",
            expectedPolicyKeyEpoch: 3
        )
        for entry in cases {
            let bootstrap = try EffectivePolicyProtocolV2.decodeBootstrap(
                from: JSONSerialization.data(withJSONObject: try vectorObject(entry, "bootstrap"))
            )
            let signedBytes = try EffectivePolicyProtocolV2.buildBootstrapBytes(bootstrap)
            XCTAssertEqual(signedBytes.hexadecimalString, try vectorString(entry, "signedBytesHex"))
            // Raw signature validity is not context authority. The positive context
            // below validates that each negative is genuinely signed, not tampered.
            var matchingContext = context
            matchingContext.canonicalOrigin = bootstrap.canonicalOrigin
            _ = try EffectivePolicyProtocolV2.verifyBootstrap(bootstrap, context: matchingContext)
            let accepted = try XCTUnwrap(entry["accepted"] as? Bool)
            if accepted {
                _ = try EffectivePolicyProtocolV2.verifyBootstrap(bootstrap, context: context)
                for origin in [
                    "https://control.brewmdm.example",
                    "https://foreign.brewmdm.example",
                    "https://device.brewmdm.example:8443",
                ] {
                    var wrongContext = context
                    wrongContext.canonicalOrigin = origin
                    XCTAssertThrowsError(try EffectivePolicyProtocolV2.verifyBootstrap(bootstrap, context: wrongContext)) { error in
                        XCTAssertEqual(error as? EffectivePolicyProtocolError, .invalidTrust)
                    }
                }
            } else {
                XCTAssertThrowsError(try EffectivePolicyProtocolV2.verifyBootstrap(bootstrap, context: context)) { error in
                    XCTAssertEqual(error as? EffectivePolicyProtocolError, .invalidTrust)
                }
            }
        }
    }

    func testPinnedTrustVerificationBindsInstanceEpochAndCurrentRoot() throws {
        let vector = try policyVector()
        let envelope = try EffectivePolicyProtocolV2.decodeEffectivePolicyEnvelope(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "bundle"))
        )
        let pinnedVector = try vectorObject(vector, "pinnedTrust")
        let pinned = PolicyPinnedTrustV2(
            instanceId: try vectorString(pinnedVector, "instanceId"),
            deviceId: try vectorString(pinnedVector, "deviceId"),
            policyKeyEpoch: try vectorUInt64(pinnedVector, "policyKeyEpoch"),
            policyRootPublicKey: try vectorString(pinnedVector, "policyRootPublicKey"),
            policyRootFingerprint: try vectorString(pinnedVector, "policyRootFingerprint")
        )
        XCTAssertTrue(try EffectivePolicyProtocolV2.verifyEffectivePolicy(envelope, pinned: pinned))

        let postTransitionVector = try vectorObject(vector, "postTransitionTrust")
        let transitioned = PolicyPinnedTrustV2(
            instanceId: try vectorString(postTransitionVector, "instanceId"),
            deviceId: try vectorString(postTransitionVector, "deviceId"),
            policyKeyEpoch: try vectorUInt64(postTransitionVector, "policyKeyEpoch"),
            policyRootPublicKey: try vectorString(postTransitionVector, "policyRootPublicKey"),
            policyRootFingerprint: try vectorString(postTransitionVector, "policyRootFingerprint")
        )
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.verifyEffectivePolicy(envelope, pinned: transitioned))
        var wrongInstance = pinned
        wrongInstance.instanceId = deviceId
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.verifyEffectivePolicy(envelope, pinned: wrongInstance))
        var wrongDevice = pinned
        wrongDevice.deviceId = instanceId
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.verifyEffectivePolicy(envelope, pinned: wrongDevice))
    }

    func testTransitionValidationRequiresExactlyNextEpochAndMatchingNextFingerprint() throws {
        let vector = try policyVector()
        var transition = try EffectivePolicyProtocolV2.decodeTransition(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "transition"))
        )
        transition.nextKeyEpoch = transition.currentKeyEpoch + 2
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.buildTransitionBytes(transition))

        transition = try EffectivePolicyProtocolV2.decodeTransition(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "transition"))
        )
        transition.nextKeyFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.buildTransitionBytes(transition))
    }

    func testTransitionRejectsAReusedPinnedRootBeforeSignatureVerification() throws {
        let vector = try policyVector()
        var transition = try EffectivePolicyProtocolV2.decodeTransition(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "transition"))
        )
        let pinned = PolicyPinnedTrustV2(
            instanceId: instanceId,
            deviceId: deviceId,
            policyKeyEpoch: 3,
            policyRootPublicKey: try vectorString(vector, "rootPublicKey"),
            policyRootFingerprint: try vectorString(vector, "rootFingerprint")
        )
        transition.nextPolicyRootPublicKey = pinned.policyRootPublicKey
        transition.nextKeyFingerprint = pinned.policyRootFingerprint

        XCTAssertThrowsError(try EffectivePolicyProtocolV2.verifyTransition(transition, pinned: pinned)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .invalidTransition)
        }
    }

    func testCanonicalOriginRequiresFrozenHostAndPortGrammar() throws {
        let template = try EffectivePolicyProtocolV2.decodeBootstrap(
            from: JSONSerialization.data(
                withJSONObject: try vectorObject(try policyVector(), "bootstrap")
            ))
        func bootstrap(origin: String) -> PolicyTrustBootstrapV2 {
            var value = template
            value.canonicalOrigin = origin
            return value
        }
        let rootURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let limits = try XCTUnwrap(
            JSONSerialization.jsonObject(
                with: Data(contentsOf: rootURL.appendingPathComponent("schema/effective-policy-limits.v1.json"))
            ) as? [String: Any])
        let maximum = try XCTUnwrap(limits["canonicalOriginUtf8Bytes"] as? Int)
        XCTAssertEqual(EffectivePolicyV2Generated.canonicalOriginUtf8Bytes, maximum)
        let prefix =
            "https://" + String(repeating: "a", count: 63) + "."
            + String(repeating: "b", count: 63) + "." + String(repeating: "c", count: 63) + "."
        for delta in [-1, 0, 1] {
            let origin = prefix + String(repeating: "d", count: maximum + delta - prefix.utf8.count)
            XCTAssertEqual(EffectivePolicyProtocolV2.isCanonicalHTTPSOrigin(origin), delta <= 0)
            if delta <= 0 {
                _ = try EffectivePolicyProtocolV2.buildBootstrapBytes(bootstrap(origin: origin))
            } else {
                XCTAssertThrowsError(try EffectivePolicyProtocolV2.buildBootstrapBytes(bootstrap(origin: origin)))
            }
        }
        XCTAssertTrue(EffectivePolicyProtocolV2.isCanonicalHTTPSOrigin("https://device.brewmdm.example"))
        XCTAssertTrue(EffectivePolicyProtocolV2.isCanonicalHTTPSOrigin("https://device.brewmdm.example:8443"))
        XCTAssertFalse(EffectivePolicyProtocolV2.isCanonicalHTTPSOrigin("https://mdm.example.test:443"))
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.buildBootstrapBytes(bootstrap(origin: "https://mdm.example.test:443")))
        for invalid in [
            "https://mdm.example.test:0443",
            "https://mdm..example.test",
            "https://-mdm.example.test",
            "https://mdm-.example.test",
            "https://mdm.example.test:",
            "https://mdm.example.test:65536",
        ] {
            XCTAssertFalse(EffectivePolicyProtocolV2.isCanonicalHTTPSOrigin(invalid), invalid)
            XCTAssertThrowsError(try EffectivePolicyProtocolV2.buildBootstrapBytes(bootstrap(origin: invalid)), invalid)
        }
    }

    func testByteFirstRawIngressRejectsMalformedAndLimitCases() throws {
        let encoded = try JSONEncoder().encode(policyPayload())
        XCTAssertEqual(try EffectivePolicyProtocolV2.decodePayload(from: encoded), policyPayload())

        var bom = Data([0xEF, 0xBB, 0xBF])
        bom.append(encoded)
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.decodePayload(from: bom))
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV2.decodePayload(
                from: Data(#"{"schemaRevision":"brewmdm.effective-policy/v2","schemaRevision":"brewmdm.effective-policy/v2"}"#.utf8)
            )
        )
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV2.decodePayload(from: Data(#"{"x":"\ud800"}"#.utf8))
        )
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV2.decodePayload(from: Data(repeating: 0x20, count: 1_048_577))
        )
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV2.decodePayload(from: Data("[[[[[[[[[null]]]]]]]]]".utf8))
        )
    }

    func testRefusesNonCanonicalIntegersAndEscapedMemberNames() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let invalidData = try Data(
            contentsOf: root.appendingPathComponent("vectors/invalid/effective-policy-v2.json")
        )
        let invalidCorpus = try XCTUnwrap(
            JSONSerialization.jsonObject(with: invalidData) as? [String: Any]
        )
        let invalidCases = try XCTUnwrap(invalidCorpus["cases"] as? [[String: Any]])
        var executed = 0
        for entry in invalidCases {
            guard (entry["operation"] as? String) == "decode-effective-policy-raw",
                let source = entry["source"] as? [String: Any],
                (source["kind"] as? String) == "literal-utf8"
            else { continue }
            let id = try vectorString(entry, "id")
            let text = try vectorString(source, "text")
            let expectedError = try XCTUnwrap(
                EffectivePolicyProtocolError(rawValue: try vectorString(entry, "expectedError")),
                id
            )
            executed += 1
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV2.decodeEffectivePolicyEnvelope(from: Data(text.utf8)),
                id
            ) { error in
                XCTAssertEqual(error as? EffectivePolicyProtocolError, expectedError, id)
            }
        }
        XCTAssertEqual(executed, 7)

        func replaceOnce(_ raw: Data, _ from: String, with to: String, file: StaticString = #filePath, line: UInt = #line) throws -> Data {
            var text = String(decoding: raw, as: UTF8.self)
            XCTAssertEqual(text.components(separatedBy: from).count - 1, 1, from, file: file, line: line)
            let range = try XCTUnwrap(text.range(of: from), file: file, line: line)
            text.replaceSubrange(range, with: to)
            return Data(text.utf8)
        }

        let vector = try policyVector()
        let options: JSONSerialization.WritingOptions = [.sortedKeys, .withoutEscapingSlashes]

        let bundleRaw = try JSONSerialization.data(
            withJSONObject: try vectorObject(vector, "bundle"), options: options
        )
        XCTAssertNoThrow(try EffectivePolicyProtocolV2.decodeEffectivePolicyEnvelope(from: bundleRaw))
        let escapedValue = try replaceOnce(
            bundleRaw,
            "\"schemaRevision\":\"brewmdm.effective-policy/v2\"",
            with: "\"schemaRevision\":\"brewmdm.\\u0065ffective-policy/v2\""
        )
        XCTAssertNoThrow(try EffectivePolicyProtocolV2.decodeEffectivePolicyEnvelope(from: escapedValue))

        let payloadRaw = try JSONSerialization.data(
            withJSONObject: try vectorObject(try vectorObject(vector, "upgradeSafetyCanonicalization"), "payload"),
            options: options
        )
        XCTAssertNoThrow(try EffectivePolicyProtocolV2.decodePayload(from: payloadRaw))
        for (from, to) in [
            ("\"startMinute\":60", "\"startMinute\":60.0"),
            ("\"startMinute\":60", "\"startMinute\":60e0"),
            ("\"startMinute\":60", "\"startMinute\":-0"),
            ("\"deadlineAt\":1785753600", "\"deadlineAt\":1785753600.0"),
            ("\"schemaRevision\":", "\"\\u0073chemaRevision\":"),
            ("\"startMinute\":60", "\"\\u0073tartMinute\":60"),
        ] {
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV2.decodePayload(from: try replaceOnce(payloadRaw, from, with: to)),
                to
            ) { error in
                XCTAssertEqual(error as? EffectivePolicyProtocolError, .invalidJSON, to)
            }
        }

        let bootstrapRaw = try JSONSerialization.data(
            withJSONObject: try vectorObject(vector, "bootstrap"), options: options
        )
        XCTAssertNoThrow(try EffectivePolicyProtocolV2.decodeBootstrap(from: bootstrapRaw))
        for (from, to) in [
            ("\"deviceAuthorityVersion\":9", "\"deviceAuthorityVersion\":9.0"),
            ("\"policyKeyEpoch\":3", "\"policyKeyEpoch\":3e0"),
            ("\"policyKeyEpoch\":3", "\"\\u0070olicyKeyEpoch\":3"),
        ] {
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV2.decodeBootstrap(from: try replaceOnce(bootstrapRaw, from, with: to)),
                to
            ) { error in
                XCTAssertEqual(error as? EffectivePolicyProtocolError, .invalidJSON, to)
            }
        }

        let transitionRaw = try JSONSerialization.data(
            withJSONObject: try vectorObject(vector, "transition"), options: options
        )
        XCTAssertNoThrow(try EffectivePolicyProtocolV2.decodeTransition(from: transitionRaw))
        for (from, to) in [
            ("\"currentKeyEpoch\":3", "\"currentKeyEpoch\":3.0"),
            ("\"nextKeyEpoch\":4", "\"nextKeyEpoch\":4e0"),
            ("\"nextKeyEpoch\":4", "\"\\u006eextKeyEpoch\":4"),
        ] {
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV2.decodeTransition(from: try replaceOnce(transitionRaw, from, with: to)),
                to
            ) { error in
                XCTAssertEqual(error as? EffectivePolicyProtocolError, .invalidJSON, to)
            }
        }
    }

    func testEvaluatorSeparatesFormulaeAndCasksAndNeverPermitsLocalPaths() throws {
        let payload = policyPayload()

        XCTAssertEqual(
            try EffectivePolicyProtocolV2.evaluate(
                payload,
                input: PolicyEvaluationInputV2(
                    formulae: ["homebrew/core/git", "homebrew/core/wget"],
                    casks: ["homebrew/cask/iterm2"],
                    requestedFormulae: ["homebrew/core/git"],
                    requestedCasks: ["homebrew/cask/iterm2"],
                    containsLocalPathInstall: false
                )
            ),
            PolicyEvaluationResultV2(
                prohibitedFormulae: ["homebrew/core/wget"],
                prohibitedCasks: [],
                missingRequiredFormulae: [],
                missingRequiredCasks: [],
                deniedFormulae: [],
                deniedCasks: [],
                localPathInstallDenied: false
            )
        )
        let denied = try EffectivePolicyProtocolV2.evaluate(
            payload,
            input: PolicyEvaluationInputV2(
                formulae: ["homebrew/core/git"],
                casks: [],
                requestedFormulae: ["/tmp/evil.rb"],
                requestedCasks: [],
                containsLocalPathInstall: true
            )
        )
        XCTAssertEqual(denied.deniedFormulae, ["/tmp/evil.rb"])
        XCTAssertTrue(denied.localPathInstallDenied)

        XCTAssertEqual(
            try EffectivePolicyProtocolV2.evaluateEffectivePolicyPackage(
                payload,
                input: PolicyPackageEvaluationInputV2(
                    kind: .cask,
                    identity: "homebrew/core/git",
                    isLocalPath: false
                )
            ),
            .denied
        )
        XCTAssertEqual(
            try EffectivePolicyProtocolV2.evaluateResolvedCollection(
                payload,
                inputs: [
                    PolicyPackageEvaluationInputV2(kind: .formula, identity: "homebrew/core/git", isLocalPath: false),
                    PolicyPackageEvaluationInputV2(kind: .formula, identity: nil, isLocalPath: true),
                ]
            ),
            [.admitted, .denied]
        )
    }

    func testPayloadValidationRejectsOrderingDuplicatesAndInvalidAdmissionOverlap() {
        var payload = policyPayload()
        payload.formulae.allowed = ["homebrew/core/zlib", "homebrew/core/git"]
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.validate(payload))
        payload = policyPayload()
        payload.formulae.prohibited = ["homebrew/core/git"]
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.validate(payload))
        payload = policyPayload()
        payload.formulae.admission = .allowlist
        payload.formulae.allowed = []
        payload.formulae.required = []
        XCTAssertNoThrow(try EffectivePolicyProtocolV2.validate(payload))
    }

    func testMonotonicInputsRejectRollbackAndSameRevisionEquivocation() throws {
        let envelopeBytes = Data("authenticated-envelope".utf8)
        let payloadBytes = Data("canonical-payload".utf8)
        let accepted = PolicyMonotonicStateV2(
            signingKeyEpoch: 3,
            baselineRevision: 7,
            effectiveRevision: 11,
            authenticatedEnvelopeDigest: EffectivePolicyProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(envelopeBytes))),
            canonicalPayloadSha256: EffectivePolicyProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(payloadBytes))),
            authenticatedEnvelopeBytes: envelopeBytes,
            canonicalPayloadBytes: payloadBytes
        )
        XCTAssertEqual(try EffectivePolicyProtocolV2.assessMonotonicUpdate(previous: nil, candidate: accepted), .accepted)
        var independentRevisionSpaces = accepted
        independentRevisionSpaces.baselineRevision = 100
        independentRevisionSpaces.effectiveRevision = 1
        XCTAssertEqual(
            try EffectivePolicyProtocolV2.assessMonotonicUpdate(previous: nil, candidate: independentRevisionSpaces),
            .accepted
        )
        XCTAssertEqual(try EffectivePolicyProtocolV2.assessMonotonicUpdate(previous: accepted, candidate: accepted), .idempotent)
        var rollback = accepted
        rollback.effectiveRevision = 10
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.assessMonotonicUpdate(previous: accepted, candidate: rollback)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .rollback)
        }
        var changedBaselineWithoutEffectiveSuccessor = accepted
        changedBaselineWithoutEffectiveSuccessor.baselineRevision += 1
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.assessMonotonicUpdate(previous: accepted, candidate: changedBaselineWithoutEffectiveSuccessor)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .rollback)
        }
        var changedEpochWithoutEffectiveSuccessor = accepted
        changedEpochWithoutEffectiveSuccessor.signingKeyEpoch += 1
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.assessMonotonicUpdate(previous: accepted, candidate: changedEpochWithoutEffectiveSuccessor)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .rollback)
        }
        var equivocation = accepted
        equivocation.authenticatedEnvelopeBytes = Data("different-authenticated-envelope".utf8)
        equivocation.authenticatedEnvelopeDigest = EffectivePolicyProtocolV2.encodeCanonicalBase64URL(
            Data(SHA256.hash(equivocation.authenticatedEnvelopeBytes))
        )
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.assessMonotonicUpdate(previous: accepted, candidate: equivocation)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .equivocation)
        }
    }

    private func policyPayload() -> EffectivePolicyPayloadV2 {
        EffectivePolicyPayloadV2(
            formulae: EffectivePolicyRulesV2(
                admission: .open,
                allowed: [],
                required: ["homebrew/core/git"],
                prohibited: ["homebrew/core/wget"]
            ),
            casks: EffectivePolicyRulesV2(
                admission: .allowlist,
                allowed: ["homebrew/cask/iterm2"],
                required: [],
                prohibited: []
            )
        )
    }

    private func policyEnvelope() -> EffectivePolicyEnvelopeV2 {
        let payload = policyPayload()
        let bytes = try! EffectivePolicyProtocolV2.canonicalPayloadBytes(payload)
        return EffectivePolicyEnvelopeV2(
            instanceId: instanceId,
            deviceId: deviceId,
            baselineRevision: 5,
            effectiveRevision: 8,
            signingKeyEpoch: 7,
            issuedAt: 1_785_753_600,
            payload: payload,
            canonicalPayloadSha256: EffectivePolicyProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(bytes))),
            canonicalPayloadLength: UInt64(bytes.count),
            signatures: [
                EffectivePolicySignatureV2(
                    epoch: 7,
                    signature: "VR2mUo8IYDKk4TMEHvIgxEqI-CQukXsIrftWftQMQe8"
                        + "6tqBMXz8InfGOvrW34kveywqN3aTi4nnfqlbwcT1E1A"
                )
            ]
        )
    }

    private func policyVector() throws -> [String: Any] {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("vectors/valid/effective-policy-v2.json"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    private func vectorObject(_ value: [String: Any], _ key: String) throws -> [String: Any] {
        try XCTUnwrap(value[key] as? [String: Any], "missing object \(key)")
    }

    private func vectorString(_ value: [String: Any], _ key: String) throws -> String {
        try XCTUnwrap(value[key] as? String, "missing string \(key)")
    }

    private func vectorUInt64(_ value: [String: Any], _ key: String) throws -> UInt64 {
        try XCTUnwrap(value[key] as? NSNumber, "missing integer \(key)").uint64Value
    }
}

extension Data {
    fileprivate var hexadecimalString: String { map { String(format: "%02x", $0) }.joined() }
}
