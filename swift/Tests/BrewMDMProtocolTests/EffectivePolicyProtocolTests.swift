import Foundation
import XCTest
@testable import BrewMDMProtocol

final class EffectivePolicyProtocolTests: XCTestCase {
    private let organizationId = "00112233-4455-6677-8899-aabbccddeeff"
    private let deviceId = "10213243-5465-7687-98a9-bacbdcedfe0f"

    func testCanonicalPayloadIsByteStableAndNumberFree() throws {
        let payload = policyPayload()

        XCTAssertEqual(
            String(decoding: try EffectivePolicyProtocolV1.canonicalPayloadBytes(payload), as: UTF8.self),
            #"{"casks":{"admission":"allowlist","allowed":["homebrew/cask/iterm2"],"prohibited":[],"required":[]},"formulae":{"admission":"open","allowed":[],"prohibited":["homebrew/core/wget"],"required":["homebrew/core/git"]},"schemaRevision":"brewmdm.effective-policy/v1"}"#
        )
    }

    func testSignedFrameBindsEveryEnvelopeAndCanonicalPayloadBoundary() throws {
        let envelope = policyEnvelope()
        let baseline = try EffectivePolicyProtocolV1.buildSignedBytes(envelope)

        var substitutions: [EffectivePolicyEnvelopeV1] = []
        var value = envelope
        value.organizationId = deviceId
        substitutions.append(value)
        value = envelope
        value.deviceId = organizationId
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
            XCTAssertNotEqual(try EffectivePolicyProtocolV1.buildSignedBytes(substitution), baseline)
        }
        value = envelope
        value.canonicalPayloadSha256 = String(repeating: "A", count: 43)
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.buildSignedBytes(value))
        value = envelope
        value.canonicalPayloadLength += 1
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.buildSignedBytes(value))
    }

    func testVerifierRequiresCurrentEpochSignatureAndRejectsOldOnly() throws {
        let policyRoot = "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW"
            + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
        var envelope = policyEnvelope()
        envelope.signatures = [
            EffectivePolicySignatureV1(epoch: 6, signature: String(repeating: "A", count: 86)),
        ]

        XCTAssertThrowsError(
            try EffectivePolicyProtocolV1.verifyEffectivePolicy(
                envelope,
                policyRootPublicKey: policyRoot
            )
        )
    }

    func testBootstrapAndTransitionRequireCallerBoundMonotonicTrustInputs() throws {
        let root = "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW"
            + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
        let fingerprint = try EffectivePolicyProtocolV1.keyFingerprint(root)
        let context = PolicyTrustBootstrapContextV1(
            organizationId: organizationId,
            deviceId: deviceId,
            activeDeviceKeyFingerprint: fingerprint,
            deviceAuthorityVersion: 4,
            canonicalOrigin: "https://mdm.example.test",
            expectedPolicyKeyEpoch: 7
        )
        var bootstrap = PolicyTrustBootstrapV1(
            organizationId: organizationId,
            deviceId: deviceId,
            deviceKeyFingerprint: fingerprint,
            deviceAuthorityVersion: 4,
            canonicalOrigin: "https://mdm.example.test",
            policyKeyEpoch: 7,
            policyRootPublicKey: root,
            policyRootFingerprint: fingerprint,
            signature: String(repeating: "A", count: 86)
        )
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.verifyBootstrap(bootstrap, context: context))
        bootstrap.policyKeyEpoch = 6
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.verifyBootstrap(bootstrap, context: context))
        bootstrap.policyKeyEpoch = 7
        bootstrap.canonicalOrigin = "https://mdm.example.test:443"
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.buildBootstrapBytes(bootstrap))
        bootstrap.canonicalOrigin = "https://mdm.example.test:08080"
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.buildBootstrapBytes(bootstrap))
    }

    func testLiteralCrossLanguageEnvelopeBootstrapAndTransitionVectorsVerify() throws {
        let vector = try policyVector()
        let bundle = try vectorObject(vector, "bundle")
        let envelope = try EffectivePolicyProtocolV1.decodeEffectivePolicyEnvelope(
            from: JSONSerialization.data(withJSONObject: bundle)
        )
        let root = try vectorString(vector, "rootPublicKey")
        XCTAssertEqual(
            try EffectivePolicyProtocolV1.buildSignedBytes(envelope).hexadecimalString,
            try vectorString(try vectorObject(vector, "signedEnvelope"), "signedBytesHex")
        )
        XCTAssertTrue(try EffectivePolicyProtocolV1.verifyEffectivePolicy(envelope, policyRootPublicKey: root))

        let bootstrapObject = try vectorObject(vector, "bootstrap")
        let bootstrap = try EffectivePolicyProtocolV1.decodeBootstrap(from: JSONSerialization.data(withJSONObject: bootstrapObject))
        let pinned = try EffectivePolicyProtocolV1.verifyBootstrap(
            bootstrap,
            context: PolicyTrustBootstrapContextV1(
                organizationId: organizationId,
                deviceId: deviceId,
                activeDeviceKeyFingerprint: try vectorString(bootstrapObject, "deviceKeyFingerprint"),
                deviceAuthorityVersion: 9,
                canonicalOrigin: "https://control.brewmdm.example",
                expectedPolicyKeyEpoch: 3
            )
        )
        XCTAssertEqual(pinned.policyRootPublicKey, root)
        XCTAssertEqual(pinned.deviceId, deviceId)

        let transition = try EffectivePolicyProtocolV1.decodeTransition(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "transition"))
        )
        XCTAssertEqual(
            try EffectivePolicyProtocolV1.buildTransitionBytes(transition).hexadecimalString,
            try vectorString(try vectorObject(vector, "transitionSignedBytes"), "rootSignedBytesHex")
        )
        let postTransition = try EffectivePolicyProtocolV1.verifyTransition(transition, pinned: pinned)
        XCTAssertEqual(postTransition.policyKeyEpoch, 4)
        XCTAssertEqual(postTransition.deviceId, deviceId)
    }

    func testPinnedTrustVerificationBindsOrganizationEpochAndCurrentRoot() throws {
        let vector = try policyVector()
        let envelope = try EffectivePolicyProtocolV1.decodeEffectivePolicyEnvelope(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "bundle"))
        )
        let pinnedVector = try vectorObject(vector, "pinnedTrust")
        let pinned = PolicyPinnedTrustV1(
            organizationId: try vectorString(pinnedVector, "organizationId"),
            deviceId: try vectorString(pinnedVector, "deviceId"),
            policyKeyEpoch: try vectorUInt64(pinnedVector, "policyKeyEpoch"),
            policyRootPublicKey: try vectorString(pinnedVector, "policyRootPublicKey"),
            policyRootFingerprint: try vectorString(pinnedVector, "policyRootFingerprint")
        )
        XCTAssertTrue(try EffectivePolicyProtocolV1.verifyEffectivePolicy(envelope, pinned: pinned))

        let postTransitionVector = try vectorObject(vector, "postTransitionTrust")
        let transitioned = PolicyPinnedTrustV1(
            organizationId: try vectorString(postTransitionVector, "organizationId"),
            deviceId: try vectorString(postTransitionVector, "deviceId"),
            policyKeyEpoch: try vectorUInt64(postTransitionVector, "policyKeyEpoch"),
            policyRootPublicKey: try vectorString(postTransitionVector, "policyRootPublicKey"),
            policyRootFingerprint: try vectorString(postTransitionVector, "policyRootFingerprint")
        )
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.verifyEffectivePolicy(envelope, pinned: transitioned))
        var wrongOrganization = pinned
        wrongOrganization.organizationId = deviceId
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.verifyEffectivePolicy(envelope, pinned: wrongOrganization))
        var wrongDevice = pinned
        wrongDevice.deviceId = organizationId
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.verifyEffectivePolicy(envelope, pinned: wrongDevice))
    }

    func testTransitionValidationRequiresExactlyNextEpochAndMatchingNextFingerprint() throws {
        let vector = try policyVector()
        var transition = try EffectivePolicyProtocolV1.decodeTransition(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "transition"))
        )
        transition.nextKeyEpoch = transition.currentKeyEpoch + 2
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.buildTransitionBytes(transition))

        transition = try EffectivePolicyProtocolV1.decodeTransition(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "transition"))
        )
        transition.nextKeyFingerprint = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.buildTransitionBytes(transition))
    }

    func testTransitionRejectsAReusedPinnedRootBeforeSignatureVerification() throws {
        let vector = try policyVector()
        var transition = try EffectivePolicyProtocolV1.decodeTransition(
            from: JSONSerialization.data(withJSONObject: try vectorObject(vector, "transition"))
        )
        let pinned = PolicyPinnedTrustV1(
            organizationId: organizationId,
            deviceId: deviceId,
            policyKeyEpoch: 3,
            policyRootPublicKey: try vectorString(vector, "rootPublicKey"),
            policyRootFingerprint: try vectorString(vector, "rootFingerprint")
        )
        transition.nextPolicyRootPublicKey = pinned.policyRootPublicKey
        transition.nextKeyFingerprint = pinned.policyRootFingerprint

        XCTAssertThrowsError(try EffectivePolicyProtocolV1.verifyTransition(transition, pinned: pinned)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .invalidTransition)
        }
    }

    func testCanonicalOriginRequiresFrozenHostAndPortGrammar() throws {
        let root = "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW"
            + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU"
        let fingerprint = try EffectivePolicyProtocolV1.keyFingerprint(root)
        func bootstrap(origin: String) -> PolicyTrustBootstrapV1 {
            PolicyTrustBootstrapV1(
                organizationId: organizationId,
                deviceId: deviceId,
                deviceKeyFingerprint: fingerprint,
                deviceAuthorityVersion: 4,
                canonicalOrigin: origin,
                policyKeyEpoch: 7,
                policyRootPublicKey: root,
                policyRootFingerprint: fingerprint,
                signature: String(repeating: "A", count: 86)
            )
        }
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.buildBootstrapBytes(bootstrap(origin: "https://mdm.example.test:443")))
        for invalid in [
            "https://mdm.example.test:0443",
            "https://mdm..example.test",
            "https://-mdm.example.test",
            "https://mdm-.example.test",
            "https://mdm.example.test:",
            "https://mdm.example.test:65536",
        ] {
            XCTAssertThrowsError(try EffectivePolicyProtocolV1.buildBootstrapBytes(bootstrap(origin: invalid)), invalid)
        }
    }

    func testByteFirstRawIngressRejectsMalformedAndLimitCases() throws {
        let encoded = try JSONEncoder().encode(policyPayload())
        XCTAssertEqual(try EffectivePolicyProtocolV1.decodePayload(from: encoded), policyPayload())

        var bom = Data([0xEF, 0xBB, 0xBF])
        bom.append(encoded)
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.decodePayload(from: bom))
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV1.decodePayload(
                from: Data(#"{"schemaRevision":"brewmdm.effective-policy/v1","schemaRevision":"brewmdm.effective-policy/v1"}"#.utf8)
            )
        )
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV1.decodePayload(from: Data(#"{"x":"\ud800"}"#.utf8))
        )
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV1.decodePayload(from: Data(repeating: 0x20, count: 1_048_577))
        )
        XCTAssertThrowsError(
            try EffectivePolicyProtocolV1.decodePayload(from: Data("[[[[[[[[[null]]]]]]]]]".utf8))
        )
    }

    func testEvaluatorSeparatesFormulaeAndCasksAndNeverPermitsLocalPaths() throws {
        let payload = policyPayload()

        XCTAssertEqual(
            try EffectivePolicyProtocolV1.evaluate(
                payload,
                input: PolicyEvaluationInputV1(
                    formulae: ["homebrew/core/git", "homebrew/core/wget"],
                    casks: ["homebrew/cask/iterm2"],
                    requestedFormulae: ["homebrew/core/git"],
                    requestedCasks: ["homebrew/cask/iterm2"],
                    containsLocalPathInstall: false
                )
            ),
            PolicyEvaluationResultV1(
                prohibitedFormulae: ["homebrew/core/wget"],
                prohibitedCasks: [],
                missingRequiredFormulae: [],
                missingRequiredCasks: [],
                deniedFormulae: [],
                deniedCasks: [],
                localPathInstallDenied: false
            )
        )
        let denied = try EffectivePolicyProtocolV1.evaluate(
            payload,
            input: PolicyEvaluationInputV1(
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
            try EffectivePolicyProtocolV1.evaluateEffectivePolicyPackage(
                payload,
                input: PolicyPackageEvaluationInputV1(
                    kind: .cask,
                    identity: "homebrew/core/git",
                    isLocalPath: false
                )
            ),
            .denied
        )
        XCTAssertEqual(
            try EffectivePolicyProtocolV1.evaluateResolvedCollection(
                payload,
                inputs: [
                    PolicyPackageEvaluationInputV1(kind: .formula, identity: "homebrew/core/git", isLocalPath: false),
                    PolicyPackageEvaluationInputV1(kind: .formula, identity: nil, isLocalPath: true),
                ]
            ),
            [.admitted, .denied]
        )
    }

    func testPayloadValidationRejectsOrderingDuplicatesAndInvalidAdmissionOverlap() {
        var payload = policyPayload()
        payload.formulae.allowed = ["homebrew/core/zlib", "homebrew/core/git"]
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.validate(payload))
        payload = policyPayload()
        payload.formulae.prohibited = ["homebrew/core/git"]
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.validate(payload))
        payload = policyPayload()
        payload.formulae.admission = .allowlist
        payload.formulae.allowed = []
        payload.formulae.required = []
        XCTAssertNoThrow(try EffectivePolicyProtocolV1.validate(payload))
    }

    func testMonotonicInputsRejectRollbackAndSameRevisionEquivocation() throws {
        let envelopeBytes = Data("authenticated-envelope".utf8)
        let payloadBytes = Data("canonical-payload".utf8)
        let accepted = PolicyMonotonicStateV1(
            signingKeyEpoch: 3,
            baselineRevision: 7,
            effectiveRevision: 11,
            authenticatedEnvelopeDigest: EffectivePolicyProtocolV1.encodeCanonicalBase64URL(Data(SHA256.hash(envelopeBytes))),
            canonicalPayloadSha256: EffectivePolicyProtocolV1.encodeCanonicalBase64URL(Data(SHA256.hash(payloadBytes))),
            authenticatedEnvelopeBytes: envelopeBytes,
            canonicalPayloadBytes: payloadBytes
        )
        XCTAssertEqual(try EffectivePolicyProtocolV1.assessMonotonicUpdate(previous: nil, candidate: accepted), .accepted)
        var independentRevisionSpaces = accepted
        independentRevisionSpaces.baselineRevision = 100
        independentRevisionSpaces.effectiveRevision = 1
        XCTAssertEqual(
            try EffectivePolicyProtocolV1.assessMonotonicUpdate(previous: nil, candidate: independentRevisionSpaces),
            .accepted
        )
        XCTAssertEqual(try EffectivePolicyProtocolV1.assessMonotonicUpdate(previous: accepted, candidate: accepted), .idempotent)
        var rollback = accepted
        rollback.effectiveRevision = 10
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.assessMonotonicUpdate(previous: accepted, candidate: rollback)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .rollback)
        }
        var changedBaselineWithoutEffectiveSuccessor = accepted
        changedBaselineWithoutEffectiveSuccessor.baselineRevision += 1
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.assessMonotonicUpdate(previous: accepted, candidate: changedBaselineWithoutEffectiveSuccessor)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .rollback)
        }
        var changedEpochWithoutEffectiveSuccessor = accepted
        changedEpochWithoutEffectiveSuccessor.signingKeyEpoch += 1
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.assessMonotonicUpdate(previous: accepted, candidate: changedEpochWithoutEffectiveSuccessor)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .rollback)
        }
        var equivocation = accepted
        equivocation.authenticatedEnvelopeBytes = Data("different-authenticated-envelope".utf8)
        equivocation.authenticatedEnvelopeDigest = EffectivePolicyProtocolV1.encodeCanonicalBase64URL(
            Data(SHA256.hash(equivocation.authenticatedEnvelopeBytes))
        )
        XCTAssertThrowsError(try EffectivePolicyProtocolV1.assessMonotonicUpdate(previous: accepted, candidate: equivocation)) { error in
            XCTAssertEqual(error as? EffectivePolicyProtocolError, .equivocation)
        }
    }

    private func policyPayload() -> EffectivePolicyPayloadV1 {
        EffectivePolicyPayloadV1(
            formulae: EffectivePolicyRulesV1(
                admission: .open,
                allowed: [],
                required: ["homebrew/core/git"],
                prohibited: ["homebrew/core/wget"]
            ),
            casks: EffectivePolicyRulesV1(
                admission: .allowlist,
                allowed: ["homebrew/cask/iterm2"],
                required: [],
                prohibited: []
            )
        )
    }

    private func policyEnvelope() -> EffectivePolicyEnvelopeV1 {
        let payload = policyPayload()
        let bytes = try! EffectivePolicyProtocolV1.canonicalPayloadBytes(payload)
        return EffectivePolicyEnvelopeV1(
            organizationId: organizationId,
            deviceId: deviceId,
            baselineRevision: 5,
            effectiveRevision: 8,
            signingKeyEpoch: 7,
            issuedAt: 1_785_753_600,
            payload: payload,
            canonicalPayloadSha256: EffectivePolicyProtocolV1.encodeCanonicalBase64URL(Data(SHA256.hash(bytes))),
            canonicalPayloadLength: UInt64(bytes.count),
            signatures: [
                EffectivePolicySignatureV1(
                    epoch: 7,
                    signature: "VR2mUo8IYDKk4TMEHvIgxEqI-CQukXsIrftWftQMQe8"
                        + "6tqBMXz8InfGOvrW34kveywqN3aTi4nnfqlbwcT1E1A"
                ),
            ]
        )
    }

    private func policyVector() throws -> [String: Any] {
        let root = URL(fileURLWithPath: FileManager.default.currentDirectoryPath)
        let data = try Data(contentsOf: root.appendingPathComponent("vectors/valid/effective-policy-v1.json"))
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

private extension Data {
    var hexadecimalString: String { map { String(format: "%02x", $0) }.joined() }
}
