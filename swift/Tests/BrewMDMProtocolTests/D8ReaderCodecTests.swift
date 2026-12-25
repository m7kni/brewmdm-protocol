import Foundation
import XCTest

@testable import BrewMDMProtocol

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class D8ReaderCodecTests: XCTestCase {
    private typealias V = CodecV4Vectors
    private typealias Policy = D8EffectivePolicyCodec
    private typealias Report = TapTrustReportCodecV2

    func testScriptReaderOriginalBytesAndAuthenticatedWindow() throws {
        typealias Codec = EffectivePolicyProtocolV11
        // Keep the leading BOM out of JSONSerialization, even as a Unicode escape.
        // Restore its bytes only after serialising the payload and the transport.
        let source = try Data(contentsOf: V.root.appendingPathComponent("vectors/effective-policy-v11.json"))
        let marker = "__BOM__"
        XCTAssertNil(source.range(of: Data(marker.utf8)))
        let marked = try V.replacingBytes(source, "\u{feff}", with: marker)
        let fixture = try XCTUnwrap(JSONSerialization.jsonObject(with: marked) as? [String: Any])
        let claim = try V.data(fixture, "candidateRaw")
        XCTAssertEqual(try ReaderCandidateCodecV9.bodyDigest(claim), try V.text(fixture, "bodyDigest"))
        XCTAssertEqual(
            try ReaderCandidateCodecV9.setDigest(ScriptAuthorityV3.readerSet),
            try V.text(fixture, "setDigest"))
        XCTAssertEqual(
            ScriptAuthorityV3.maximumLifetimeSeconds,
            try XCTUnwrap(fixture["maximumLifetimeSeconds"] as? NSNumber).uint64Value)
        XCTAssertEqual(
            ScriptAuthorityV3.maximumConcurrentStarts,
            try XCTUnwrap(fixture["maximumConcurrentStarts"] as? NSNumber).uint64Value)
        let candidate = try ReaderCandidateCodecV9.decode(claim)
        let caps = candidate.readerCapabilities
        XCTAssertThrowsError(try D8ReaderCandidateCodec.decode(claim, tier: .groupLockProjection))
        XCTAssertThrowsError(
            try ReaderCandidateCodecV9.bodyDigest(
                V.replacingBytes(claim, "\"keyId\":", with: "\"keyId\":null,\"keyId\":")))
        var value = try JSONDecoder().decode(
            EffectivePolicyEnvelopeV11.self,
            from: V.encoded(XCTUnwrap(fixture["unsigned"])))
        let canonical = try Codec.canonicalPayload(value.payload)
        XCTAssertEqual(canonical, try V.data(fixture, "canonicalPayload"))
        _ = try Codec.decodeCanonicalPayload(canonical)
        XCTAssertThrowsError(try Codec.decodeCanonicalPayload(Data([32]) + canonical))
        let frame = try Codec.signingInput(value, capabilities: caps)
        XCTAssertEqual(frame, try V.hex(V.text(fixture, "signedBytesHex")))
        let key = P256.Signing.PrivateKey()
        let publicKey = DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(key.publicKey.x963Representation)
        func pin(_ device: String) throws -> PolicyPinnedTrustV2 {
            PolicyPinnedTrustV2(
                instanceId: value.instanceId, deviceId: device,
                policyKeyEpoch: value.signingKeyEpoch, policyRootPublicKey: publicKey,
                policyRootFingerprint: try EffectivePolicyProtocolV2.keyFingerprint(publicKey))
        }
        let trust = try pin(candidate.deviceId)
        value.signatures = [
            EffectivePolicySignatureV2(
                epoch: value.signingKeyEpoch,
                signature: try signature(key, frame))
        ]
        let raw = try Codec.encode(value, capabilities: caps)
        let accepted = try Codec.authenticate(raw, capabilities: caps, pinned: trust, now: value.issuedAt)
        let first = try XCTUnwrap(accepted.envelope.payload.managedScripts?.first)
        XCTAssertEqual(first.scriptRevision, 7)
        var assignment = first
        assignment.scriptId = first.sourceId
        assignment.trigger = "assignment"
        try validateManagedScriptsV3([first, assignment])
        assignment.body = first.body.decomposedStringWithCanonicalMapping
        XCTAssertThrowsError(try validateManagedScriptsV3([first, assignment]))
        XCTAssertEqual(accepted.identity.effectiveRevision, value.effectiveRevision)
        let controls = try V.json("vectors/managed-script-v3-withdrawal.json")
        var lock = try JSONDecoder().decode(
            VersionLockAssignmentV1.self,
            from: V.encoded(XCTUnwrap(controls["assignment"])))
        func rebind(_ envelope: inout EffectivePolicyEnvelopeV11) throws {
            let payload = try Codec.canonicalPayload(envelope.payload)
            envelope.canonicalPayloadLength = UInt64(payload.count)
            envelope.canonicalPayloadSha256 = V.hash(payload)
        }
        var head = value
        var replacement = assignment
        replacement.scriptRevision += 1
        replacement.body = try V.text(controls, "replacementBody")
        var wrongEpoch = trust
        wrongEpoch.policyKeyEpoch += 1
        let offset = try V.text(controls, "validOffsetIssuedAt")
        let leap = try V.text(controls, "leapIssuedAt")
        let revision = lock.effectiveRevision
        let heads = [(false, lock.issuedAt), (true, lock.issuedAt), (true, offset), (true, leap)]
        for (withdraw, timestamp) in heads {
            lock.effectiveRevision = withdraw ? revision + 1 : revision
            lock.issuedAt = timestamp
            head.effectiveRevision = lock.effectiveRevision
            head.payload.versionLockAssignment = lock
            head.payload.managedScripts = withdraw ? nil : [replacement]
            head.signatures = []
            try rebind(&head)
            let input = try Codec.signingInput(head, capabilities: caps)
            if timestamp == leap {
                XCTAssertEqual(input, try V.hex(V.text(controls, "leapWithdrawalSignedBytesHex")))
            }
            head.signatures = [
                EffectivePolicySignatureV2(
                    epoch: head.signingKeyEpoch,
                    signature: try signature(key, input))
            ]
            let transport = try Codec.encode(head, capabilities: caps)
            let result = try Codec.authenticate(transport, capabilities: caps, pinned: trust, now: head.issuedAt)
            XCTAssertEqual(result.envelope.payload.versionLockAssignment, lock)
            XCTAssertEqual(result.envelope.payload.managedScripts == nil, withdraw)
            let signatures = try V.encoded(JSONSerialization.jsonObject(with: JSONEncoder().encode(head.signatures)))
            XCTAssertEqual(result.identity.authenticatedEnvelopeDigest, V.hash(input + signatures))
            XCTAssertEqual(result.identity.effectiveRevision, head.effectiveRevision)
            XCTAssertThrowsError(
                try Codec.authenticate(
                    transport, capabilities: caps,
                    pinned: wrongEpoch, now: head.issuedAt))
            for set in [Array(caps.dropFirst()), Array(caps.reversed()), caps + ["managed-scripts-reader/v2"]] {
                XCTAssertThrowsError(
                    try Codec.authenticate(
                        transport, capabilities: set,
                        pinned: trust, now: head.issuedAt))
            }
            if !withdraw {
                _ = try Codec.authenticate(transport, capabilities: caps, pinned: trust, now: first.expiresAt - 1)
                let malformed = try V.replacingBytes(transport, "\u{fffd}", with: V.text(controls, "malformedEscape"))
                XCTAssertThrowsError(
                    try Codec.authenticate(
                        malformed, capabilities: caps,
                        pinned: trust, now: head.issuedAt))
            }
            let payload = try Codec.canonicalPayload(head.payload)
            for invalid in try XCTUnwrap(controls["invalidIssuedAt"] as? [String]) {
                var rebound = head
                rebound.payload.versionLockAssignment?.issuedAt = invalid
                XCTAssertThrowsError(try Codec.canonicalPayload(rebound.payload), invalid)
                if timestamp == leap {
                    let changed = try V.replacingBytes(payload, leap, with: invalid)
                    XCTAssertThrowsError(try Codec.decodeCanonicalPayload(changed), invalid)
                    rebound.canonicalPayloadLength = UInt64(changed.count)
                    rebound.canonicalPayloadSha256 = V.hash(changed)
                    let wire = try JSONEncoder().encode(rebound)
                    XCTAssertThrowsError(try Codec.decode(wire, capabilities: caps), invalid)
                }
            }
        }
        for now in [value.issuedAt - 1, first.expiresAt] {
            XCTAssertThrowsError(try Codec.authenticate(raw, capabilities: caps, pinned: trust, now: now))
        }
        XCTAssertThrowsError(
            try Codec.authenticate(
                raw, capabilities: caps,
                pinned: pin(candidate.keyId), now: value.issuedAt))
        XCTAssertThrowsError(try Codec.decode(raw, capabilities: Array(caps.dropFirst())))
        XCTAssertThrowsError(try EffectivePolicyProtocolV9.decodeEffectivePolicyV9(raw, capabilities: Set(caps)))
        for replacement in ["\"body\":null,\"body\":", "\"unknown\":true,\"body\":", "\"Body\":"] {
            let changed = try V.replacingBytes(raw, "\"body\":", with: replacement)
            XCTAssertThrowsError(try Codec.decode(changed, capabilities: caps))
        }
        for row in try XCTUnwrap(fixture["invalid"] as? [[String: Any]]) {
            var object = try XCTUnwrap(JSONSerialization.jsonObject(with: raw) as? [String: Any])
            var payload = try XCTUnwrap(object["payload"] as? [String: Any])
            var scripts = try XCTUnwrap(payload["managedScripts"] as? [[String: Any]])
            let index = try XCTUnwrap(row["entry"] as? Int)
            let member = try V.text(row, "key")
            scripts[index][member] = row["value"]
            payload["managedScripts"] = scripts
            object["payload"] = payload
            let body = try V.encoded(payload)
            func rebound(_ bytes: Data) throws -> Data {
                object["canonicalPayloadSha256"] = V.hash(bytes)
                object["canonicalPayloadLength"] = bytes.count
                return try V.encoded(object)
            }
            let transport: Data
            if member == "body" {
                func restoring(_ prefix: String) throws -> Data {
                    let bytes = try V.replacingBytes(body, marker, with: prefix)
                    let wire = try V.replacingBytes(rebound(bytes), marker, with: prefix)
                    XCTAssertNotNil(wire.range(of: bytes))
                    return wire
                }
                _ = try Codec.decode(restoring(""), capabilities: caps)
                transport = try restoring("\u{feff}")
                XCTAssertNotNil(transport.range(of: Data("\"body\":\"\u{feff}# inert\"".utf8)))
            } else {
                transport = try rebound(body)
            }
            let label = "managedScripts[\(index)].\(member)"
            XCTAssertThrowsError(try Codec.decode(transport, capabilities: caps), label) { error in
                if member == "body" {
                    // A stale digest or length would instead fail envelope validation.
                    XCTAssertEqual(error as? ManagedScriptProtocolError, .invalidProtocol)
                }
            }
        }
        value.payload.managedScripts?[0].body = first.body.decomposedStringWithCanonicalMapping
        try rebind(&value)
        let changed = try Codec.encode(value, capabilities: caps)
        XCTAssertThrowsError(try Codec.authenticate(changed, capabilities: caps, pinned: trust, now: value.issuedAt))
        let latestExpiry = value.issuedAt + ScriptAuthorityV3.maximumLifetimeSeconds
        value.payload.managedScripts?[0].expiresAt = latestExpiry
        try rebind(&value)
        _ = try Codec.signingInput(value, capabilities: caps)
        value.payload.managedScripts?[0].expiresAt += 1
        try rebind(&value)
        XCTAssertThrowsError(try Codec.signingInput(value, capabilities: caps))
        value.payload.managedScripts?[0].body = String(
            repeating: "é",
            count: Int(ManagedScriptLimitsV1.adminBodyUTF8Bytes / 2) + 1)
        XCTAssertThrowsError(try Codec.canonicalPayload(value.payload))
    }

    func testCandidateClosedSetsAndExactBodyDigests() throws {
        let fixtures: [(Int, D8ReaderTier, D8ReaderTier)] = [
            (7, .privateTapTrust, .groupLockProjection), (8, .groupLockProjection, .privateTapTrust),
        ]
        for (version, tier, other) in fixtures {
            let cases = try V.cases(V.json("vectors/reader-capability-candidate-v\(version).json"))
            for vector in cases {
                let raw = try V.data(vector, "rawJson")
                let label = try V.text(vector, "id")
                XCTAssertThrowsError(try D8ReaderCandidateCodec.decode(raw, tier: other), label)
                if try V.text(vector, "result") == "accept" {
                    let value = try D8ReaderCandidateCodec.decode(raw, tier: tier)
                    let encoded = try D8ReaderCandidateCodec.encode(value, tier: tier)
                    XCTAssertEqual(try D8ReaderCandidateCodec.decode(encoded, tier: tier), value, label)
                    XCTAssertEqual(
                        try D8ReaderCandidateCodec.bodyDigest(raw, tier: tier),
                        try V.text(vector, "bodyDigest"), label)
                    XCTAssertEqual(
                        try D8ReaderCandidateCodec.setDigest(value.readerCapabilities, tier: tier),
                        try V.text(vector, "setDigest"), label)
                    XCTAssertThrowsError(try ReaderCapabilitiesProtocolV6.decode(raw), label)
                } else if try V.text(vector, "result") == "reject-session" {
                    let claim = try D8ReaderCandidateCodec.decode(raw, tier: tier)
                    XCTAssertNoThrow(try D8ReaderCandidateCodec.bodyDigest(raw, tier: tier), label)
                    XCTAssertThrowsError(try tier.validate(claim.readerCapabilities), label)
                } else {
                    XCTAssertThrowsError(try D8ReaderCandidateCodec.bodyDigest(raw, tier: tier), label)
                }
            }
            let raw = try V.data(XCTUnwrap(cases.first), "rawJson")
            XCTAssertThrowsError(
                try D8ReaderCandidateCodec.decode(
                    V.replacingBytes(raw, "\"deviceId\"", with: #""device\u0049d""#), tier: tier))
            XCTAssertThrowsError(
                try D8ReaderCandidateCodec.decode(
                    V.replacingBytes(raw, "\"deviceId\":", with: #""deviceId":null,"deviceId":"#), tier: tier)
            )
            let withInvalidUTF8 = raw + Data([0xff])
            XCTAssertThrowsError(try D8ReaderCandidateCodec.decode(withInvalidUTF8, tier: tier))
        }
    }

    func testSharedAuthenticatedReaderTransportsAndPrivateReports() throws {
        for (version, tier) in [(8, D8ReaderTier.privateTapTrust), (10, .groupLockProjection)] {
            let corpus = try V.json("vectors/effective-policy-v\(version).json")
            let caps = try XCTUnwrap(corpus["readerCapabilities"] as? [String])
            let instance = try V.text(corpus, "instanceId")
            let device = try V.text(corpus, "deviceId")
            let key = try V.text(corpus, "publicKey")
            let context = D8PolicyReaderContext(
                tier: tier, capabilities: caps,
                binding: D8EnrolmentBinding(
                    instanceId: instance, deviceId: device,
                    enrolmentId: "00000000-0000-4000-8000-000000000001",
                    authenticationGeneration: "00000000-0000-4000-8000-000000000002"))
            let pin = PolicyPinnedTrustV2(
                instanceId: instance, deviceId: device,
                policyKeyEpoch: try integer(corpus, "signingKeyEpoch"),
                policyRootPublicKey: key,
                policyRootFingerprint: try EffectivePolicyProtocolV2.keyFingerprint(key))
            let cases = try V.cases(corpus)
            XCTAssertFalse(cases.isEmpty)
            for fixture in cases {
                let raw = try V.data(fixture, "transport")
                let proof = try Policy.authenticate(
                    raw, original: context, independentlyVerifiedCurrent: context.binding, pinned: pin)
                let identity = try JSONDecoder().decode(
                    PolicyIdentityV1.self, from: V.encoded(XCTUnwrap(fixture["policyIdentity"])))
                XCTAssertEqual(proof.identity, identity)
                XCTAssertEqual(
                    try Policy.canonicalPayload(proof.envelope.payload, tier: tier),
                    try V.data(fixture, "canonicalPayload"))
                XCTAssertEqual(
                    try Policy.signingInput(proof.envelope, tier: tier, capabilities: caps),
                    try V.hex(V.text(fixture, "signedBytesHex")))
                for field in ["extraOlderTransport", "alteredOlderTransport"] {
                    XCTAssertThrowsError(
                        try Policy.authenticate(
                            V.data(fixture, field), original: context,
                            independentlyVerifiedCurrent: context.binding, pinned: pin))
                }
                if try V.text(fixture, "id") == "populated" {
                    try assertSharedReports(proof, binding: context.binding)
                }
            }
        }
    }

    private func assertSharedReports(_ proof: D8VerifiedPolicy, binding: D8EnrolmentBinding) throws {
        let corpus = try V.json("vectors/tap-trust-application-report-v2.json")
        let fixture = try XCTUnwrap(corpus["authenticated"] as? [String: Any])
        XCTAssertEqual(try V.text(fixture, "issuedCase"), "populated")
        let rows = try JSONDecoder().decode(
            [TapTrustReportRowV2].self, from: V.encoded(XCTUnwrap(fixture["expectedRows"])))
        XCTAssertEqual(try Report.repairRows(for: proof, independentlyVerifiedCurrent: binding), rows)
        let cases = try V.cases(fixture)
        XCTAssertFalse(cases.isEmpty)
        let received = try integer(fixture, "receivedAt")
        for item in cases {
            let raw = try V.data(item, "transport")
            let label = try V.text(item, "id")
            func check() throws -> TapTrustApplicationReportV2 {
                let value = try Report.decode(raw)
                try Report.verifyBinding(
                    value, issued: proof, independentlyVerifiedCurrent: binding, receivedAt: received)
                return value
            }
            if try XCTUnwrap(item["accept"] as? Bool) {
                let value = try check()
                XCTAssertEqual(try Report.decode(Report.encode(value)), value, label)
            } else {
                XCTAssertThrowsError(try check(), label)
            }
        }
    }

    func testProjectionStatesAndDenyAuthenticateWithoutTreatingLegacyOmissionAsNone() throws {
        let corpus = try V.json("vectors/effective-policy-v10.json")
        let candidates = try V.cases(V.json("vectors/reader-capability-candidate-v8.json"))
        let caps = try D8ReaderCandidateCodec.decode(
            V.data(XCTUnwrap(candidates.first), "rawJson"), tier: .groupLockProjection
        ).readerCapabilities
        let key = P256.Signing.PrivateKey()
        let cases = try V.cases(corpus)
        XCTAssertEqual(
            try cases.map { try V.text($0, "id") },
            [
                "assigned", "none", "conflict", "assigned-deny", "none-deny", "conflict-deny",
            ])
        for (index, vector) in cases.enumerated() {
            let canonical = try V.data(vector, "canonicalPayload")
            let payload = try Policy.decodeCanonicalPayload(canonical, tier: .groupLockProjection)
            let effectiveRevision = try integer(vector, "effectiveRevision")
            let bundle = D8PolicyEnvelope(
                tier: .groupLockProjection, instanceId: try V.text(corpus, "instanceId"),
                deviceId: try V.text(corpus, "deviceId"),
                baselineRevision: try integer(corpus, "baselineRevision"),
                effectiveRevision: effectiveRevision,
                signingKeyEpoch: try integer(corpus, "signingKeyEpoch"),
                issuedAt: try integer(corpus, "issuedAt"), payload: payload,
                canonicalPayloadSha256: try V.text(vector, "canonicalPayloadSha256"),
                canonicalPayloadLength: try integer(vector, "canonicalPayloadLength"))
            let expectedPreimage = try V.hex(V.text(vector, "signedBytesHex"))
            XCTAssertEqual(
                try Policy.signingInput(bundle, tier: .groupLockProjection, capabilities: caps),
                expectedPreimage)
            let signed = try SignCase(bundle, tier: .groupLockProjection, caps: caps, key: key)
            let verified = try signed.authenticate()
            let expected: VersionLockProjectionV10 = [.assigned, .noAssignment, .conflict][index % 3]
            XCTAssertEqual(verified.envelope.payload.versionLockProjection, expected)
            XCTAssertEqual(
                verified.envelope.payload.versionLockAssignment?.effectiveRevision,
                expected == .assigned ? effectiveRevision : nil)
            XCTAssertEqual(verified.envelope.payload.localHomebrewWrites, index >= 3 ? .deny : nil)
            XCTAssertEqual(verified.envelope.payload.allowedTaps, [])
            let compact =
                "[{\"epoch\":\(bundle.signingKeyEpoch),\"signature\":\"\(signed.bundle.signatures[0].signature)\"}]"
            XCTAssertEqual(
                verified.identity,
                PolicyIdentityV1(
                    effectiveRevision: effectiveRevision,
                    authenticatedEnvelopeDigest: V.hash(expectedPreimage + Data(compact.utf8))))
            XCTAssertEqual(
                try signed.authenticate(signed.wire + Data([0x20])).identity, verified.identity)
            XCTAssertThrowsError(
                try EffectivePolicyProtocolV9.decodeEffectivePolicyV9(signed.wire, capabilities: Set(caps)))
            // Strip the projection and sign under the genuine ordinary v9 frame. Even this valid
            // signed omission cannot mean evaluated absence on the original P session.
            var legacyObject = try XCTUnwrap(
                JSONSerialization.jsonObject(with: canonical) as? [String: Any])
            legacyObject["schemaRevision"] = "brewmdm.effective-policy/v9"
            legacyObject.removeValue(forKey: "versionLockProjection")
            let legacyPayload = try JSONDecoder().decode(
                EffectivePolicyPayloadV9.self, from: V.encoded(legacyObject))
            let legacyBytes = try EffectivePolicyProtocolV9.canonicalEffectivePolicyPayloadV9(
                legacyPayload)
            let legacyCaps: Set<String> = [
                "local-homebrew-writes-reader/v1", "version-locking-visibility/v1",
            ]
            var legacy = EffectivePolicyEnvelopeV9(
                instanceId: bundle.instanceId, deviceId: bundle.deviceId,
                baselineRevision: bundle.baselineRevision,
                effectiveRevision: bundle.effectiveRevision, signingKeyEpoch: bundle.signingKeyEpoch,
                issuedAt: bundle.issuedAt, payload: legacyPayload,
                canonicalPayloadSha256: V.hash(legacyBytes),
                canonicalPayloadLength: UInt64(legacyBytes.count))
            let legacyFrame = try EffectivePolicyProtocolV9.buildEffectivePolicySignedBytesV9(
                legacy, capabilities: legacyCaps)
            legacy.signatures = [
                EffectivePolicySignatureV2(
                    epoch: bundle.signingKeyEpoch, signature: try signature(key, legacyFrame))
            ]
            XCTAssertTrue(
                try EffectivePolicyProtocolV9.verifyEffectivePolicyV9(
                    legacy,
                    publicKey: signed.pinned.policyRootPublicKey, capabilities: legacyCaps))
            XCTAssertThrowsError(
                try signed.authenticate(
                    EffectivePolicyProtocolV9.encodeEffectivePolicyV9(legacy, capabilities: legacyCaps)))
        }
    }

    func testProjectionRefusesContradictoryStateAndWrongAssignmentCoordinates() throws {
        let corpus = try V.json("vectors/effective-policy-v10.json")
        let assignedVector = try XCTUnwrap(V.cases(corpus).first)
        let assigned = try V.data(assignedVector, "canonicalPayload")
        let p = D8ReaderTier.groupLockProjection
        for replacement in [
            #""versionLockProjection":"conflict""#, #""versionLockProjection":null"#,
            #""versionLockProjection":"unknown""#,
        ] {
            let raw = try V.replacingBytes(
                assigned, #""versionLockProjection":"assigned""#, with: replacement)
            XCTAssertThrowsError(try Policy.decodeCanonicalPayload(raw, tier: p))
        }
        let payload = try Policy.decodeCanonicalPayload(assigned, tier: p)
        var contradictory = payload
        contradictory.versionLockAssignment = nil
        XCTAssertThrowsError(try Policy.canonicalPayload(contradictory, tier: p))
        contradictory.versionLockProjection = nil
        XCTAssertThrowsError(try Policy.canonicalPayload(contradictory, tier: p))
        let caps = [
            "local-homebrew-writes-reader/v1", "upgrade-safety-reader/v1",
            "version-locking-projection-reader/v1", "version-locking-visibility/v1",
        ]
        let value = D8PolicyEnvelope(
            tier: p, instanceId: try V.text(corpus, "instanceId"),
            deviceId: try V.text(corpus, "deviceId"),
            baselineRevision: try integer(corpus, "baselineRevision"),
            effectiveRevision: try integer(assignedVector, "effectiveRevision"),
            signingKeyEpoch: try integer(corpus, "signingKeyEpoch"),
            issuedAt: try integer(corpus, "issuedAt"),
            payload: payload, canonicalPayloadSha256: V.hash(assigned),
            canonicalPayloadLength: UInt64(assigned.count))
        var changed = value
        changed.effectiveRevision += 1
        XCTAssertThrowsError(try Policy.signingInput(changed, tier: p, capabilities: caps))
        changed = value
        changed.issuedAt += 1
        XCTAssertThrowsError(try Policy.signingInput(changed, tier: p, capabilities: caps))
    }

    func testAuthenticationAndRestoreRejectExtraSignaturesWrongBindingAndWrongTier() throws {
        let signed = try makeTapCase()
        let verified = try signed.authenticate()
        XCTAssertEqual(verified.identity.effectiveRevision, signed.bundle.effectiveRevision)
        let olderKey = P256.Signing.PrivateKey()
        let preimage = try Policy.signingInput(
            signed.bundle, tier: signed.context.tier, capabilities: signed.context.capabilities)
        let active = try XCTUnwrap(signed.bundle.signatures.first)
        for bytes in [preimage, preimage + Data([0])] {
            var multi = signed.bundle
            multi.signatures = [
                EffectivePolicySignatureV2(
                    epoch: active.epoch - 1, signature: try signature(olderKey, bytes)), active,
            ]
            XCTAssertThrowsError(
                try Policy.encode(
                    multi, tier: signed.context.tier, capabilities: signed.context.capabilities))
            // Bypass the final encoder to verify refusal on the restored original transport, too.
            let raw = try JSONEncoder().encode(multi)
            XCTAssertThrowsError(try signed.authenticate(raw))
        }
        for signatures in [
            [], [EffectivePolicySignatureV2(epoch: active.epoch - 1, signature: active.signature)],
        ] {
            var changed = signed.bundle
            changed.signatures = signatures
            XCTAssertThrowsError(try signed.authenticate(JSONEncoder().encode(changed)))
        }
        let original = signed.context.binding
        let rotatedSameDevice = D8EnrolmentBinding(
            instanceId: original.instanceId, deviceId: original.deviceId,
            enrolmentId: original.enrolmentId,
            authenticationGeneration: "00000000-0000-4000-8000-000000000003")
        XCTAssertThrowsError(
            try Policy.authenticate(
                signed.wire, original: signed.context,
                independentlyVerifiedCurrent: rotatedSameDevice, pinned: signed.pinned))
        XCTAssertThrowsError(
            try Policy.authenticate(
                signed.wire, original: signed.context,
                independentlyVerifiedCurrent: nil, pinned: signed.pinned))
        let stalePin = PolicyPinnedTrustV2(
            instanceId: original.instanceId, deviceId: original.deviceId,
            policyKeyEpoch: active.epoch - 1,
            policyRootPublicKey: signed.pinned.policyRootPublicKey,
            policyRootFingerprint: signed.pinned.policyRootFingerprint)
        XCTAssertThrowsError(
            try Policy.authenticate(
                signed.wire, original: signed.context,
                independentlyVerifiedCurrent: original, pinned: stalePin))
        let wrongKey = DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
            olderKey.publicKey.x963Representation)
        let wrongPin = PolicyPinnedTrustV2(
            instanceId: original.instanceId, deviceId: original.deviceId, policyKeyEpoch: active.epoch,
            policyRootPublicKey: wrongKey,
            policyRootFingerprint: try EffectivePolicyProtocolV2.keyFingerprint(wrongKey))
        XCTAssertThrowsError(
            try Policy.authenticate(
                signed.wire, original: signed.context,
                independentlyVerifiedCurrent: original, pinned: wrongPin))
        let p = D8PolicyReaderContext(
            tier: .groupLockProjection,
            capabilities: [
                "local-homebrew-writes-reader/v1", "upgrade-safety-reader/v1",
                "version-locking-projection-reader/v1", "version-locking-visibility/v1",
            ], binding: original)
        XCTAssertThrowsError(
            try Policy.authenticate(
                signed.wire, original: p,
                independentlyVerifiedCurrent: original, pinned: signed.pinned))
        XCTAssertThrowsError(
            try Report.repairRows(for: verified, independentlyVerifiedCurrent: rotatedSameDevice))
    }

    func testTapPresenceProvenanceAndStrictTransport() throws {
        let signed = try makeTapCase()
        let tier = signed.context.tier
        let caps = signed.context.capabilities
        let key = P256.Signing.PrivateKey()
        var changed = signed.bundle
        changed.payload.tapTrust = []
        let empty = try SignCase(changed, tier: tier, caps: caps, key: key)
        XCTAssertEqual(try empty.authenticate().envelope.payload.tapTrust, [])
        changed.payload.tapTrust = nil
        XCTAssertThrowsError(try Policy.canonicalPayload(changed.payload, tier: tier))
        changed = signed.bundle
        changed.payload.tapTrust?[0].sources = ["allowed-policy"]
        let withChangedProvenance = try SignCase(changed, tier: tier, caps: caps, key: key)
        XCTAssertNotEqual(
            withChangedProvenance.bundle.canonicalPayloadSha256, signed.bundle.canonicalPayloadSha256)
        changed = withChangedProvenance.bundle
        changed.signatures = signed.bundle.signatures
        XCTAssertThrowsError(try signed.authenticate(JSONEncoder().encode(changed)))
        for member in [
            #""protocolVersion":8.0"#, #""protocolVersion":8e0"#, #""protocol\u0056ersion":8"#,
            #""protocolVersion":8,"protocolVersion":8"#,
        ] {
            XCTAssertThrowsError(
                try signed.authenticate(
                    V.replacingBytes(signed.wire, #""protocolVersion":8"#, with: member)))
        }
        XCTAssertThrowsError(try signed.authenticate(signed.wire + Data([0, 0xff])))
    }

    func testReportShapeAndAuthenticatedSubsequenceBinding() throws {
        let shapeVector = try V.json("vectors/tap-trust-application-report-v2.json")
        let raw = try V.encoded(XCTUnwrap(shapeVector["report"]))
        let shapeOnly = try Report.decode(raw)
        XCTAssertEqual(try Report.encode(shapeOnly), raw)
        let old = try V.json("vectors/valid/managed-tap-trust-v1.json")
        XCTAssertThrowsError(try Report.decode(V.encoded(XCTUnwrap(old["report"]))))
        XCTAssertThrowsError(
            try Report.decode(V.replacingBytes(raw, "\"repairKey\"", with: "\"identity\"")))

        let signed = try makeTapCase()
        let issued = try signed.authenticate()
        let binding = signed.context.binding
        let rows = try Report.repairRows(for: issued, independentlyVerifiedCurrent: binding)
        let signedEntries = try XCTUnwrap(issued.envelope.payload.tapTrust)
        let placeholderDigest = try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            shapeOnly.policyIdentity.authenticatedEnvelopeDigest, expectedByteCount: 32)
        XCTAssertEqual(
            try Report.deriveRows(entries: signedEntries, envelopeDigest: placeholderDigest) {
                Data(BrewMDMProtocol.SHA256.hash($0))
            }, shapeOnly.appliedTaps)
        XCTAssertThrowsError(
            try Report.deriveRows(entries: signedEntries, envelopeDigest: placeholderDigest) {
                _ in Data(repeating: 0, count: 32)
            })
        XCTAssertThrowsError(
            try Report.verifyBinding(
                shapeOnly, issued: issued,
                independentlyVerifiedCurrent: binding, receivedAt: shapeOnly.observedAt))
        let now = issued.envelope.issuedAt + 1
        func report(_ applied: [TapTrustReportRowV2]?, state: TapTrustReportStateV2 = .verified)
            -> TapTrustApplicationReportV2
        {
            TapTrustApplicationReportV2(
                instanceId: binding.instanceId, deviceId: binding.deviceId,
                policyIdentity: issued.identity, observedAt: now, state: state, appliedTaps: applied)
        }
        for accepted in [
            report(rows), report(Array(rows.suffix(1))), report([]), report(nil, state: .unavailable),
        ] {
            try Report.verifyBinding(
                Report.decode(Report.encode(accepted)), issued: issued,
                independentlyVerifiedCurrent: binding, receivedAt: now)
        }
        let wrongRemote = TapTrustReportRowV2(repairKey: rows[0].repairKey, remote: rows[1].remote)
        for rejected in [
            report(Array(rows.reversed())), report([rows[0], rows[0]]), report([wrongRemote]),
            report([], state: .unavailable),
        ] {
            XCTAssertThrowsError(
                try Report.verifyBinding(
                    rejected, issued: issued,
                    independentlyVerifiedCurrent: binding, receivedAt: now))
        }
        XCTAssertThrowsError(
            try Report.verifyBinding(
                report(rows), issued: issued,
                independentlyVerifiedCurrent: binding, receivedAt: now - 1))
    }

    private func makeTapCase() throws -> SignCase {
        let fixture = try V.json("vectors/valid/managed-tap-trust-v1.json")
        // The fixture's signature and digest are placeholders; replace them before authentication.
        var bundle = try JSONDecoder().decode(
            D8PolicyEnvelope.self, from: V.encoded(XCTUnwrap(fixture["policy"])))
        bundle.signingKeyEpoch = 3
        return try SignCase(
            bundle, tier: .privateTapTrust,
            caps: ["managed-scripts-reader/v2", "managed-tap-trust-reader/v2"],
            key: P256.Signing.PrivateKey())
    }

    private func integer(_ object: [String: Any], _ name: String) throws -> UInt64 {
        try XCTUnwrap(object[name] as? NSNumber).uint64Value
    }

    private struct SignCase {
        let bundle: D8PolicyEnvelope
        let wire: Data
        let context: D8PolicyReaderContext
        let pinned: PolicyPinnedTrustV2

        init(
            _ value: D8PolicyEnvelope, tier: D8ReaderTier, caps: [String], key: P256.Signing.PrivateKey
        ) throws {
            var value = value
            let canonical = try Policy.canonicalPayload(value.payload, tier: tier)
            value.canonicalPayloadSha256 = V.hash(canonical)
            value.canonicalPayloadLength = UInt64(canonical.count)
            value.signatures = []
            let preimage = try Policy.signingInput(value, tier: tier, capabilities: caps)
            value.signatures = [
                EffectivePolicySignatureV2(
                    epoch: value.signingKeyEpoch, signature: try signature(key, preimage))
            ]
            bundle = value
            wire = try Policy.encode(value, tier: tier, capabilities: caps)
            context = D8PolicyReaderContext(
                tier: tier, capabilities: caps,
                binding: D8EnrolmentBinding(
                    instanceId: value.instanceId, deviceId: value.deviceId,
                    enrolmentId: "00000000-0000-4000-8000-000000000001",
                    authenticationGeneration: "00000000-0000-4000-8000-000000000002"))
            let publicKey = DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
                key.publicKey.x963Representation)
            pinned = PolicyPinnedTrustV2(
                instanceId: value.instanceId, deviceId: value.deviceId,
                policyKeyEpoch: value.signingKeyEpoch, policyRootPublicKey: publicKey,
                policyRootFingerprint: try EffectivePolicyProtocolV2.keyFingerprint(publicKey))
        }

        func authenticate(_ bytes: Data? = nil) throws -> D8VerifiedPolicy {
            try Policy.authenticate(
                bytes ?? wire, original: context, independentlyVerifiedCurrent: context.binding,
                pinned: pinned)
        }
    }
}

private func signature(_ key: P256.Signing.PrivateKey, _ bytes: Data) throws -> String {
    try DeviceAuthenticationProtocolV1.normalizeP1363Signature(
        DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
            key.signature(for: bytes).rawRepresentation))
}
