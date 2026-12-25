import Foundation
import XCTest

@testable import BrewMDMProtocol

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class CombinedPolicyV12Tests: XCTestCase {
    private typealias V = CodecV4Vectors
    private typealias Codec = EffectivePolicyProtocolV12
    private typealias Report = TapTrustReportCodecV2

    func testReaderCandidateRequiresTheExactSet() throws {
        let cases = try V.cases(V.json("vectors/reader-capability-candidate-v10.json"))
        XCTAssertFalse(cases.isEmpty)
        for vector in cases {
            let raw = try V.data(vector, "rawJson")
            let label = try V.text(vector, "id")
            guard try V.text(vector, "result") == "accept" else {
                XCTAssertThrowsError(try ReaderCandidateCodecV10.decode(raw), label)
                XCTAssertThrowsError(try ReaderCandidateCodecV10.bodyDigest(raw), label)
                continue
            }
            let value = try ReaderCandidateCodecV10.decode(raw)
            XCTAssertEqual(
                try ReaderCandidateCodecV10.bodyDigest(raw), try V.text(vector, "bodyDigest"), label)
            XCTAssertEqual(
                try ReaderCandidateCodecV10.setDigest(value.readerCapabilities),
                try V.text(vector, "setDigest"), label)
            let built = ReaderCapabilityCandidateV10(deviceId: value.deviceId, keyId: value.keyId)
            let encoded = try ReaderCandidateCodecV10.decode(ReaderCandidateCodecV10.encode(built))
            XCTAssertEqual(encoded.readerCapabilities, value.readerCapabilities, label)
            XCTAssertThrowsError(try ReaderCandidateCodecV9.decode(raw), label)
            XCTAssertThrowsError(try D8ReaderCandidateCodec.decode(raw, tier: .privateTapTrust), label)
            XCTAssertThrowsError(
                try ReaderCandidateCodecV10.decode(
                    V.replacingBytes(raw, "\"keyId\":", with: "\"keyId\":null,\"keyId\":")), label)
        }
    }

    func testLinuxFormulaReaderCandidateRequiresTheExactSet() throws {
        let cases = try V.cases(V.json("vectors/reader-capability-candidate-v11.json"))
        XCTAssertFalse(cases.isEmpty)
        for vector in cases {
            let raw = try V.data(vector, "rawJson")
            let label = try V.text(vector, "id")
            guard try V.text(vector, "result") == "accept" else {
                XCTAssertThrowsError(try ReaderCandidateCodecV11.decode(raw), label)
                XCTAssertThrowsError(try ReaderCandidateCodecV11.bodyDigest(raw), label)
                continue
            }
            let value = try ReaderCandidateCodecV11.decode(raw)
            XCTAssertEqual(
                value.readerCapabilities,
                [
                    "linux-formula-operations-reader/v1",
                    "upgrade-safety-reader/v1",
                    "version-ceilings-enforcement/v1",
                    "version-locking-visibility/v1",
                ], label)
            XCTAssertEqual(
                try ReaderCandidateCodecV11.bodyDigest(raw), try V.text(vector, "bodyDigest"), label)
            XCTAssertEqual(
                try ReaderCandidateCodecV11.setDigest(value.readerCapabilities),
                try V.text(vector, "setDigest"), label)
            let built = ReaderCapabilityCandidateV11(deviceId: value.deviceId, keyId: value.keyId)
            let encoded = try ReaderCandidateCodecV11.decode(ReaderCandidateCodecV11.encode(built))
            XCTAssertEqual(encoded.readerCapabilities, value.readerCapabilities, label)
            XCTAssertThrowsError(try ReaderCandidateCodecV10.decode(raw), label)
            XCTAssertThrowsError(try D8ReaderCandidateCodec.decode(raw, tier: .privateTapTrust), label)
            XCTAssertThrowsError(
                try ReaderCandidateCodecV11.decode(
                    V.replacingBytes(raw, "\"keyId\":", with: "\"keyId\":null,\"keyId\":")), label)
        }
    }

    func testCombinedPoliciesMatchVectorsAndOutlastScriptExpiry() throws {
        let corpus = try V.json("vectors/effective-policy-v12.json")
        let caps = try XCTUnwrap(corpus["readerCapabilities"] as? [String])
        let cases = try V.cases(corpus)
        XCTAssertEqual(cases.count, 4)
        let key = P256.Signing.PrivateKey()
        for vector in cases {
            let label = try V.text(vector, "id")
            var value = try unsigned(vector)
            let canonical = try Codec.canonicalPayload(value.payload)
            XCTAssertEqual(canonical, try V.data(vector, "canonicalPayload"), label)
            _ = try Codec.decodeCanonicalPayload(canonical)
            XCTAssertThrowsError(try Codec.decodeCanonicalPayload(Data([32]) + canonical), label)
            let frame = try Codec.signingInput(value, capabilities: caps)
            XCTAssertEqual(frame, try V.hex(V.text(vector, "signedBytesHex")), label)
            value.signatures = [
                EffectivePolicySignatureV2(
                    epoch: value.signingKeyEpoch, signature: try signature(key, frame))
            ]
            let raw = try Codec.encode(value, capabilities: caps)
            let pinned = try pin(value, key)
            let accepted = try Codec.authenticate(
                raw, capabilities: caps, pinned: pinned, now: value.issuedAt)
            let signatures = try V.encoded(
                JSONSerialization.jsonObject(with: JSONEncoder().encode(value.signatures)))
            XCTAssertEqual(
                accepted.identity.authenticatedEnvelopeDigest, V.hash(frame + signatures), label)
            XCTAssertEqual(accepted.identity.effectiveRevision, value.effectiveRevision, label)
            XCTAssertEqual(try Codec.canonicalPayload(accepted.envelope.payload), canonical, label)
            XCTAssertThrowsError(
                try Codec.authenticate(raw, capabilities: caps, pinned: pinned, now: value.issuedAt - 1),
                label)
            if let first = value.payload.managedScripts?.first {
                _ = try Codec.authenticate(
                    raw, capabilities: caps, pinned: pinned, now: first.expiresAt - 1)
                XCTAssertThrowsError(
                    try Codec.authenticate(raw, capabilities: caps, pinned: pinned, now: first.expiresAt),
                    label)
            }
            let binding = enrolment(value)
            func standing(
                _ data: Data, _ set: [String], _ trust: PolicyPinnedTrustV2,
                current: D8EnrolmentBinding?
            ) throws -> StandingPolicyV12 {
                try Codec.authenticateStanding(
                    data, capabilities: set, original: binding, independentlyVerifiedCurrent: current,
                    pinned: trust)
            }
            let lasting = try standing(raw, caps, pinned, current: binding)
            XCTAssertEqual(lasting.identity, accepted.identity, label)
            XCTAssertNil(lasting.payload.managedScripts, label)
            XCTAssertEqual(lasting.payload.versionLockProjection, value.payload.versionLockProjection)
            XCTAssertEqual(lasting.payload.localHomebrewWrites, value.payload.localHomebrewWrites)
            XCTAssertThrowsError(try standing(raw, caps, pinned, current: nil), label)
            XCTAssertThrowsError(
                try standing(raw, caps, pinned, current: enrolment(value, generation: "3")), label)
            XCTAssertThrowsError(
                try standing(raw, caps, pin(value, P256.Signing.PrivateKey()), current: binding), label)
            for index in caps.indices {
                var partial = caps
                partial.remove(at: index)
                XCTAssertThrowsError(try standing(raw, partial, pinned, current: binding), label)
                XCTAssertThrowsError(
                    try Codec.authenticate(
                        raw, capabilities: partial, pinned: pinned, now: value.issuedAt), label)
            }
            XCTAssertThrowsError(try standing(raw, caps.reversed(), pinned, current: binding), label)
            XCTAssertThrowsError(try EffectivePolicyProtocolV11.decode(raw, capabilities: caps), label)
            for replacement in [
                "\"tapTrust\":[],\"tapTrust\":", "\"unknown\":true,\"tapTrust\":", "\"TapTrust\":",
            ] {
                let changed = try V.replacingBytes(raw, "\"tapTrust\":", with: replacement)
                XCTAssertThrowsError(try Codec.decode(changed, capabilities: caps), replacement)
            }
            try checkReports(value, issued: lasting, binding: binding, label: label)
        }
    }

    func testInvalidPayloadsAreRefusedAfterRebinding() throws {
        let corpus = try V.json("vectors/effective-policy-v12.json")
        let caps = try XCTUnwrap(corpus["readerCapabilities"] as? [String])
        let first = try XCTUnwrap(V.cases(corpus).first)
        var envelope = try XCTUnwrap(first["unsigned"] as? [String: Any])
        // The decoder checks the encoding of a signature, not its key.
        let shapeOnly: [String: Any] = [
            "epoch": try XCTUnwrap(envelope["signingKeyEpoch"]),
            "signature": try signature(P256.Signing.PrivateKey(), Data("shape only".utf8)),
        ]
        envelope["signatures"] = [shapeOnly]
        func rebound(_ set: [String: Any], _ remove: [String]) throws -> Data {
            var payload = try XCTUnwrap(envelope["payload"] as? [String: Any])
            payload.merge(set) { $1 }
            for member in remove { payload.removeValue(forKey: member) }
            let body = try V.encoded(payload)
            var object = envelope
            object["payload"] = payload
            object["canonicalPayloadSha256"] = V.hash(body)
            object["canonicalPayloadLength"] = body.count
            return try V.encoded(object)
        }
        // The unchanged control proves that no row below is refused for a stale commitment.
        _ = try Codec.decode(rebound([:], []), capabilities: caps)
        let rows = try XCTUnwrap(corpus["invalid"] as? [[String: Any]])
        XCTAssertFalse(rows.isEmpty)
        for row in rows {
            let raw = try rebound(
                XCTUnwrap(row["set"] as? [String: Any]), XCTUnwrap(row["remove"] as? [String]))
            let label = try V.text(row, "id")
            XCTAssertThrowsError(try Codec.decode(raw, capabilities: caps), label)
        }
    }

    private func checkReports(
        _ value: EffectivePolicyEnvelopeV12, issued: StandingPolicyV12, binding: D8EnrolmentBinding,
        label: String
    ) throws {
        let digest = try DeviceAuthenticationProtocolV2.decodeCanonicalBase64URL(
            issued.identity.authenticatedEnvelopeDigest, expectedByteCount: 32)
        let rows = value.payload.tapTrust.map { entry in
            TapTrustReportRowV2(
                repairKey: V.hash(
                    Data("brewmdm.tap-trust-repair.v2".utf8) + Data([0]) + digest + Data(entry.identity.utf8)),
                remote: entry.remote)
        }
        XCTAssertEqual(
            try Report.repairRows(for: issued, independentlyVerifiedCurrent: binding), rows, label)
        // The observation is later than any script can live, so evidence outlasts script expiry.
        let observed = value.issuedAt + ScriptAuthorityV3.maximumLifetimeSeconds + 1
        func bind(
            _ applied: [TapTrustReportRowV2]?, device: String? = nil, identity: PolicyIdentityV1? = nil,
            at observedAt: UInt64? = nil, received: UInt64? = nil, current: D8EnrolmentBinding? = nil
        ) throws {
            let report = TapTrustApplicationReportV2(
                instanceId: value.instanceId, deviceId: device ?? value.deviceId,
                policyIdentity: identity ?? issued.identity, observedAt: observedAt ?? observed,
                state: applied == nil ? .unavailable : .verified, appliedTaps: applied)
            // Prove the report is well formed, so only the binding can refuse it.
            let parsed = try Report.decode(Report.encode(report))
            try Report.verifyBinding(
                parsed, issued: issued, independentlyVerifiedCurrent: current ?? binding,
                receivedAt: received ?? observed)
        }
        try bind(rows)
        try bind([])
        try bind(nil)
        XCTAssertThrowsError(try bind(rows, device: value.instanceId), label)
        XCTAssertThrowsError(try bind(rows, at: value.issuedAt - 1), label)
        XCTAssertThrowsError(try bind(rows, received: observed - 1), label)
        XCTAssertThrowsError(try bind(rows, current: enrolment(value, generation: "3")), label)
        let newer = PolicyIdentityV1(
            effectiveRevision: issued.identity.effectiveRevision + 1,
            authenticatedEnvelopeDigest: issued.identity.authenticatedEnvelopeDigest)
        XCTAssertThrowsError(try bind(rows, identity: newer), label)
        let unknown = TapTrustReportRowV2(
            repairKey: value.canonicalPayloadSha256, remote: "https://git.example/example/tools.git")
        XCTAssertThrowsError(try bind([unknown]), label)
        if rows.count > 1 {
            try bind(Array(rows.dropFirst()))
            XCTAssertThrowsError(try bind(rows.reversed()), label)
            XCTAssertThrowsError(
                try bind([TapTrustReportRowV2(repairKey: rows[0].repairKey, remote: rows[1].remote)]),
                label)
        }
    }

    private func unsigned(_ vector: [String: Any]) throws -> EffectivePolicyEnvelopeV12 {
        try JSONDecoder().decode(
            EffectivePolicyEnvelopeV12.self, from: V.encoded(XCTUnwrap(vector["unsigned"])))
    }

    private func enrolment(_ value: EffectivePolicyEnvelopeV12, generation: String = "2")
        -> D8EnrolmentBinding
    {
        D8EnrolmentBinding(
            instanceId: value.instanceId, deviceId: value.deviceId,
            enrolmentId: "00000000-0000-4000-8000-000000000001",
            authenticationGeneration: "00000000-0000-4000-8000-00000000000\(generation)")
    }

    private func pin(_ value: EffectivePolicyEnvelopeV12, _ key: P256.Signing.PrivateKey) throws
        -> PolicyPinnedTrustV2
    {
        let publicKey = DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
            key.publicKey.x963Representation)
        return PolicyPinnedTrustV2(
            instanceId: value.instanceId, deviceId: value.deviceId,
            policyKeyEpoch: value.signingKeyEpoch, policyRootPublicKey: publicKey,
            policyRootFingerprint: try EffectivePolicyProtocolV2.keyFingerprint(publicKey))
    }

    private func signature(_ key: P256.Signing.PrivateKey, _ bytes: Data) throws -> String {
        try DeviceAuthenticationProtocolV1.normalizeP1363Signature(
            DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
                key.signature(for: bytes).rawRepresentation))
    }
}
