import BrewMDMProtocol
import Foundation
import XCTest

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class EffectivePolicyProtocolV9Tests: XCTestCase {
    private typealias V = CodecV4Vectors
    private let caps: Set<String> = [
        localHomebrewWritesReaderCapabilityV1, ReaderCapabilitiesProtocolV1.upgradeSafetyReader,
    ]

    func testTaggedLocalHomebrewWritesReader() throws {
        let fixture = try V.json("vectors/forwarded-local-homebrew-writes-v1.json")
        let raw = try V.data(fixture, "candidateRaw")
        let candidate = try ReaderCapabilitiesProtocolV6.decode(raw)
        XCTAssertEqual(candidate.readerCapabilities, caps.sorted())
        XCTAssertEqual(
            try ReaderCapabilitiesProtocolV6.decode(ReaderCapabilitiesProtocolV6.encode(candidate)),
            candidate)
        XCTAssertEqual(
            try ReaderCapabilitiesProtocolV6.bodyDigest(raw), try V.text(fixture, "candidateBodyDigest"))
        XCTAssertEqual(
            try ReaderCapabilitiesProtocolV6.digest(candidate.readerCapabilities),
            try V.text(fixture, "capabilitySetDigest"))
        XCTAssertThrowsError(try ReaderCapabilitiesProtocolV2.decode(raw))
        XCTAssertThrowsError(try ReaderCapabilitiesProtocolV3.decode(raw))
        XCTAssertThrowsError(try ReaderCapabilitiesProtocolV4.decode(raw))
        XCTAssertThrowsError(try ReaderCapabilitiesProtocolV5.decode(raw))
        let retagged = try V.replacingBytes(
            raw, candidate.schemaId, with: readerCapabilityCandidateSchemaIdV5)
        XCTAssertThrowsError(try ReaderCapabilitiesProtocolV5.decode(retagged))
        for set in try XCTUnwrap(fixture["invalidCandidateSets"] as? [[String]]) {
            var malformed = candidate
            malformed.readerCapabilities = set
            XCTAssertThrowsError(try ReaderCapabilitiesProtocolV6.decode(JSONEncoder().encode(malformed)))
        }
    }

    func testSignedDenyAndOmission() throws {
        typealias Policy = EffectivePolicyProtocolV9
        let fixture = try V.json("vectors/forwarded-local-homebrew-writes-v1.json")
        let cases = try XCTUnwrap(fixture["policy"] as? [[String: Any]])
        XCTAssertEqual(try cases.map { try V.text($0, "id") }, ["absent", "deny"])
        let key = P256.Signing.PrivateKey()
        let publicKey = DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(
            key.publicKey.x963Representation)
        for vector in cases {
            let id = try V.text(vector, "id")
            let canonical = try V.data(vector, "canonicalPayload")
            let payload = try Policy.decodeCanonicalPayloadV9(canonical)
            XCTAssertEqual(payload.localHomebrewWrites, id == "deny" ? .deny : nil)
            XCTAssertEqual(payload.allowedTaps, [])
            XCTAssertEqual(try Policy.canonicalEffectivePolicyPayloadV9(payload), canonical)
            var bundle = EffectivePolicyEnvelopeV9(
                instanceId: try V.text(fixture, "instanceId"), deviceId: try V.text(fixture, "deviceId"),
                baselineRevision: try integer(fixture, "baselineRevision"),
                effectiveRevision: try integer(fixture, "effectiveRevision"),
                signingKeyEpoch: try integer(fixture, "signingKeyEpoch"),
                issuedAt: try integer(fixture, "issuedAt"),
                payload: payload, canonicalPayloadSha256: try V.text(vector, "canonicalPayloadSha256"),
                canonicalPayloadLength: UInt64(canonical.count))
            let preimage = try Policy.buildEffectivePolicySignedBytesV9(bundle, capabilities: caps)
            XCTAssertEqual(preimage, try V.hex(V.text(vector, "signedBytesHex")))
            let signature = try DeviceAuthenticationProtocolV1.normalizeP1363Signature(
                DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(
                    key.signature(for: preimage).rawRepresentation))
            bundle.signatures = [
                EffectivePolicySignatureV2(epoch: bundle.signingKeyEpoch, signature: signature)
            ]
            let wire = try Policy.encodeEffectivePolicyV9(bundle, capabilities: caps)
            let decoded = try Policy.decodeEffectivePolicyV9(wire, capabilities: caps)
            XCTAssertEqual(decoded, bundle)
            XCTAssertTrue(
                try Policy.verifyEffectivePolicyV9(decoded, publicKey: publicKey, capabilities: caps))
            XCTAssertThrowsError(
                try Policy.decodeEffectivePolicyV9(
                    wire, capabilities: [ReaderCapabilitiesProtocolV1.upgradeSafetyReader]))
            XCTAssertThrowsError(try EffectivePolicyProtocolV2.decodeEffectivePolicyEnvelope(from: wire))

            let payloadText = try V.text(vector, "canonicalPayload")
            let withoutTerm = payloadText.replacingOccurrences(
                of: ",\"localHomebrewWrites\":\"deny\"", with: "")
            for member in try XCTUnwrap(fixture["invalidPolicyMembers"] as? [String]) {
                let malformed = try V.replacingBytes(
                    wire, payloadText, with: "{\(member),\(withoutTerm.dropFirst())")
                XCTAssertNotEqual(malformed, wire)
                XCTAssertThrowsError(
                    try Policy.decodeEffectivePolicyV9(malformed, capabilities: caps), member)
            }
            let other = try XCTUnwrap(cases.first { ($0["id"] as? String) != id })
            let substituted = try V.replacingBytes(
                wire, payloadText, with: V.text(other, "canonicalPayload"))
            XCTAssertThrowsError(try Policy.decodeEffectivePolicyV9(substituted, capabilities: caps))
            var changed = decoded
            let changedBytes = try V.data(other, "canonicalPayload")
            changed.payload = try Policy.decodeCanonicalPayloadV9(changedBytes)
            changed.canonicalPayloadSha256 = try V.text(other, "canonicalPayloadSha256")
            changed.canonicalPayloadLength = UInt64(changedBytes.count)
            XCTAssertFalse(
                try Policy.verifyEffectivePolicyV9(changed, publicKey: publicKey, capabilities: caps))
            var anotherDevice = decoded
            anotherDevice.deviceId = anotherDevice.instanceId
            XCTAssertFalse(
                try Policy.verifyEffectivePolicyV9(anotherDevice, publicKey: publicKey, capabilities: caps))

            var safety = decoded
            safety.payload.upgradeSafety = EffectivePolicyEnvelopeV2UpgradeSafety(
                quietHours: EffectivePolicyEnvelopeV2UpgradeSafetyQuietHours(
                    startMinute: 0, endMinute: 0, timeZone: "Etc/UTC"),
                packages: [])
            let safetyBytes = try Policy.canonicalEffectivePolicyPayloadV9(safety.payload)
            safety.canonicalPayloadSha256 = V.hash(safetyBytes)
            safety.canonicalPayloadLength = UInt64(safetyBytes.count)
            let safetyWire = try Policy.encodeEffectivePolicyV9(safety, capabilities: caps)
            XCTAssertEqual(
                try Policy.decodeEffectivePolicyV9(safetyWire, capabilities: caps).payload.upgradeSafety,
                safety.payload.upgradeSafety)
            XCTAssertThrowsError(
                try Policy.decodeEffectivePolicyV9(
                    safetyWire, capabilities: [localHomebrewWritesReaderCapabilityV1]))
        }
    }

    private func integer(_ fixture: [String: Any], _ key: String) throws -> UInt64 {
        try XCTUnwrap(fixture[key] as? NSNumber).uint64Value
    }
}
