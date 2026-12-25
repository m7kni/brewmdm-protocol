import BrewMDMProtocol
import Foundation
import XCTest

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class DeviceEnrollmentReaderPairProposalTests: XCTestCase {
    private typealias Codec = DeviceEnrollmentCommitmentProtocolV1
    private typealias Envelope = DeviceEnrollmentCommitmentSignedEnvelopeV1

    func testSharedReaderPairProposalSignatures() throws {
        struct PublicFixture: Decodable {
            let publicKey: String
            let ordinarySignature: String
            let pairedSignature: String
        }
        let vector = try readPairedProposalVector()
        let url = readerPairVectorDirectory.appendingPathComponent("device-enrollment-reader-pair-signatures-v1.json")
        let fixture = try JSONDecoder().decode(PublicFixture.self, from: Data(contentsOf: url))
        let paired = vector.pairedEnvelope
        var ordinary = paired
        ordinary.bodyDigest = vector.ordinary.bodyDigest
        XCTAssertNotEqual(paired.bodyDigest, ordinary.bodyDigest)
        XCTAssertTrue(try Codec.verifySignature(publicKey: fixture.publicKey, signature: fixture.ordinarySignature, envelope: ordinary))
        XCTAssertTrue(try Codec.verifySignature(publicKey: fixture.publicKey, signature: fixture.pairedSignature, envelope: paired))
        XCTAssertFalse(try Codec.verifySignature(publicKey: fixture.publicKey, signature: fixture.ordinarySignature, envelope: paired))
        XCTAssertFalse(try Codec.verifySignature(publicKey: fixture.publicKey, signature: fixture.pairedSignature, envelope: ordinary))
    }

    func testPairedTranscriptAndUnchangedOrdinaryFrame() throws {
        let vector = try readPairedProposalVector()
        let expected = try proposal(vector.expected)
        let paired = Data(vector.paired.raw.utf8)
        XCTAssertEqual(try Codec.decodePairedProposal(paired), expected)
        XCTAssertEqual(try Codec.encodePairedProposal(expected), paired)
        XCTAssertEqual(try Codec.pairedProposalDigest(paired), vector.pairedEnvelope.bodyDigest)
        XCTAssertNoThrow(try Codec.matchPairedCommitment(paired, envelope: vector.pairedEnvelope, expected: expected))
        try checkFrame(vector.pairedEnvelope, hash: vector.paired.signedBytesSha256)

        let ordinary = Data(vector.ordinary.raw.utf8)
        XCTAssertEqual(
            try Codec.decodePlatformPrefixProposal(ordinary),
            DeviceEnrollmentPlatformPrefixProposalV1(platform: "macos", homebrewPrefix: "/opt/homebrew"))
        XCTAssertNoThrow(try DeviceEnrollmentCommitmentProtocolV2.decodePlatformPrefixProposal(Data(vector.custodyV2Raw.utf8)))
        XCTAssertThrowsError(try Codec.decodePlatformPrefixProposal(paired))
        XCTAssertThrowsError(try DeviceEnrollmentCommitmentProtocolV2.decodePlatformPrefixProposal(paired))
        var ordinaryEnvelope = vector.pairedEnvelope
        ordinaryEnvelope.bodyDigest = bodyDigest(ordinary)
        XCTAssertEqual(ordinaryEnvelope.bodyDigest, vector.ordinary.bodyDigest)
        try checkFrame(ordinaryEnvelope, hash: vector.ordinary.signedBytesSha256)
        XCTAssertThrowsError(try Codec.matchPairedCommitment(ordinary, envelope: ordinaryEnvelope, expected: expected))
    }

    func testNoncanonicalAndLegacyBytesRefusedBeforeHashing() throws {
        let vector = try readPairedProposalVector()
        let expected = try proposal(vector.expected)
        func refuse(_ raw: Data, _ name: String) {
            XCTAssertThrowsError(try Codec.decodePairedProposal(raw), name)
            XCTAssertThrowsError(try Codec.pairedProposalDigest(raw), name)
            var envelope = vector.pairedEnvelope
            envelope.bodyDigest = bodyDigest(raw)
            XCTAssertThrowsError(try Codec.matchPairedCommitment(raw, envelope: envelope, expected: expected), name)
        }
        for refusal in vector.refusals {
            let parts = vector.paired.raw.components(separatedBy: refusal.from)
            XCTAssertEqual(parts.count, 2, refusal.name)
            XCTAssertNotEqual(refusal.from, refusal.to, refusal.name)
            refuse(Data(parts.joined(separator: refusal.to).utf8), refusal.name)
        }
        refuse(Data(vector.invalidUtf8Prefix) + Data(vector.paired.raw.utf8), "invalid UTF-8")
        refuse(Data(vector.ordinary.raw.utf8), "ordinary v1")
        refuse(Data(vector.custodyV2Raw.utf8), "custody v2")
    }

    func testPairedMatchRequiresHeldUUIDsAndMatchingEnvelope() throws {
        let vector = try readPairedProposalVector()
        let raw = Data(vector.paired.raw.utf8)
        let expected = try proposal(vector.expected)
        let other = "00112233-4455-6677-8899-aabbccddeefe"
        for field in ["authenticationGeneration", "claimId", "deviceId", "enrolmentId", "instanceId", "keyId"] {
            var fields = vector.expected
            fields[field] = other
            let changed = try proposal(fields)
            XCTAssertThrowsError(try Codec.matchPairedCommitment(raw, envelope: vector.pairedEnvelope, expected: changed), field)
        }
        for bad in ["", "00000000-0000-0000-0000-000000000000", other.uppercased(), other + "\n"] {
            var fields = vector.expected
            fields["claimId"] = bad
            let changed = try proposal(fields)
            XCTAssertThrowsError(try Codec.encodePairedProposal(changed))
            XCTAssertThrowsError(try Codec.matchPairedCommitment(raw, envelope: vector.pairedEnvelope, expected: changed))
        }
        let alterations: [(inout Envelope) -> Void] = [
            { $0.protocolVersion = 2 },
            { $0.instanceId = other },
            { $0.deviceId = other },
            { $0.keyId = other },
            { $0.homebrewPrefix = "/opt/other" },
            {
                $0.platform = "linux"
                $0.homebrewPrefix = "/home/linuxbrew/.linuxbrew"
            },
            { $0.bodyDigest = vector.ordinary.bodyDigest },
            { $0.expectedPolicyKeyEpoch = nil },
        ]
        for alter in alterations {
            var envelope = vector.pairedEnvelope
            alter(&envelope)
            XCTAssertThrowsError(try Codec.matchPairedCommitment(raw, envelope: envelope, expected: expected))
        }
    }

    private func bodyDigest(_ raw: Data) -> String {
        Data(SHA256.hash(data: raw)).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    private func checkFrame(_ envelope: Envelope, hash: String) throws {
        let fields = try JSONEncoder().encode(envelope)
        var challenge = try XCTUnwrap(JSONSerialization.jsonObject(with: fields) as? [String: Any])
        challenge["messageType"] = "enrollment-commitment-challenge"
        let decoded = try Codec.decodeChallengeTransport(JSONSerialization.data(withJSONObject: challenge))
        XCTAssertEqual(decoded["bodyDigest"] as? String, envelope.bodyDigest)
        let signed = try Codec.buildSignedBytes(envelope)
        XCTAssertEqual(SHA256.hash(data: signed).map { String(format: "%02x", $0) }.joined(), hash)
    }

    private func proposal(_ fields: [String: String]) throws -> DeviceEnrollmentReaderPairProposalV1 {
        DeviceEnrollmentReaderPairProposalV1(
            authenticationGeneration: try XCTUnwrap(fields["authenticationGeneration"]),
            claimId: try XCTUnwrap(fields["claimId"]), deviceId: try XCTUnwrap(fields["deviceId"]),
            enrolmentId: try XCTUnwrap(fields["enrolmentId"]), instanceId: try XCTUnwrap(fields["instanceId"]),
            keyId: try XCTUnwrap(fields["keyId"])
        )
    }
}

private struct ReaderPairProposalVector: Decodable {
    struct Transcript: Decodable {
        let raw: String
        let signedBytesSha256: String
    }
    struct OrdinaryTranscript: Decodable {
        let raw: String
        let bodyDigest: String
        let signedBytesSha256: String
    }
    struct Refusal: Decodable {
        let name: String
        let from: String
        let to: String
    }
    let expected: [String: String]
    let pairedEnvelope: DeviceEnrollmentCommitmentSignedEnvelopeV1
    let paired: Transcript
    let ordinary: OrdinaryTranscript
    let custodyV2Raw: String
    let invalidUtf8Prefix: [UInt8]
    let refusals: [Refusal]
}

private var readerPairVectorDirectory: URL {
    URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("vectors/valid")
}

private func readPairedProposalVector() throws -> ReaderPairProposalVector {
    let url = readerPairVectorDirectory.appendingPathComponent("device-enrollment-reader-pair-proposal-v1.json")
    return try JSONDecoder().decode(ReaderPairProposalVector.self, from: Data(contentsOf: url))
}
