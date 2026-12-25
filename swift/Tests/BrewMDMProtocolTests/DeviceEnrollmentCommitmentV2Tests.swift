import Foundation
import XCTest

@testable import BrewMDMProtocol

final class DeviceEnrollmentCommitmentV2Tests: XCTestCase {
    private typealias ProtocolV2 = DeviceEnrollmentCommitmentProtocolV2

    func testSignedVectorsAndRevisionSeparation() throws {
        let (old, oldCases) = try readVector(1)
        let (new, newCases) = try readVector(2)
        let oldKey = try XCTUnwrap(old["publicKey"] as? String)
        let newKey = try XCTUnwrap(new["publicKey"] as? String)
        for (index, item) in newCases.enumerated() {
            let decoded = try ProtocolV2.decodeChallengeTransport(encode(challenge(item)))
            let bytes = try ProtocolV2.buildSignedBytes(decoded)
            let hex = try XCTUnwrap(item["framedHex"] as? String)
            XCTAssertEqual(bytes.map { String(format: "%02x", $0) }.joined(), hex)
            XCTAssertEqual(try ProtocolV2.parseSignedBytes(bytes), decoded)
            let newSignature = try XCTUnwrap(item["signature"] as? String)
            XCTAssertTrue(try ProtocolV2.verifySignature(publicKey: newKey, signature: newSignature, envelope: decoded))
            let oldSignature = try XCTUnwrap(oldCases[index]["signature"] as? String)
            XCTAssertFalse(try ProtocolV2.verifySignature(publicKey: oldKey, signature: oldSignature, envelope: decoded))
            XCTAssertThrowsError(try DeviceEnrollmentCommitmentProtocolV1.parseSignedBytes(bytes))
            XCTAssertThrowsError(try ProtocolV2.parseSignedBytes(bytes + Data([0, 0])))
            let oldEnvelope = try XCTUnwrap(oldCases[index]["envelope"] as? [String: Any])
            let oldFields = try JSONDecoder().decode(DeviceEnrollmentCommitmentSignedEnvelopeV1.self, from: encode(oldEnvelope))
            XCTAssertThrowsError(try ProtocolV2.parseSignedBytes(DeviceEnrollmentCommitmentProtocolV1.buildSignedBytes(oldFields)))
            let other = try challenge(newCases[1 - index])
            let crossed = try XCTUnwrap(other["deviceIdentityCustody"] as? String)
            XCTAssertThrowsError(try ProtocolV2.buildSignedBytes(.init(signedFields: decoded.signedFields, deviceIdentityCustody: crossed)))
            let marker = custodyFrame(decoded.deviceIdentityCustody)
            let range = try XCTUnwrap(bytes.range(of: marker))
            var changed = bytes
            changed.replaceSubrange(range, with: custodyFrame(crossed))
            XCTAssertThrowsError(try ProtocolV2.parseSignedBytes(changed))
        }
    }

    func testBothTransportsRefuseInvalidCustody() throws {
        let (_, cases) = try readVector(2)
        for (index, item) in cases.enumerated() {
            let challengeFields = try challenge(item)
            var submission = challengeFields
            for key in ["instanceId", "proofKind", "method", "registeredRoute", "issuedAt", "expiresAt"] {
                submission.removeValue(forKey: key)
            }
            submission["messageType"] = "enrollment-commitment-submission"
            submission["signature"] = try XCTUnwrap(item["signature"] as? String)
            let other = try challenge(cases[1 - index])
            let crossed = try XCTUnwrap(other["deviceIdentityCustody"] as? String)
            try checkTransport(challengeFields, crossed: crossed) { _ = try ProtocolV2.decodeChallengeTransport($0) }
            try checkTransport(submission, crossed: crossed) { _ = try ProtocolV2.decodeSubmissionTransport($0) }
        }
    }

    func testLimitsFileIsApplied() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("schema/device-enrollment-commitment-v2-limits.v1.json")
        let limits = try JSONDecoder().decode([String: Int].self, from: Data(contentsOf: url))
        XCTAssertEqual(
            limits,
            [
                "signedFrames": DeviceEnrollmentCommitmentV2Limits.signedFrames,
                "deviceIdentityCustodyUtf8Bytes": DeviceEnrollmentCommitmentV2Limits.deviceIdentityCustodyUtf8Bytes,
            ])
        XCTAssertEqual(
            DeviceEnrollmentCommitmentV2Limits.signedFrames,
            Int(DeviceEnrollmentCommitmentV1Limits.signedFrames) + 1
        )
    }

    private func checkTransport(_ valid: [String: Any], crossed: String, decode: (Data) throws -> Void) throws {
        let validBytes = try encode(valid)
        try decode(validBytes)
        let json = String(decoding: validBytes, as: UTF8.self)
        let duplicate = Data((json.dropLast() + #", "expectedPolicyKeyEpoch":null}"#).utf8)
        let alias = Data((json.dropLast() + #", "expectedPolicyKeyEpoch":null}"#).utf8)
        XCTAssertThrowsError(try decode(duplicate), "accepted a duplicate member")
        XCTAssertThrowsError(try decode(alias), "accepted a non-ASCII alias of a member name")
        let custody = try XCTUnwrap(valid["deviceIdentityCustody"] as? String)
        for (key, value) in [
            ("deviceIdentityCustody", nil), ("deviceIdentityCustody", NSNull()),
            ("deviceIdentityCustody", crossed), ("deviceIdentityCustody", "unknown"),
            ("deviceIdentityCustody", "state-file-signer-service/v1"),
            ("deviceIdentityCustody", custody.uppercased()), ("deviceIdentityCustody", ""),
            ("homebrewPrefix", "/home/linuxbrew/alternate"), ("protocolVersion", 1), ("platform", "unknown"),
        ] as [(String, Any?)] {
            var invalid = valid
            invalid[key] = value
            XCTAssertThrowsError(try decode(encode(invalid)), "accepted mutation of \(key)")
        }
    }

    private func custodyFrame(_ value: String) -> Data { Data([0, UInt8(value.utf8.count)]) + Data(value.utf8) }

    private func challenge(_ item: [String: Any]) throws -> [String: Any] {
        var fields = try XCTUnwrap(item["envelope"] as? [String: Any])
        fields["messageType"] = "enrollment-commitment-challenge"
        return fields
    }

    private func encode(_ value: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: value) }

    private func readVector(_ revision: Int) throws -> ([String: Any], [[String: Any]]) {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("vectors/valid/device-enrollment-commitment-v\(revision).json")
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        return (object, try XCTUnwrap(object["cases"] as? [[String: Any]]))
    }
}
