import Foundation
import XCTest

@testable import BrewMDMProtocol

final class LinuxEnrollmentTests: XCTestCase {
    private typealias Claims = PreauthorisedEnrollmentProtocolV2
    private typealias Signer = LinuxSignerProtocolV1

    func testPreauthorisedClaimInitiationV3Vectors() throws {
        let vectors: ClaimVectors = try readVectors("device-enrollment-preauthorized-initiation-v3")
        XCTAssertEqual(vectors.schemaId, PreauthorisedClaimInitiationV3.schemaID)
        XCTAssertEqual(vectors.domain, Claims.claimProofProjectionDomain)
        XCTAssertEqual(vectors.cases.count, 3)
        let ids = vectors.coordinates
        let coordinates = PreauthorisedClaimCoordinatesV3(
            authorizationUseId: ids.authorizationUseId, claimId: ids.claimId, challengeId: ids.challengeId,
            deviceId: ids.deviceId, keyId: ids.keyId
        )
        for item in vectors.cases {
            let raw = Data(item.raw.utf8)
            let v2 = Data(item.v2Raw.utf8)
            let initiation = try Claims.decodeClaimInitiationV3(raw)
            let digest = try Claims.claimProofDigestV3(initiation, coordinates: coordinates)
            XCTAssertEqual(digest, item.bodyDigest, item.name)
            XCTAssertNotEqual(digest, item.v2BodyDigest, "the digest must cover the platform and custody")

            // The two revisions never read each other, and v2 never takes a platform.
            XCTAssertThrowsError(try Claims.decodeTransport(raw))
            XCTAssertNoThrow(try Claims.decodeTransport(v2))
            XCTAssertThrowsError(try Claims.decodeClaimInitiationV3(v2))
            let withPlatform = Data("{\"platform\":\"macos\",".utf8) + v2.dropFirst()
            XCTAssertThrowsError(try Claims.decodeTransport(withPlatform))

            let noClaim = PreauthorisedClaimCoordinatesV3(
                authorizationUseId: ids.authorizationUseId, claimId: "", challengeId: ids.challengeId,
                deviceId: ids.deviceId, keyId: ids.keyId
            )
            XCTAssertThrowsError(try Claims.claimProofDigestV3(initiation, coordinates: noClaim))
        }
        let linux = Data(vectors.cases[2].raw.utf8)
        XCTAssertFalse(vectors.refusals.isEmpty)
        for edit in vectors.refusals {
            var data = linux
            let range = try XCTUnwrap(data.range(of: Data(edit.from.utf8)), edit.from)
            data.replaceSubrange(range, with: Data(edit.to.utf8))
            XCTAssertThrowsError(try Claims.decodeClaimInitiationV3(data), edit.to)
        }
    }

    func testLinuxSignerPurposes() throws {
        let vectors: PurposeVectors = try readVectors("linux-signer-purposes-v1")
        XCTAssertEqual(vectors.schemaId, LinuxSignerPurposeV1.schemaID)
        XCTAssertEqual(vectors.valid.map(\.purpose), LinuxSignerPurposeV1.allCases.map(\.rawValue))
        for item in vectors.valid {
            let signed = try bytes(item.signedBytesHex)
            XCTAssertEqual(
                try Signer.requireAdmissible(purpose: item.purpose, signedBytes: signed, publicKey: item.publicKey).rawValue,
                item.purpose
            )
            // Bytes for one purpose are never signed under another name.
            let others = vectors.valid.map(\.purpose).filter { $0 != item.purpose }
            for purpose in others + vectors.unlisted {
                XCTAssertThrowsError(
                    try Signer.requireAdmissible(purpose: purpose, signedBytes: signed, publicKey: item.publicKey),
                    "\(purpose) admitted bytes for \(item.purpose)"
                )
            }
        }
        XCTAssertFalse(vectors.refused.isEmpty)
        for item in vectors.refused {
            let signed = try bytes(item.signedBytesHex)
            XCTAssertThrowsError(
                try Signer.requireAdmissible(purpose: item.purpose, signedBytes: signed, publicKey: item.publicKey),
                "\(item.purpose): \(item.name ?? "")"
            )
        }
    }

    private struct ClaimVectors: Decodable {
        struct Coordinates: Decodable {
            let authorizationUseId, claimId, challengeId, deviceId, keyId: String
        }

        struct Case: Decodable {
            let name, raw, bodyDigest, v2Raw, v2BodyDigest: String
        }

        struct Edit: Decodable {
            let from, to: String
        }

        let schemaId: String
        let domain: String
        let coordinates: Coordinates
        let cases: [Case]
        let refusals: [Edit]
    }

    private struct PurposeVectors: Decodable {
        struct Request: Decodable {
            let name: String?
            let purpose, publicKey, signedBytesHex: String
        }

        let schemaId: String
        let valid: [Request]
        let refused: [Request]
        let unlisted: [String]
    }

    private func bytes(_ hex: String) throws -> Data {
        let digits = Array(hex.utf8)
        return try Data(
            stride(from: 0, to: digits.count, by: 2).map { index in
                try XCTUnwrap(UInt8(String(decoding: digits[index..<index + 2], as: UTF8.self), radix: 16))
            })
    }

    private func readVectors<Value: Decodable>(_ name: String) throws -> Value {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("vectors/valid/\(name).json")
        return try JSONDecoder().decode(Value.self, from: Data(contentsOf: url))
    }
}
