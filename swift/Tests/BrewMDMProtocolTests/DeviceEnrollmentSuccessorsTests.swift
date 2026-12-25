import Foundation
import XCTest

@testable import BrewMDMProtocol

final class DeviceEnrollmentSuccessorsTests: XCTestCase {
    private typealias Initiation = DeviceAuthenticationProtocolV2
    private typealias Proposal = DeviceEnrollmentCommitmentProtocolV2

    func testExactCustodyAndOriginalByteDigests() throws {
        for item in try vectors().valid {
            let initiation = try Initiation.decodeInteractiveClaimInitiationV3(item.initiation.bytes)
            let proposal = try Proposal.decodePlatformPrefixProposal(item.proposal.bytes)
            XCTAssertEqual(initiation.platform, item.name)
            XCTAssertEqual(proposal.platform, item.name)
            XCTAssertEqual(initiation.deviceIdentityCustody, proposal.deviceIdentityCustody)
            XCTAssertThrowsError(try Initiation.decodeEnrollmentTransport(item.initiation.bytes))
            XCTAssertThrowsError(try DeviceEnrollmentCommitmentProtocolV1.decodePlatformPrefixProposal(item.proposal.bytes))
            for (entry, digest) in [
                (item.initiation, Initiation.interactiveClaimInitiationBodyDigestV3),
                (item.proposal, Proposal.platformPrefixProposalBodyDigest),
            ] {
                XCTAssertEqual(try digest(entry.bytes), try XCTUnwrap(entry.bodyDigest))
                let trimmed = Data(entry.raw.trimmingCharacters(in: .whitespacesAndNewlines).utf8)
                XCTAssertNotEqual(try digest(trimmed), entry.bodyDigest)
            }
            try assertIngress(item.initiation, DeviceAuthenticationV2Limits.enrollmentIngressBytes) {
                _ = try Initiation.interactiveClaimInitiationBodyDigestV3($0)
            }
            try assertIngress(item.proposal, Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes)) {
                _ = try Proposal.platformPrefixProposalBodyDigest($0)
            }
        }
    }

    /// Record v2 is a typed value the server builds, with no byte form and no byte bound. The class
    /// comes from the pair table; the public API has no way to supply one.
    func testRecordV2IsBuiltFromThePairTable() throws {
        let vectors = try vectors()
        for item in vectors.valid {
            let initiation = try Initiation.decodeInteractiveClaimInitiationV3(item.initiation.bytes)
            let record = try DeviceEnrollmentRecordV2(
                platform: initiation.platform, deviceIdentityCustody: initiation.deviceIdentityCustody)
            let stored = try XCTUnwrap(item.record.value).typed
            XCTAssertEqual(record, stored, item.name)
            XCTAssertEqual(try readBack(stored), record, item.name)
        }
        let refusals = vectors.invalid.filter { $0.kind == "record" }
        XCTAssertFalse(refusals.isEmpty)
        for item in refusals {
            let value = try XCTUnwrap(item.value)
            XCTAssertThrowsError(try readBack(value.typed), item.name)
            let build = {
                try DeviceEnrollmentRecordV2(
                    platform: value.platform ?? "", deviceIdentityCustody: value.deviceIdentityCustody ?? "")
            }
            // A valid pair still builds its exact row when only the stored class is invalid.
            let expected = vectors.valid.compactMap { $0.record.value }.first {
                $0.platform == value.platform && $0.deviceIdentityCustody == value.deviceIdentityCustody
            }
            if let expected {
                XCTAssertEqual(try build(), expected.typed, item.name)
            } else {
                XCTAssertThrowsError(try build(), item.name)
            }
        }
    }

    /// A record that is valid by itself but names the other platform must still be refused.
    func testCustodyEquality() throws {
        let cases = try vectors().equality
        XCTAssertTrue(cases.contains { $0.equal })
        XCTAssertTrue(cases.contains { !$0.equal })
        for item in cases {
            let check = {
                try Proposal.requireEqualCustody(
                    claimPlatform: item.claim.platform, claimCustody: item.claim.deviceIdentityCustody,
                    triples: item.triples.map {
                        DeviceCustodyTripleV2(
                            platform: $0.platform, deviceIdentityCustody: $0.deviceIdentityCustody,
                            homebrewPrefix: $0.homebrewPrefix)
                    })
            }
            if item.equal {
                XCTAssertNoThrow(try check(), item.name)
            } else {
                XCTAssertThrowsError(try check(), item.name)
            }
        }
    }

    func testRefusalsIncludingPredecessors() throws {
        for item in try vectors().invalid where item.kind != "record" {
            let raw = Data(try XCTUnwrap(item.raw, item.name).utf8)
            switch item.kind {
            case "initiation":
                XCTAssertThrowsError(try Initiation.interactiveClaimInitiationBodyDigestV3(raw), item.name)
            case "proposal":
                XCTAssertThrowsError(try Proposal.platformPrefixProposalBodyDigest(raw), item.name)
            default:
                XCTFail("Unknown vector kind \(item.kind)")
            }
        }
    }

    private func readBack(_ value: DeviceEnrollmentRecordV2) throws -> DeviceEnrollmentRecordV2 {
        try DeviceEnrollmentRecordV2(
            storedPlatform: value.platform, deviceIdentityCustody: value.deviceIdentityCustody,
            deviceIdentityCustodyClass: value.deviceIdentityCustodyClass)
    }

    private func assertIngress(_ entry: Entry, _ maximum: Int, decode: (Data) throws -> Void) throws {
        let padded = entry.bytes + Data(repeating: 0x20, count: maximum - entry.bytes.count)
        try decode(padded)
        XCTAssertThrowsError(try decode(padded + Data([0x20])))
    }

    private struct Entry: Decodable {
        let raw: String
        let bodyDigest: String?
        var bytes: Data { Data(raw.utf8) }
    }

    /// A typed record; JSON null or a missing member reads as nil.
    private struct RecordValue: Decodable {
        let platform, deviceIdentityCustody, deviceIdentityCustodyClass: String?
        var typed: DeviceEnrollmentRecordV2 {
            DeviceEnrollmentRecordV2(
                platform: platform ?? "", deviceIdentityCustody: deviceIdentityCustody ?? "",
                deviceIdentityCustodyClass: deviceIdentityCustodyClass ?? "")
        }
    }

    private struct Vectors: Decodable {
        struct Record: Decodable { let value: RecordValue? }
        struct Valid: Decodable {
            let name: String
            let initiation, proposal: Entry
            let record: Record
        }
        struct Invalid: Decodable {
            let kind, name: String
            let raw: String?
            let value: RecordValue?
        }
        struct Claim: Decodable { let platform, deviceIdentityCustody: String }
        struct Triple: Decodable { let platform, deviceIdentityCustody, homebrewPrefix: String }
        struct Equality: Decodable {
            let name: String
            let equal: Bool
            let claim: Claim
            let triples: [Triple]
        }
        let valid: [Valid]
        let invalid: [Invalid]
        let equality: [Equality]
    }

    private func vectors() throws -> Vectors {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        return try JSONDecoder().decode(
            Vectors.self,
            from: Data(
                contentsOf:
                    root.appendingPathComponent("vectors/valid/device-enrollment-successors.json")))
    }
}
