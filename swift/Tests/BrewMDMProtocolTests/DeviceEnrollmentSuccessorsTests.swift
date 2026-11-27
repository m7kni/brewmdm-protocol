import Foundation
import XCTest
@testable import BrewMDMProtocol

final class DeviceEnrollmentSuccessorsTests: XCTestCase {
  private typealias Initiation = DeviceAuthenticationProtocolV2
  private typealias Proposal = DeviceEnrollmentCommitmentProtocolV2

  func testExactCustodyAndOriginalByteDigests() throws {
    for item in try vectors().valid {
      let initiation = try Initiation.decodeInteractiveClaimInitiationV3(item.initiation.bytes)
      let record = try DeviceEnrollmentRecordV2.decode(item.record.bytes)
      let proposal = try Proposal.decodePlatformPrefixProposal(item.proposal.bytes)
      XCTAssertEqual(initiation.platform, item.name)
      XCTAssertEqual(record.platform, item.name)
      XCTAssertEqual(proposal.platform, item.name)
      XCTAssertEqual(initiation.deviceIdentityCustody, record.deviceIdentityCustody)
      XCTAssertEqual(initiation.deviceIdentityCustody, proposal.deviceIdentityCustody)
      XCTAssertEqual(record.deviceIdentityCustodyClass, "software-unattested")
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
      try assertIngress(item.record, DeviceAuthenticationV2Limits.enrollmentIngressBytes) {
        _ = try DeviceEnrollmentRecordV2.decode($0)
      }
      try assertIngress(item.proposal, Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes)) {
        _ = try Proposal.platformPrefixProposalBodyDigest($0)
      }
    }
  }

  func testRefusalsIncludingPredecessors() throws {
    for item in try vectors().invalid {
      let raw = Data(item.raw.utf8)
      switch item.kind {
      case "initiation":
        XCTAssertThrowsError(try Initiation.interactiveClaimInitiationBodyDigestV3(raw), item.name)
      case "record":
        XCTAssertThrowsError(try DeviceEnrollmentRecordV2.decode(raw), item.name)
      case "proposal":
        XCTAssertThrowsError(try Proposal.platformPrefixProposalBodyDigest(raw), item.name)
      default:
        XCTFail("Unknown vector kind \(item.kind)")
      }
    }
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

  private struct Vectors: Decodable {
    struct Valid: Decodable { let name: String; let initiation, record, proposal: Entry }
    struct Invalid: Decodable { let kind, name, raw: String }
    let valid: [Valid]
    let invalid: [Invalid]
  }

  private func vectors() throws -> Vectors {
    let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
      .deletingLastPathComponent().deletingLastPathComponent()
    return try JSONDecoder().decode(Vectors.self, from: Data(contentsOf:
      root.appendingPathComponent("vectors/valid/device-enrollment-successors.json")))
  }
}
