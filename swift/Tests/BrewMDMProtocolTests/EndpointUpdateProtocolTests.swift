import Foundation
import XCTest
@testable import BrewMDMProtocol

final class EndpointUpdateProtocolTests: XCTestCase {
  func testSharedSignedByteDigestAndSignatureVectors() throws {
    let vector = try JSONDecoder().decode(Vector.self, from: Data(contentsOf: root().appendingPathComponent("vectors/valid/endpoint-update-v1.json")))
    XCTAssertEqual(try EndpointUpdateProtocolV1.manifestSignedBytes(vector.manifest).map { String(format: "%02x", $0) }.joined(), vector.manifestSignedBytesHex)
    XCTAssertEqual(try EndpointUpdateProtocolV1.manifestDigest(vector.manifest), vector.manifestDigest)
    XCTAssertFalse(try EndpointUpdateProtocolV1.verifyManifest(vector.manifest))
    XCTAssertTrue(try EndpointUpdateProtocolV1.verifyManifestTestVector(vector.manifest))
    XCTAssertEqual(try EndpointUpdateProtocolV1.rollbackDirectiveSignedBytes(vector.rollbackDirective).map { String(format: "%02x", $0) }.joined(), vector.rollbackDirectiveSignedBytesHex)
    XCTAssertFalse(try EndpointUpdateProtocolV1.verifyRollbackDirective(vector.rollbackDirective))
    XCTAssertTrue(try EndpointUpdateProtocolV1.verifyRollbackDirectiveTestVector(vector.rollbackDirective))
    var releaseSignedRollback = vector.rollbackDirective
    releaseSignedRollback.signature = try XCTUnwrap(vector.rollbackDirectiveProjectReleaseSignature)
    XCTAssertFalse(try EndpointUpdateProtocolV1.verifyRollbackDirectiveTestVector(releaseSignedRollback))
    XCTAssertEqual(try EndpointUpdateProtocolV1.decodeManifest(JSONEncoder().encode(vector.manifest)), vector.manifest)
    XCTAssertEqual(try EndpointUpdateProtocolV1.decodeRollbackDirective(JSONEncoder().encode(vector.rollbackDirective)), vector.rollbackDirective)
  }

  func testRotationOverlapRootsRemainValidWhileProductionStaysClosed() throws {
    let vector = try JSONDecoder().decode(Vector.self, from: Data(contentsOf: root().appendingPathComponent("vectors/valid/endpoint-update-overlap-v1.json")))
    XCTAssertTrue(try EndpointUpdateProtocolV1.verifyManifestTestVector(vector.manifest))
    XCTAssertTrue(try EndpointUpdateProtocolV1.verifyRollbackDirectiveTestVector(vector.rollbackDirective))
    XCTAssertFalse(try EndpointUpdateProtocolV1.verifyManifest(vector.manifest))
    XCTAssertFalse(try EndpointUpdateProtocolV1.verifyRollbackDirective(vector.rollbackDirective))
  }

  func testTransportDecodeRejectsDuplicateKeysAndUnknownFields() throws {
    let vector = try JSONDecoder().decode(Vector.self, from: Data(contentsOf: root().appendingPathComponent("vectors/valid/endpoint-update-v1.json")))
    let duplicate = Data("{\"schemaId\":\"urn:brewmdm:protocol:endpoint-update-manifest:v1\",\"schemaId\":\"urn:brewmdm:protocol:endpoint-update-manifest:v1\",\"protocolVersion\":1,\"manifestId\":\"\(vector.manifest.manifestId)\",\"packageIdentifier\":\"\(vector.manifest.packageIdentifier)\",\"developerTeamIdentifier\":\"\(vector.manifest.developerTeamIdentifier)\",\"releaseVersion\":\"\(vector.manifest.releaseVersion)\",\"packageSha256\":\"\(vector.manifest.packageSha256)\",\"compatibility\":{\"minimumAgentVersion\":\"\(vector.manifest.compatibility.minimumAgentVersion)\",\"maximumAgentVersion\":\"\(vector.manifest.compatibility.maximumAgentVersion)\",\"minimumMacOSVersion\":\"\(vector.manifest.compatibility.minimumMacOSVersion)\",\"maximumMacOSVersion\":\"\(vector.manifest.compatibility.maximumMacOSVersion)\"},\"rolloutRing\":\"\(vector.manifest.rolloutRing.rawValue)\",\"issuedAt\":\(vector.manifest.issuedAt),\"expiresAt\":\(vector.manifest.expiresAt),\"signature\":\"\(vector.manifest.signature)\"}".utf8)
    XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeManifest(duplicate))
    var unknown = try JSONSerialization.jsonObject(with: JSONEncoder().encode(vector.rollbackDirective)) as! [String: Any]
    unknown["unknown"] = true
    XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeRollbackDirective(JSONSerialization.data(withJSONObject: unknown)))
  }

  func testManifestEnforcesSharedPackageSizeBoundaryVectors() throws {
    let vector = try JSONDecoder().decode(Vector.self, from: Data(contentsOf: root().appendingPathComponent("vectors/valid/endpoint-update-v1.json")))
    let boundaries = try JSONDecoder().decode(PackageSizeBoundaries.self, from: Data(contentsOf: root().appendingPathComponent("vectors/endpoint-update-package-size-boundaries.v1.json")))
    XCTAssertEqual(boundaries.schemaId, "urn:brewmdm:protocol:endpoint-update-package-size-boundaries:v1")
    for boundary in boundaries.cases {
      var manifest = vector.manifest
      switch boundary.selector {
      case "minimum": manifest.packageSizeBytes = UInt64(EndpointUpdateLimitsV1.minimumPackageSizeBytes)
      case "maximum": manifest.packageSizeBytes = UInt64(EndpointUpdateLimitsV1.maximumPackageSizeBytes)
      case "above-maximum": manifest.packageSizeBytes = UInt64(EndpointUpdateLimitsV1.maximumPackageSizeBytes) + 1
      default: XCTFail("unexpected package size selector \(boundary.selector)"); continue
      }
      if boundary.accepted { XCTAssertNoThrow(try EndpointUpdateProtocolV1.manifestSignedBytes(manifest), boundary.id) }
      else { XCTAssertThrowsError(try EndpointUpdateProtocolV1.manifestSignedBytes(manifest), boundary.id) }
    }
  }

  private func root() -> URL {
    var candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    while candidate.path != "/" {
      if FileManager.default.fileExists(atPath: candidate.appendingPathComponent("vectors/valid/endpoint-update-v1.json").path) { return candidate }
      candidate.deleteLastPathComponent()
    }
    preconditionFailure("repository root not found")
  }
}

private struct Vector: Decodable {
  let pinnedPublicKey: String
  let manifest: EndpointUpdateManifestV1
  let manifestSignedBytesHex: String
  let manifestDigest: String
  let rollbackDirective: RollbackDirectiveV1
  let rollbackDirectiveSignedBytesHex: String
  let rollbackDirectiveProjectReleaseSignature: String?
}

private struct PackageSizeBoundaries: Decodable {
  let schemaId: String
  let cases: [Case]

  struct Case: Decodable {
    let id: String
    let selector: String
    let accepted: Bool
  }
}
