import Foundation
import XCTest
@testable import BrewMDMProtocol

final class HomebrewInventoryV2Tests: XCTestCase {
    func testRepositoryVectorMatchesCanonicalBytesDigestAndStrictIngress() throws {
        let vector = try repositoryVector()
        let contentValue = try XCTUnwrap(vector["content"])
        let snapshotValue = try XCTUnwrap(vector["snapshot"])
        let canonical = try XCTUnwrap(vector["canonicalContent"] as? String)
        let digest = try XCTUnwrap(vector["sha256Base64url"] as? String)
        let content = try JSONDecoder().decode(
            HomebrewInventoryContentV2.self,
            from: try JSONSerialization.data(withJSONObject: contentValue)
        )
        let snapshotData = try JSONSerialization.data(withJSONObject: snapshotValue)

        XCTAssertEqual(try HomebrewInventoryConformance.canonicalBytes(for: content), Data(canonical.utf8))
        XCTAssertEqual(try HomebrewInventoryConformance.contentHash(for: content), digest)
        XCTAssertNoThrow(try HomebrewInventoryConformance.validate(content))
        XCTAssertNoThrow(try HomebrewInventoryConformance.verify(
            JSONDecoder().decode(HomebrewInventorySnapshotV2.self, from: snapshotData)
        ))
        XCTAssertEqual(
            try HomebrewInventoryConformance.decodeSnapshotV2(from: snapshotData).contentHash,
            digest
        )
        XCTAssertEqual(
            try HomebrewInventoryConformance.decodeSnapshotV2(from: snapshotData).endpointUpdateVariant,
            .test
        )
    }

    func testRejectsOutdatedMismatchAndUnknownMember() throws {
        let vector = try repositoryVector()
        var snapshot = try XCTUnwrap(vector["snapshot"] as? [String: Any])
        var content = try XCTUnwrap(snapshot["content"] as? [String: Any])
        var outdated = try XCTUnwrap(content["outdated"] as? [String: Any])
        outdated["formulae"] = []
        content["outdated"] = outdated
        snapshot["content"] = content
        XCTAssertThrowsError(
            try HomebrewInventoryConformance.decodeSnapshotV2(
                from: JSONSerialization.data(withJSONObject: snapshot)
            )
        )

        let raw = try String(
            data: JSONSerialization.data(withJSONObject: vector["snapshot"] as Any),
            encoding: .utf8
        )
        let unknown = try XCTUnwrap(raw).replacingOccurrences(
            of: "\"contentHash\":",
            with: "\"unexpected\":true,\"contentHash\":"
        )
        XCTAssertThrowsError(try HomebrewInventoryConformance.decodeSnapshotV2(from: Data(unknown.utf8)))
    }

    func testEndpointUpdateVariantIsClosedMetadataExcludedFromContentDigest() throws {
        let vector = try repositoryVector()
        var snapshot = try XCTUnwrap(vector["snapshot"] as? [String: Any])
        let digest = try XCTUnwrap(snapshot["contentHash"] as? String)
        snapshot["endpointUpdateVariant"] = "production"
        let production = try HomebrewInventoryConformance.decodeSnapshotV2(
            from: JSONSerialization.data(withJSONObject: snapshot)
        )
        XCTAssertEqual(production.endpointUpdateVariant, .production)
        XCTAssertEqual(production.contentHash, digest)

        snapshot["endpointUpdateVariant"] = "development"
        XCTAssertThrowsError(
            try HomebrewInventoryConformance.decodeSnapshotV2(
                from: JSONSerialization.data(withJSONObject: snapshot)
            )
        )
        snapshot.removeValue(forKey: "endpointUpdateVariant")
        XCTAssertThrowsError(
            try HomebrewInventoryConformance.decodeSnapshotV2(
                from: JSONSerialization.data(withJSONObject: snapshot)
            )
        )
    }
}

private func repositoryVector() throws -> [String: Any] {
    let source = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("vectors/valid/homebrew-inventory-v2.json")
    return try XCTUnwrap(
        JSONSerialization.jsonObject(with: Data(contentsOf: source)) as? [String: Any]
    )
}
