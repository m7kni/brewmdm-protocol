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

    func testCanonicalizationEscapesEveryJSONControlCharacter() throws {
        let vector = try repositoryVector()
        let contentValue = try XCTUnwrap(vector["content"])
        let canonical = try XCTUnwrap(vector["canonicalContent"] as? String)
        var content = try JSONDecoder().decode(
            HomebrewInventoryContentV2.self,
            from: try JSONSerialization.data(withJSONObject: contentValue)
        )
        var controls = ""
        for value in 0 ... 0x1F {
            controls.unicodeScalars.append(try XCTUnwrap(UnicodeScalar(value)))
        }
        var metadata = try XCTUnwrap(content.catalogueMetadata.first)
        metadata.description = controls
        content.catalogueMetadata[0] = metadata

        let escapedControls = #"\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r\u000e\u000f\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f"#
        let expected = canonical.replacingOccurrences(
            of: #""description":"A terminal""#,
            with: "\"description\":\"\(escapedControls)\""
        )
        let actual = try HomebrewInventoryConformance.canonicalBytes(for: content)

        XCTAssertEqual(actual, Data(expected.utf8))
        XCTAssertNoThrow(try JSONSerialization.jsonObject(with: actual))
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
