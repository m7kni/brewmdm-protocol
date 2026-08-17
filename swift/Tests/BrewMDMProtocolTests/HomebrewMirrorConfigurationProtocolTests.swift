import Foundation
import XCTest

@testable import BrewMDMProtocol

final class HomebrewMirrorConfigurationProtocolTests: XCTestCase {
    private var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    func testSharedValidVectorRoundTripsExactCoordinates() throws {
        let data = try Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/valid/homebrew-mirror-configuration-v1.json"))
        let value = try HomebrewMirrorConfigurationProtocolV1.decode(data)

        XCTAssertEqual(value.apiBaseURL, "https://mirror.internal.example:8443/homebrew/api")
        XCTAssertEqual(value.artifactBaseURL, "https://10.20.30.40/homebrew/v2")
        XCTAssertTrue(HomebrewMirrorConfigurationProtocolV1.validURL("https://[2001:db8::1]:9443/homebrew/v2"))
        XCTAssertEqual(
            try HomebrewMirrorConfigurationProtocolV1.decode(
                HomebrewMirrorConfigurationProtocolV1.encode(value)
            ),
            value
        )
    }

    func testSharedInvalidVectorsAreRejected() throws {
        let baselineData = try Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/valid/homebrew-mirror-configuration-v1.json"))
        let baseline = try XCTUnwrap(JSONSerialization.jsonObject(with: baselineData) as? [String: Any])
        let invalidData = try Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/invalid/homebrew-mirror-configuration-v1.json"))
        let corpus = try XCTUnwrap(JSONSerialization.jsonObject(with: invalidData) as? [String: Any])
        let cases = try XCTUnwrap(corpus["cases"] as? [[String: Any]])

        for item in cases {
            let name = try XCTUnwrap(item["name"] as? String)
            let candidate: [String: Any]
            if let value = item["value"] as? [String: Any] {
                candidate = value
            } else {
                let recipe = try XCTUnwrap(item["recipe"] as? [String: Any])
                let field = try XCTUnwrap(recipe["field"] as? String)
                let path = try XCTUnwrap(recipe["path"] as? String)
                let repeated = try XCTUnwrap(recipe["repeat"] as? String)
                let count = try XCTUnwrap(recipe["count"] as? Int)
                var mutated = baseline
                mutated[field] = path + String(repeating: repeated, count: count)
                candidate = mutated
            }
            let candidateData = try JSONSerialization.data(withJSONObject: candidate)
            XCTAssertThrowsError(
                try HomebrewMirrorConfigurationProtocolV1.decode(candidateData),
                name
            )
        }
    }

    func testDuplicateMembersAreRejectedBeforeDecoding() throws {
        let data = try Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/invalid/homebrew-mirror-configuration-duplicate-key.raw"))
        XCTAssertThrowsError(try HomebrewMirrorConfigurationProtocolV1.decode(data))
    }
}
