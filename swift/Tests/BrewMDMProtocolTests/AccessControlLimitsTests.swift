import BrewMDMProtocol
// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest

private struct AccessControlBoundaryVectors: Decodable {
    struct Ceiling: Decodable {
        let id: String
        let key: String
        let selector: String
        let accepted: Bool
    }
    struct Burst: Decodable {
        let id: String
        let selector: String
        let outcome: String
    }
    let ceilings: [Ceiling]
    let refusedKeys: [String]
    let burst: [Burst]
}

final class AccessControlLimitsTests: XCTestCase {
    private func repositoryFile(_ path: String) throws -> Data {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        return try Data(contentsOf: root.appendingPathComponent(path))
    }

    private func source() throws -> [String: Int] {
        try JSONDecoder().decode([String: Int].self, from: repositoryFile("schema/access-control-limits.v1.json"))
    }

    private func select(_ selector: String, _ limit: Int) throws -> Int {
        switch selector {
        case "limit", "threshold": return limit
        case "limit-1", "threshold-1": return limit - 1
        case "limit+1", "threshold+1": return limit + 1
        case "zero": return 0
        case "negative": return -1
        default:
            XCTFail("unknown selector \(selector)")
            throw AccessControlBoundErrorV1.invalidBound
        }
    }

    func testGeneratedConstantsMatchSource() throws {
        let generated = [
            "formatVersion": AccessControlLimitsV1.formatVersion,
            "customRoleNameMaximumCodePoints": AccessControlLimitsV1.customRoleNameMaximumCodePoints,
            "liveCustomRolesMaximum": AccessControlLimitsV1.liveCustomRolesMaximum,
            "sensitiveRevealBurstThreshold": AccessControlLimitsV1.sensitiveRevealBurstThreshold,
            "sensitiveRevealBurstWindowSeconds": AccessControlLimitsV1.sensitiveRevealBurstWindowSeconds,
        ]
        XCTAssertEqual(try source(), generated)
    }

    func testBoundaryVectors() throws {
        let source = try source()
        let vectors = try JSONDecoder().decode(
            AccessControlBoundaryVectors.self,
            from: repositoryFile("vectors/access-control-limits-boundaries.v1.json"))
        XCTAssertFalse(vectors.ceilings.isEmpty || vectors.burst.isEmpty || vectors.refusedKeys.isEmpty)
        for vector in vectors.ceilings {
            let limit = try XCTUnwrap(source[vector.key], vector.id)
            let value = try select(vector.selector, limit)
            if vector.accepted {
                XCTAssertNoThrow(try validateAccessControlBoundV1(vector.key, value), vector.id)
            } else {
                XCTAssertThrowsError(try validateAccessControlBoundV1(vector.key, value), vector.id)
            }
        }
        for key in vectors.refusedKeys {
            XCTAssertThrowsError(try validateAccessControlBoundV1(key, 1), key)
        }
        let threshold = try XCTUnwrap(source["sensitiveRevealBurstThreshold"])
        for vector in vectors.burst {
            let count = try select(vector.selector, threshold)
            let outcome: String
            do { outcome = try sensitiveRevealBurstReachedV1(count) ? "reached" : "quiet" } catch { outcome = "refused" }
            XCTAssertEqual(outcome, vector.outcome, vector.id)
        }
    }
}
