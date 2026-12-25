import BrewMDMProtocol
// Copyright 2026 BrewMDM contributors
// SPDX-License-Identifier: Apache-2.0
import Foundation
import XCTest

final class AccountDrivenLimitsTests: XCTestCase {
    func testLimitsSourceEnforced() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("schema/account-driven-limits.v1.json"))
        let source = try JSONDecoder().decode([String: Int].self, from: data)
        XCTAssertEqual(source["formatVersion"], AccountDrivenLimitsV1.formatVersion)
        for (key, limit) in source where key != "formatVersion" {
            func check(_ value: Int, _ valid: Bool) {
                if valid {
                    XCTAssertNoThrow(try validateAccountDrivenBoundV1(key, value), "\(key)=\(value)")
                } else {
                    XCTAssertThrowsError(try validateAccountDrivenBoundV1(key, value), "\(key)=\(value)")
                }
            }
            check(limit, true)
            check(-1, false)
            let minimum = key == "authenticationStartGlobalRefillSeconds" || key == "authenticationStartAccountRefillSeconds"
            if minimum {
                check(limit - 1, false)
                check(limit + 1, true)
            } else {
                check(limit + 1, false)
                if key == "tokenBytes" { check(limit - 1, false) } else if limit > 1 { check(limit - 1, true) }
            }
            check(0, key == "globalActiveCeremonies" || key == "accountActiveCeremonies")
        }
        for key in ["formatVersion", "unknown", "constructor"] {
            XCTAssertThrowsError(try validateAccountDrivenBoundV1(key, 1))
        }
    }
}
