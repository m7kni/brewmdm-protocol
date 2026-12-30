import Foundation
import XCTest

@testable import BrewMDMProtocol

final class BrewCommandTelemetryProtocolTests: XCTestCase {
    func testValidAndInvalidVectors() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        for name in ["brew-command-telemetry-v1.json", "brew-command-telemetry-truncated-v1.json", "brew-command-telemetry-maximum-count-v1.json"] {
            let data = try Data(contentsOf: root.appendingPathComponent("vectors/valid/\(name)"))
            XCTAssertNoThrow(try BrewCommandTelemetryProtocolV1.decode(data), name)
        }

        let invalidData = try Data(contentsOf: root.appendingPathComponent("vectors/invalid/brew-command-telemetry-v1.json"))
        let manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: invalidData) as? [String: Any])
        let cases = try XCTUnwrap(manifest["cases"] as? [[String: Any]])
        XCTAssertEqual(cases.count, 11)
        for item in cases {
            if item["name"] as? String == "too-many-counter-records" {
                let counters = try XCTUnwrap((item["value"] as? [String: Any])?["counters"] as? [Any])
                XCTAssertEqual(counters.count, BrewCommandTelemetryLimitsV1.maximumCounterRecords + 1)
            }
            let value = try XCTUnwrap(item["value"])
            let data = try JSONSerialization.data(withJSONObject: value)
            XCTAssertThrowsError(try BrewCommandTelemetryProtocolV1.decode(data), item["name"] as? String ?? "invalid")
        }

        let validData = try Data(contentsOf: root.appendingPathComponent("vectors/valid/brew-command-telemetry-v1.json"))
        var tooMany = try XCTUnwrap(JSONSerialization.jsonObject(with: validData) as? [String: Any])
        let counter = try XCTUnwrap((tooMany["counters"] as? [[String: Any]])?.first)
        tooMany["counters"] = Array(repeating: counter, count: BrewCommandTelemetryLimitsV1.maximumCounterRecords + 1)
        let tooManyData = try JSONSerialization.data(withJSONObject: tooMany)
        XCTAssertThrowsError(try BrewCommandTelemetryProtocolV1.decode(tooManyData))
    }
}
