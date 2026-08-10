import Foundation
import XCTest
@testable import BrewMDMProtocol
final class BrewCommandTelemetryProtocolTests: XCTestCase {
  func testValidAndInvalidVectors() throws {
    let bundle = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    let valid = try Data(contentsOf: bundle.appendingPathComponent("../vectors/valid/brew-command-telemetry-v1.json"))
    XCTAssertEqual(try BrewCommandTelemetryProtocolV1.decode(valid).counters.count, 3)
    let invalid = ["{\"hashRevision\":\"brewmdm.brew-command-telemetry/v1\",\"windowStartedAt\":\"2026-08-10T10:00:00Z\",\"windowEndedAt\":\"2026-08-10T10:00:00Z\",\"truncated\":false,\"counters\":[]}", "{\"hashRevision\":\"brewmdm.brew-command-telemetry/v1\",\"windowStartedAt\":\"2026-08-10T09:00:00Z\",\"windowEndedAt\":\"2026-08-10T10:00:00Z\",\"counters\":[]}"]
    for raw in invalid { XCTAssertThrowsError(try BrewCommandTelemetryProtocolV1.decode(Data(raw.utf8))) }
  }
}
