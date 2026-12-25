import Foundation
import XCTest

@testable import BrewMDMProtocol

final class UpgradeSafetyProtocolTests: XCTestCase {
    func testSharedVectorsAndTransitions() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let object = try JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent("vectors/valid/upgrade-safety-v1.json"))) as! [String: Any]
        let status = try UpgradeSafetyProtocolV1.decodeStatus(JSONSerialization.data(withJSONObject: object["status"]!))
        let receipt = try UpgradeSafetyProtocolV1.decodeReceipt(JSONSerialization.data(withJSONObject: object["receipt"]!))
        let escapingStatus = try UpgradeSafetyProtocolV1.decodeStatus(JSONSerialization.data(withJSONObject: object["escapingStatus"]!))
        XCTAssertEqual(String(data: try UpgradeSafetyProtocolV1.statusDigest(status).preimage, encoding: .utf8), object["statusPreimage"] as? String)
        XCTAssertEqual(String(data: try UpgradeSafetyProtocolV1.receiptDigest(receipt).preimage, encoding: .utf8), object["receiptPreimage"] as? String)
        XCTAssertEqual(String(data: try UpgradeSafetyProtocolV1.statusDigest(escapingStatus).preimage, encoding: .utf8), object["escapingStatusPreimage"] as? String)
        XCTAssertTrue(UpgradeSafetyProtocolV1.validTransition(from: .ready, to: .started))
        XCTAssertFalse(UpgradeSafetyProtocolV1.validTransition(from: .evaluating, to: .started))
    }
    func testNotificationGraceRequiresItsAnchor() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let object = try JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent("vectors/valid/upgrade-safety-v1.json"))) as! [String: Any]
        var status = try UpgradeSafetyProtocolV1.decodeStatus(JSONSerialization.data(withJSONObject: object["status"]!))
        status.sequence = 1
        status.previousStatusDigest = status.statusDigest
        status.state = .notificationGrace
        status.observedBlockingProcesses = [UpgradeSafetyObservedBlockingProcessV1(value: "com.example.app")]
        status.observedBlockingProcessCount = 1
        status.nextEvaluationAt = status.observedAt + 900
        status.notificationGraceStartedAt = nil
        status.statusDigest = try UpgradeSafetyProtocolV1.statusDigest(status).digest
        XCTAssertFalse(UpgradeSafetyProtocolV1.valid(status))
    }
}
