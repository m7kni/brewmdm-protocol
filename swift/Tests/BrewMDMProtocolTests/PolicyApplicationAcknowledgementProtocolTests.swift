import Foundation
import XCTest

@testable import BrewMDMProtocol

final class PolicyApplicationAcknowledgementProtocolTests: XCTestCase {
    func testVectorsAndStrictConditionalReason() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        for name in ["policy-application-acknowledgement-v1.json", "policy-application-acknowledgement-refused-v1.json", "policy-application-acknowledgement-failed-v1.json"] {
            XCTAssertNoThrow(try PolicyApplicationAcknowledgementProtocolV1.decode(Data(contentsOf: root.appendingPathComponent("vectors/valid/\(name)"))))
        }
        for name in ["policy-application-acknowledgement-fractional-integer.raw", "policy-application-acknowledgement-exponent-integer.raw"] {
            XCTAssertThrowsError(try PolicyApplicationAcknowledgementProtocolV1.decode(Data(contentsOf: root.appendingPathComponent("vectors/invalid/\(name)"))))
        }
        let invalid = try JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent("vectors/invalid/policy-application-acknowledgement-v1.json"))) as! [String: Any]
        for item in invalid["cases"] as! [[String: Any]] {
            XCTAssertThrowsError(try PolicyApplicationAcknowledgementProtocolV1.decode(try JSONSerialization.data(withJSONObject: item["value"]!)), item["name"] as! String)
        }
        let valid = try JSONSerialization.jsonObject(with: Data(contentsOf: root.appendingPathComponent("vectors/valid/policy-application-acknowledgement-v1.json"))) as! [String: Any]
        XCTAssertThrowsError(try PolicyApplicationAcknowledgementProtocolV1.decode(try JSONSerialization.data(withJSONObject: valid.merging(["reason": "no"]) { _, new in new })))
        var refused = valid
        refused["outcome"] = "refused"
        XCTAssertThrowsError(try PolicyApplicationAcknowledgementProtocolV1.decode(try JSONSerialization.data(withJSONObject: refused)))
        refused["reason"] = String(repeating: "é", count: Int(PolicyApplicationAcknowledgementLimitsV1.reasonUTF8Bytes / 2 + 1))
        XCTAssertThrowsError(try PolicyApplicationAcknowledgementProtocolV1.decode(try JSONSerialization.data(withJSONObject: refused)))
        let duplicate = String(data: try JSONSerialization.data(withJSONObject: valid), encoding: .utf8)!.replacingOccurrences(
            of: "\"outcome\":\"applied\"", with: "\"outcome\":\"applied\",\"outcome\":\"failed\"")
        XCTAssertThrowsError(try PolicyApplicationAcknowledgementProtocolV1.decode(Data(duplicate.utf8)))
    }
}
