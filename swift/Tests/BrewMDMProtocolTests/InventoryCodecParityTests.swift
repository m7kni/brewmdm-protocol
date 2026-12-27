import BrewMDMProtocol
import Foundation
import XCTest

final class InventoryCodecParityTests: XCTestCase {
    func testSharedInventoryCodecVectors() throws {
        let path = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent("vectors/inventory-codec-parity.json")
        let corpus = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(contentsOf: path)) as? [String: Any])
        let base = try XCTUnwrap(corpus["base"] as? [String: [String: Any]])
        let cases = try XCTUnwrap(corpus["cases"] as? [[String: Any]])
        XCTAssertFalse(cases.isEmpty)
        for entry in cases {
            let name = try XCTUnwrap(entry["name"] as? String)
            let record = try XCTUnwrap(entry["record"] as? String)
            let valid = try XCTUnwrap(entry["valid"] as? Bool)
            let overrides = try XCTUnwrap(entry["overrides"] as? [String: Any])
            let payload = applying(overrides, to: try XCTUnwrap(base[record]))
            let wire = try JSONSerialization.data(withJSONObject: payload)
            let decode: (Data) throws -> Void
            switch record {
            case "homebrew-snapshot": decode = { _ = try HomebrewInventoryConformance.decodeSnapshotV2(from: $0) }
            case "device-facts": decode = { _ = try DeviceFactsProtocolV4.decode($0) }
            case "definitions": decode = { _ = try CustomAttributesProtocolV1.decodeDefinitions($0) }
            case "values": decode = { _ = try CustomAttributesProtocolV1.decodeValues($0) }
            case "dependency-edges": decode = { _ = try HomebrewDependencyEdgesProtocolV1.decode($0) }
            default:
                XCTFail("unknown record \(record)")
                continue
            }
            do {
                try decode(wire)
                XCTAssertTrue(valid, "\(name): expected rejection")
            } catch {
                XCTAssertFalse(valid, "\(name): expected acceptance: \(error)")
                if record == "homebrew-snapshot" {
                    XCTAssertEqual((error as? HomebrewInventoryProtocolError)?.code, .invalidContent, name)
                }
            }
        }
    }

    // Objects merge; arrays and all other JSON values replace the base value.
    private func applying(_ overrides: [String: Any], to base: [String: Any]) -> [String: Any] {
        base.merging(overrides) { old, new in
            guard let base = old as? [String: Any], let patch = new as? [String: Any] else { return new }
            return applying(patch, to: base)
        }
    }
}
