import Foundation
import XCTest

@testable import BrewMDMProtocol

extension BrewConfigurationProtocolTests {
    private struct V2Corpus: Decodable {
        let valid: [String: String]
        let invalid: [String: String]
        let rawInvalid: [String: String]
    }

    func testV2Vectors() throws {
        let corpus = try JSONDecoder().decode(V2Corpus.self, from: read("brew-configuration-v2.json"))
        let configuredStates: [(String, BrewConfigurationJSONValueV2?)] = [
            ("true-at-capacity", .bool(true)), ("false", .bool(false)), ("absent", nil),
        ]
        for (name, expected) in configuredStates {
            let raw = Data(try XCTUnwrap(corpus.valid[name]).utf8)
            let decoded = try BrewConfigurationProtocolV2.decode(raw)
            XCTAssertEqual(decoded.settings.first { $0.name == "HOMEBREW_VERIFY_ATTESTATIONS" }?.value, expected, name)
            XCTAssertEqual(try BrewConfigurationProtocolV2.decode(BrewConfigurationProtocolV2.encode(decoded)), decoded, name)
            XCTAssertThrowsError(try BrewConfigurationProtocolV1.decode(raw), name)
        }
        for invalid in [corpus.invalid, corpus.rawInvalid] {
            for (name, raw) in invalid {
                XCTAssertThrowsError(try BrewConfigurationProtocolV2.decode(Data(raw.utf8)), name)
            }
        }
        let disguised = Data(try XCTUnwrap(corpus.invalid["v1-with-opt-in"]).utf8)
        XCTAssertThrowsError(try BrewConfigurationProtocolV1.decode(disguised))
        XCTAssertThrowsError(try BrewConfigurationProtocolV2.decode(read("valid/brew-configuration-v1.json")))

        let full = try XCTUnwrap(corpus.valid["true-at-capacity"])
        let fullData = Data(full.utf8)
        let decoded = try BrewConfigurationProtocolV2.decode(fullData)
        XCTAssertEqual(decoded.settings.count, BrewConfigurationLimitsV2.maximumSettingRecords)
        let extra = String(full.dropLast(2)) + #",{"name":"HOMEBREW_VERIFY_ATTESTATIONS","value":false}]}"#
        XCTAssertThrowsError(try BrewConfigurationProtocolV2.decode(Data(extra.utf8)))
        let padded = fullData + Data(repeating: 0x20, count: BrewConfigurationLimitsV2.outerIngressBytes - fullData.count)
        XCTAssertEqual(try BrewConfigurationProtocolV2.decode(padded), decoded)
        XCTAssertThrowsError(try BrewConfigurationProtocolV2.decode(padded + Data([0x20])))
    }

    private struct V3Corpus: Decodable {
        let valid: [String: String]
        let invalid: [String: String]
        let strictInvalid: [String: String]
    }

    func testV3PublicProxyVectors() throws {
        let corpus = try JSONDecoder().decode(V3Corpus.self, from: read("brew-configuration-v3.json"))
        for (name, raw) in corpus.valid {
            let data = Data(raw.utf8)
            let decoded = try BrewConfigurationProtocolV3.decode(data)
            XCTAssertThrowsError(try BrewConfigurationProtocolV2.decode(data), name)
            let encoded = try BrewConfigurationProtocolV3.encode(decoded)
            XCTAssertEqual(try BrewConfigurationProtocolV3.decode(encoded), decoded, name)
            let source = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? NSDictionary)
            let written = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? NSDictionary)
            XCTAssertEqual(written, source, name)
            if name == "all-at-capacity" {
                let padded = data + Data(repeating: 0x20, count: BrewConfigurationLimitsV3.outerIngressBytes - data.count)
                XCTAssertEqual(try BrewConfigurationProtocolV3.decode(padded), decoded)
                XCTAssertThrowsError(try BrewConfigurationProtocolV3.decode(padded + Data([0x20])))
            }
        }
        for invalid in [corpus.invalid, corpus.strictInvalid] {
            for (name, raw) in invalid {
                XCTAssertThrowsError(try BrewConfigurationProtocolV3.decode(Data(raw.utf8)), name)
            }
        }
        let raw = try XCTUnwrap(corpus.valid["empty-bypass"])
        var typed = try BrewConfigurationProtocolV3.decode(Data(raw.utf8))
        typed.proxy.httpsProxy = "https://@proxy.example:443"
        XCTAssertThrowsError(try BrewConfigurationProtocolV3.encode(typed))
    }
}
final class BrewConfigurationProtocolTests: XCTestCase {
    private func read(_ path: String) -> Data {
        try! Data(contentsOf: URL(fileURLWithPath: "../../../vectors/" + path, relativeTo: URL(fileURLWithPath: #filePath).deletingLastPathComponent()))
    }
    func testVectors() throws {
        for path in ["valid/brew-configuration-v1.json", "valid/brew-configuration-empty-v1.json"] { XCTAssertNoThrow(try BrewConfigurationProtocolV1.decode(read(path))) }
        for path in [
            "invalid/brew-configuration-duplicate-name-v1.json", "invalid/brew-configuration-bool-for-integer-v1.json", "invalid/brew-configuration-out-of-bound-v1.json",
            "invalid/brew-configuration-unknown-name-v1.json", "invalid/brew-configuration-too-many-v1.json",
        ] { XCTAssertThrowsError(try BrewConfigurationProtocolV1.decode(read(path))) }
    }
}
