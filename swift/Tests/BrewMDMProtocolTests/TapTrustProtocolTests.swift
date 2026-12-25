import Foundation
import XCTest

@testable import BrewMDMProtocol

final class TapTrustProtocolTests: XCTestCase {
    private struct CodecCase: Decodable {
        let id: String
        let rawJson: String
        let expected: String
    }
    private struct Context: Decodable {
        let instanceId: String
        let deviceId: String
        let issuedPolicyIdentity: PolicyIdentityV1
        let tapTrust: [TapTrustEntryV1]
    }
    private struct BindingCase: Decodable {
        let id: String
        let report: TapTrustApplicationReportV1
        let instanceId: String?
        let deviceId: String?
        let issuedPolicyIdentity: PolicyIdentityV1?
        let tapTrust: [TapTrustEntryV1]?
        let expected: String
    }
    private struct Corpus: Decodable {
        let context: Context
        let reportCases: [CodecCase]
        let tapTrustCases: [CodecCase]
        let bindingCases: [BindingCase]
    }

    private var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
    }

    private func data(_ path: String) throws -> Data {
        try Data(contentsOf: repositoryRoot.appendingPathComponent(path))
    }

    func testLimitComesFromLimitsFile() throws {
        let limits = try JSONSerialization.jsonObject(with: data("schema/tap-trust-limits.v1.json"))
        let defs = (limits as? [String: Any])?["$defs"] as? [String: Any]
        let maxItems = (defs?["tapList"] as? [String: Any])?["maxItems"] as? NSNumber
        XCTAssertEqual(maxItems?.uint64Value, TapTrustLimitsV1.maximumTaps)
    }

    func testSharedFixtureDecodesAndBinds() throws {
        let fixture =
            try JSONSerialization.jsonObject(with: data("vectors/valid/managed-tap-trust-v1.json"))
            as! [String: Any]
        let policy = fixture["policy"] as! [String: Any]
        XCTAssertEqual(policy["schemaId"] as? String, TapTrustV1Constants.effectivePolicySchemaIdV8)
        let payload = policy["payload"] as! [String: Any]
        let tapTrust = try decodeTapTrustV1(
            JSONSerialization.data(withJSONObject: payload["tapTrust"]!, options: [.withoutEscapingSlashes]))
        XCTAssertEqual(tapTrust.map(\.identity), ["example/extras", "example/tools"])
        let report = try decodeTapTrustApplicationReportV1(
            JSONSerialization.data(withJSONObject: fixture["report"]!, options: [.withoutEscapingSlashes]))
        XCTAssertEqual(report.state, TapTrustV1Constants.stateVerified)
        let issued = try JSONDecoder().decode(
            PolicyIdentityV1.self,
            from: JSONSerialization.data(withJSONObject: fixture["issuedPolicyIdentity"]!))
        XCTAssertNoThrow(
            try verifyTapTrustApplicationReportBindingV1(
                report, instanceId: policy["instanceId"] as! String, deviceId: policy["deviceId"] as! String,
                issued: issued, tapTrust: tapTrust))
        XCTAssertEqual(
            try decodeTapTrustApplicationReportV1(encodeTapTrustApplicationReportV1(report)), report)
    }

    func testEncodeKeepsEmptyReadbackExplicit() throws {
        let fixture =
            try JSONSerialization.jsonObject(with: data("vectors/valid/managed-tap-trust-v1.json"))
            as! [String: Any]
        var report = try decodeTapTrustApplicationReportV1(
            JSONSerialization.data(withJSONObject: fixture["report"]!, options: [.withoutEscapingSlashes]))
        report.appliedTaps = []
        let encoded = try encodeTapTrustApplicationReportV1(report)
        XCTAssertTrue(String(decoding: encoded, as: UTF8.self).contains("\"appliedTaps\":[]"))
        XCTAssertEqual(try decodeTapTrustApplicationReportV1(encoded).appliedTaps, [])
        report.appliedTaps = nil
        XCTAssertThrowsError(try encodeTapTrustApplicationReportV1(report))
        report.state = TapTrustV1Constants.stateUnavailable
        let unavailable = try encodeTapTrustApplicationReportV1(report)
        XCTAssertFalse(String(decoding: unavailable, as: UTF8.self).contains("appliedTaps"))
    }

    func testSharedCodecCorpus() throws {
        let corpus = try JSONDecoder().decode(
            Corpus.self, from: data("vectors/managed-tap-trust-codec-v1.json"))
        XCTAssertFalse(corpus.reportCases.isEmpty)
        XCTAssertFalse(corpus.tapTrustCases.isEmpty)
        XCTAssertFalse(corpus.bindingCases.isEmpty)
        for item in corpus.reportCases {
            let accepted = (try? decodeTapTrustApplicationReportV1(Data(item.rawJson.utf8))) != nil
            XCTAssertEqual(accepted, item.expected == "accept", "report \(item.id)")
        }
        for item in corpus.tapTrustCases {
            let accepted = (try? decodeTapTrustV1(Data(item.rawJson.utf8))) != nil
            XCTAssertEqual(accepted, item.expected == "accept", "tapTrust \(item.id)")
        }
        for item in corpus.bindingCases {
            let accepted =
                (try? verifyTapTrustApplicationReportBindingV1(
                    item.report, instanceId: item.instanceId ?? corpus.context.instanceId,
                    deviceId: item.deviceId ?? corpus.context.deviceId,
                    issued: item.issuedPolicyIdentity ?? corpus.context.issuedPolicyIdentity,
                    tapTrust: item.tapTrust ?? corpus.context.tapTrust)) != nil
            XCTAssertEqual(accepted, item.expected == "accept", "binding \(item.id)")
        }
    }
}
