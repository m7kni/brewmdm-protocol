import Foundation
import XCTest

@testable import BrewMDMProtocol

final class TapOperationProtocolTests: XCTestCase {
    private struct PublicRemoteCase: Decodable {
        let id: String
        let remote: String
        let expected: String
        let reason: String
    }

    private var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    func testSharedVectorsComprehendPublicTapFieldsAndDigest() throws {
        let request = try decodeTapOperationRequestV1(Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/valid/tap-operation-request-v1.json")))
        XCTAssertEqual(request.tap.name, "brewmdm/tools")
        XCTAssertEqual(request.tap.gitRemoteURL, "https://github.com/brewmdm/homebrew-tools.git")
        XCTAssertEqual(request.tap.credentialHandoff, tapCredentialHandoffV1)
        let offer = try decodeTapOperationOfferV1(Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/valid/tap-operation-offer-v1.json")))
        XCTAssertEqual(offer.tap.connectionTrust, tapConnectionTrustV1)
        let draft = TapOperationOfferDraftV1(
            operationId: offer.operationId, deliveryAttemptId: offer.deliveryAttemptId, requestDigest: offer.requestDigest, targetBinding: offer.targetBinding, tap: offer.tap,
            policyIdentity: offer.policyIdentity, offeredAt: offer.offeredAt, leaseExpiresAt: offer.leaseExpiresAt)
        XCTAssertEqual(try buildTapOperationOfferV1(draft), offer)
    }

    func testSharedPublicRemoteVectors() throws {
        let corpus = try JSONDecoder().decode([PublicRemoteCase].self, from: Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/tap-public-remotes-v1.json")))
        let source = try JSONSerialization.jsonObject(with: Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/valid/tap-operation-request-v1.json"))) as! [String: Any]
        for item in corpus {
            var request = source
            var tap = request["tap"] as! [String: Any]
            tap["gitRemoteURL"] = item.remote
            request["tap"] = tap
            let data = try JSONSerialization.data(withJSONObject: request)
            switch item.expected {
            case "accept":
                XCTAssertNoThrow(try decodeTapOperationRequestV1(data), "\(item.id): \(item.reason)")
            case "reject":
                XCTAssertThrowsError(try decodeTapOperationRequestV1(data), "\(item.id): \(item.reason)")
            default:
                XCTFail("\(item.id): unknown expected verdict \(item.expected)")
            }
        }
    }

    func testRejectsCredentialMembersAndNonPublicRemoteShapes() throws {
        let source = try JSONSerialization.jsonObject(with: Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/valid/tap-operation-request-v1.json"))) as! [String: Any]
        var credential = source
        var credentialTap = credential["tap"] as! [String: Any]
        credentialTap["credential"] = "forbidden"
        credential["tap"] = credentialTap
        XCTAssertThrowsError(try decodeTapOperationRequestV1(JSONSerialization.data(withJSONObject: credential)))
        for remote in [
            "http://github.com/brewmdm/homebrew-tools.git", "https://user@github.com/brewmdm/homebrew-tools.git", "https://github.com:443/brewmdm/homebrew-tools.git",
            "https://github.com/brewmdm/homebrew-tools.git?token=x", "https://github.com/brewmdm/homebrew-tools.git#main", "https://127.0.0.1/brewmdm/homebrew-tools.git",
            "https://localhost/brewmdm/homebrew-tools.git", "https://git.local/brewmdm/homebrew-tools.git", "https://github.com/brewmdm//homebrew-tools.git",
            "https://github.com/brewmdm/../homebrew-tools.git", "https://github.com/brewmdm/%68omebrew-tools.git", "https://GitHub.com/brewmdm/homebrew-tools.git",
        ] {
            var invalid = source
            var tap = invalid["tap"] as! [String: Any]
            tap["gitRemoteURL"] = remote
            invalid["tap"] = tap
            XCTAssertThrowsError(try decodeTapOperationRequestV1(JSONSerialization.data(withJSONObject: invalid)), remote)
        }
    }

    func testSharedInvalidTapOperationVectorsV1() throws {
        let data = try Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/invalid/tap-operation-v1.json"))
        let manifest = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let cases = try XCTUnwrap(manifest["cases"] as? [[String: Any]])
        XCTAssertEqual(cases.count, 3)
        for item in cases {
            let name = item["name"] as? String ?? "invalid"
            let value = try XCTUnwrap(item["value"] as? [String: Any], name)
            let encoded = try JSONSerialization.data(withJSONObject: value)
            switch value["schemaId"] as? String {
            case "urn:brewmdm:protocol:tap-operation-request:v1":
                XCTAssertThrowsError(try decodeTapOperationRequestV1(encoded), name)
            case "urn:brewmdm:protocol:tap-operation-offer:v1":
                XCTAssertThrowsError(try decodeTapOperationOfferV1(encoded), name)
            default:
                XCTFail("unexpected schemaId in \(name)")
            }
        }
    }

    func testRejectsNoncanonicalUnsignedIntegerTokens() throws {
        let raw = try String(contentsOf: repositoryRoot.appendingPathComponent("vectors/valid/tap-operation-request-v1.json"), encoding: .utf8)
        for malformed in [
            raw.replacingOccurrences(of: #""protocolVersion": 1"#, with: #""protocolVersion": true"#),
            raw.replacingOccurrences(of: #""createdAt": 1770768000"#, with: #""createdAt": true"#),
            raw.replacingOccurrences(of: #""protocolVersion": 1"#, with: #""protocolVersion": 1.0"#),
            raw.replacingOccurrences(of: #""protocolVersion": 1"#, with: #""protocolVersion": 1e0"#),
            raw.replacingOccurrences(of: #""createdAt": 1770768000"#, with: #""createdAt": 1770768000.0"#),
        ] {
            XCTAssertNotEqual(malformed, raw)
            XCTAssertThrowsError(try decodeTapOperationRequestV1(Data(malformed.utf8)))
        }
    }

    func testNestedCreatorNumbersRejectBooleansWithoutTighteningNumberSyntax() throws {
        var request =
            try JSONSerialization.jsonObject(
                with: Data(contentsOf: repositoryRoot.appendingPathComponent("vectors/valid/tap-operation-request-v1.json"))
            ) as! [String: Any]
        request["creator"] = [
            "kind": "device-self-service",
            "deviceId": "33333333-3333-4333-8333-333333333333",
            "localUser": [
                "kind": "local-macos-user",
                "uid": 501,
                "auditSessionId": 7,
            ],
        ]
        let data = try JSONSerialization.data(withJSONObject: request, options: [.sortedKeys])
        let raw = String(decoding: data, as: UTF8.self)
        XCTAssertNoThrow(try decodeTapOperationRequestV1(data))

        let fractional = raw.replacingOccurrences(of: #""uid":501"#, with: #""uid":501.0"#)
        XCTAssertNotEqual(fractional, raw)
        XCTAssertNoThrow(try decodeTapOperationRequestV1(Data(fractional.utf8)))

        let boolean = raw.replacingOccurrences(of: #""uid":501"#, with: #""uid":true"#)
        XCTAssertNotEqual(boolean, raw)
        XCTAssertThrowsError(try decodeTapOperationRequestV1(Data(boolean.utf8)))
    }
}
