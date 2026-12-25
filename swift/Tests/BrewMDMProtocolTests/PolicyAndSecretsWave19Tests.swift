import Foundation
import XCTest

@testable import BrewMDMProtocol

final class PolicyAndSecretsWave19Tests: XCTestCase {
    func testRepositoryVectorsDecode() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        func vector(_ name: String) throws -> Data { try Data(contentsOf: root.appendingPathComponent("vectors/valid/\(name)")) }
        _ = try EndpointSecretProtocolV1.decodeDelivery(vector("endpoint-secret-delivery-v1.json"))
        _ = try LicenceEvidenceProtocolV1.decode(vector("install-candidate-licence-evidence-v1.json"))
        _ = try EffectivePolicyProtocolV2.decodePayload(from: vector("effective-policy-policy-terms-v2.json"))
        _ = try AgentDiagnosticsProtocolV1.decodeConfiguration(vector("agent-diagnostics-level-v1.json"))
    }

    func testEndpointFilesystemLocationsAndReceiptValuesAreUnrepresentable() throws {
        let delivery =
            #"{"schemaId":"urn:brewmdm:protocol:endpoint-secret-delivery:v1","protocolVersion":1,"operationId":"11111111-1111-4111-8111-111111111111","deliveryAttemptId":"22222222-2222-4222-8222-222222222222","offerDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","deliveryId":"33333333-3333-4333-8333-333333333333","bindings":[{"secretId":"44444444-4444-4444-8444-444444444444","revisionId":"55555555-5555-4555-8555-555555555555","environmentVariableName":"BREWMDM_TEST_MARKER","wrappedValue":"synthetic-marker","path":"/tmp/value"}]}"#
        XCTAssertThrowsError(try EndpointSecretProtocolV1.decodeDelivery(Data(delivery.utf8)))

        let receipt =
            #"{"schemaId":"urn:brewmdm:protocol:endpoint-secret-receipt:v1","protocolVersion":1,"operationId":"11111111-1111-4111-8111-111111111111","deliveryAttemptId":"22222222-2222-4222-8222-222222222222","offerDigest":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","deliveryId":"33333333-3333-4333-8333-333333333333","bindings":[{"secretId":"44444444-4444-4444-8444-444444444444","revisionId":"55555555-5555-4555-8555-555555555555","environmentVariableName":"BREWMDM_TEST_MARKER","wrappedValue":"synthetic-marker"}],"acceptedAt":1786489200}"#
        XCTAssertThrowsError(try EndpointSecretProtocolV1.decodeReceipt(Data(receipt.utf8)))
    }

    func testCandidateEvidenceRejectsContradictoryDirectDepth() throws {
        let raw =
            #"{"schemaId":"urn:brewmdm:protocol:install-candidate-licence-evidence:v1","protocolVersion":1,"observationId":"11111111-1111-4111-8111-111111111111","collectedAt":"2026-08-11T22:00:00.000Z","candidate":{"kind":"formula","identity":"homebrew/core/example-formula"},"closureComplete":true,"packages":[{"package":{"kind":"formula","identity":"homebrew/core/example-formula"},"direct":true,"closureDepth":1,"licenceExpression":"Apache-2.0"}]}"#
        XCTAssertThrowsError(try LicenceEvidenceProtocolV1.decode(Data(raw.utf8)))
    }

    func testPolicyTermsRejectUnsortedTapsAndSPDXExpressionsAsIdentifiers() throws {
        let unsorted =
            #"{"schemaRevision":"brewmdm.effective-policy/v2","formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"allowedTaps":["z/repo","a/repo"]}"#
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.decodePayload(from: Data(unsorted.utf8)))
        let expression =
            #"{"schemaRevision":"brewmdm.effective-policy/v2","formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"forbiddenLicences":["Apache-2.0 OR GPL-3.0-only"]}"#
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.decodePayload(from: Data(expression.utf8)))
    }

    func testAdministratorContactRefusalsFromSharedCorpus() throws {
        let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("vectors/invalid/effective-policy-v2.json"))
        guard let corpus = try JSONSerialization.jsonObject(with: data) as? [String: Any],
            let cases = corpus["cases"] as? [[String: Any]],
            let payloads = corpus["payloads"] as? [String: Any]
        else { return XCTFail("invalid corpus shape") }
        let names = cases.compactMap { entry -> String? in
            guard let id = entry["id"] as? String, id.hasPrefix("administrator-contact-") else { return nil }
            return entry["payload"] as? String
        }
        XCTAssertEqual(names.count, 6)
        for name in names {
            guard let payload = payloads[name] else { return XCTFail("missing payload \(name)") }
            let encoded = try JSONSerialization.data(withJSONObject: payload)
            XCTAssertThrowsError(try EffectivePolicyProtocolV2.decodePayload(from: encoded), name)
        }
    }

    func testAdministratorContactRejectsUnknownMember() throws {
        let raw =
            #"{"schemaRevision":"brewmdm.effective-policy/v2","formulae":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"casks":{"admission":"open","allowed":[],"required":[],"prohibited":[]},"administratorContact":{"email":"it-support@example.com","displayName":"IT"}}"#
        XCTAssertThrowsError(try EffectivePolicyProtocolV2.decodePayload(from: Data(raw.utf8)))
    }

    func testDiagnosticsVocabularyBoundAndClosedContent() throws {
        XCTAssertEqual(
            AgentDiagnosticsLevelV1.allCases.count,
            AgentDiagnosticsLimitsV1.maximumDiagnosticsLevelVocabularyEntries
        )
        let raw =
            #"{"schemaId":"urn:brewmdm:protocol:agent-diagnostics-configuration:v1","protocolVersion":1,"levels":{"daemon":"debug","containment":"info","rootHelper":"error","content":"richer"},"issuedAt":1786365086,"expiresAt":1786365146}"#
        XCTAssertThrowsError(try AgentDiagnosticsProtocolV1.decodeConfiguration(Data(raw.utf8)))
    }
}
