import Foundation
import XCTest

@testable import BrewMDMProtocol
@testable import BrewMDMProtocolTestTrust

final class StrictPatternTests: XCTestCase {
    private var root: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    }

    private func vectorObject(_ name: String) throws -> [String: Any] {
        let data = try Data(contentsOf: root.appendingPathComponent("vectors/valid/\(name)"))
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
    }

    func testFullyMatchesRefusesLineTerminatorsAroundAMatch() {
        let pattern = "^[A-Za-z_][A-Za-z0-9_]*$"
        XCTAssertTrue(fullyMatches("FOO", pattern))
        XCTAssertFalse(fullyMatches("FOO\n", pattern))
        XCTAssertFalse(fullyMatches("FOO\r\n", pattern))
        XCTAssertFalse(fullyMatches("\nFOO", pattern))
        XCTAssertFalse(fullyMatches("FOO\nBAR", pattern))
    }

    func testFullyMatchesAnchorsPatternsThatCarryNoAnchors() {
        XCTAssertTrue(fullyMatches("ab", "a|ab"))
        XCTAssertFalse(fullyMatches("abc", "a|ab"))
        XCTAssertFalse(fullyMatches("ab\n", "ab"))
    }

    func testEndpointSecretEnvironmentVariableNameRefusesTrailingNewline() throws {
        var delivery = try vectorObject("endpoint-secret-delivery-v1.json")
        XCTAssertNoThrow(try EndpointSecretProtocolV1.decodeDelivery(JSONSerialization.data(withJSONObject: delivery)))
        var bindings = try XCTUnwrap(delivery["bindings"] as? [[String: Any]])
        bindings[0]["environmentVariableName"] = "BREWMDM_TEST_MARKER\n"
        delivery["bindings"] = bindings
        XCTAssertThrowsError(try EndpointSecretProtocolV1.decodeDelivery(JSONSerialization.data(withJSONObject: delivery)))
    }

    func testEndpointUpdatePackageIdentifierRefusesTrailingNewline() throws {
        let vector = try EndpointUpdatePublishedTestVectorsV1.endpointUpdateV1()
        XCTAssertNoThrow(try EndpointUpdateProtocolV1.decodeManifest(JSONEncoder().encode(vector.manifest)))
        var manifest = vector.manifest
        manifest.packageIdentifier += "\n"
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeManifest(JSONEncoder().encode(manifest)))
    }

    // The offer digest covers the identifiers, so a mutated decoded offer would be refused for its
    // digest; the draft builders run the pattern checks directly.
    func testOperationOfferUUIDRefusesTrailingNewline() throws {
        let offer = try decodeOperationOfferV1(JSONSerialization.data(withJSONObject: vectorObject("operation-offer-v1.json")["offer"] as Any))
        func draft(_ operationId: String) -> OperationOfferDraftV1 {
            OperationOfferDraftV1(
                operationId: operationId, deliveryAttemptId: offer.deliveryAttemptId, requestDigest: offer.requestDigest, targetBinding: offer.targetBinding, operation: offer.operation,
                target: offer.target, caskUpgradePolicy: offer.caskUpgradePolicy, policyIdentity: offer.policyIdentity, offeredAt: offer.offeredAt, leaseExpiresAt: offer.leaseExpiresAt)
        }
        XCTAssertNoThrow(try buildOperationOfferV1(draft(offer.operationId)))
        XCTAssertThrowsError(try buildOperationOfferV1(draft(offer.operationId + "\n")))
    }

    func testTapOperationUUIDRefusesTrailingNewline() throws {
        let offer = try decodeTapOperationOfferV1(JSONSerialization.data(withJSONObject: vectorObject("tap-operation-offer-v1.json")))
        func draft(_ operationId: String) -> TapOperationOfferDraftV1 {
            TapOperationOfferDraftV1(
                operationId: operationId, deliveryAttemptId: offer.deliveryAttemptId, requestDigest: offer.requestDigest, targetBinding: offer.targetBinding, tap: offer.tap,
                policyIdentity: offer.policyIdentity, offeredAt: offer.offeredAt, leaseExpiresAt: offer.leaseExpiresAt)
        }
        XCTAssertNoThrow(try buildTapOperationOfferV1(draft(offer.operationId)))
        XCTAssertThrowsError(try buildTapOperationOfferV1(draft(offer.operationId + "\n")))
    }
}
