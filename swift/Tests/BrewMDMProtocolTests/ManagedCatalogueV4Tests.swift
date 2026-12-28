import Foundation
import XCTest

@testable import BrewMDMProtocol

final class ManagedCatalogueV4Tests: XCTestCase {
    /// The shared vector must survive each generated v4 model with no member lost.
    func testSharedVectorsRoundTrip() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("vectors/managed-catalogue-v4.json"))
        let vectors = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])

        func roundTrip<Model: Codable>(_ name: String, _: Model.Type) throws -> Model {
            let want = try XCTUnwrap(vectors[name] as? NSDictionary)
            let model = try JSONDecoder().decode(
                Model.self, from: JSONSerialization.data(withJSONObject: want))
            let got = try JSONSerialization.jsonObject(with: JSONEncoder().encode(model))
            XCTAssertEqual(got as? NSDictionary, want, name)
            return model
        }

        _ = try roundTrip("queryRequest", ManagedCatalogueQueryRequestV4.self)
        let page = try roundTrip("queryResponse", ManagedCatalogueQueryResponseV4.self)
        XCTAssertEqual(page.items.map(\.installState), [.updateAvailable, .notInstalled])
        XCTAssertEqual(page.items.map(\.installedVersion), ["2.0", nil])
        XCTAssertEqual(page.storeItems.map(\.installState), [.unknown, .upToDate])
        XCTAssertEqual(page.storeItems.map(\.installedVersion), [nil, "3.4"])
        XCTAssertEqual(CatalogueLimitsV1.managedPageV4ResponseBytesMaximum, 4_194_304)
    }
}
