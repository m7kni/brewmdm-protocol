import Foundation
import XCTest

@testable import BrewMDMProtocol

final class ManagedCatalogueV3Tests: XCTestCase {
    /// The shared vector must survive each generated v3 model with no member lost.
    func testSharedVectorsRoundTrip() throws {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("vectors/managed-catalogue-v3.json"))
        let vectors = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])

        func roundTrip<Model: Codable>(_ name: String, _: Model.Type) throws -> Model {
            let want = try XCTUnwrap(vectors[name] as? NSDictionary)
            let model = try JSONDecoder().decode(
                Model.self, from: JSONSerialization.data(withJSONObject: want))
            let got = try JSONSerialization.jsonObject(with: JSONEncoder().encode(model))
            XCTAssertEqual(got as? NSDictionary, want, name)
            return model
        }

        _ = try roundTrip("queryRequest", ManagedCatalogueQueryRequestV3.self)
        _ = try roundTrip("storeSelectionRequest", ManagedCatalogueStoreSelectionRequestV3.self)
        _ = try roundTrip("storeSelectionResult", ManagedCatalogueStoreSelectionResultV3.self)
        let page = try roundTrip("queryResponse", ManagedCatalogueQueryResponseV3.self)
        XCTAssertEqual(page.storeItems.count, 2)
        XCTAssertEqual(page.storeItems.first?.request?.source, .licensedStore)
        XCTAssertNil(page.storeItems.last?.request)
        XCTAssertEqual(CatalogueLimitsV1.managedAppStoreIdUtf8BytesMaximum, 20)
        XCTAssertEqual(CatalogueLimitsV1.managedPageV3ResponseBytesMaximum, 4_194_304)
    }
}
