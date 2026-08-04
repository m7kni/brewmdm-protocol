import Foundation
import XCTest
@testable import BrewMDMProtocol

final class HomebrewDependencyPlanTests: XCTestCase {
    func testRepositoryVectorMatchesFramedBytesAndRawDigest() throws {
        let vector = try repositoryDependencyPlanVector()
        let operation = try XCTUnwrap(HomebrewPolicyOperationV1(rawValue: vector.operation))

        XCTAssertEqual(
            try buildHomebrewDependencyPlanBytesV1(
                operation: operation,
                target: vector.target,
                identities: vector.identities
            ),
            try Data(hex: vector.framedHex)
        )
        XCTAssertEqual(
            try hashHomebrewDependencyPlanV1(
                operation: operation,
                target: vector.target,
                identities: vector.identities
            ),
            try Data(hex: vector.sha256Hex)
        )
    }
}

private struct HomebrewDependencyPlanVector: Decodable {
    let operation: String
    let target: String
    let identities: [String]
    let framedHex: String
    let sha256Hex: String
}

private func repositoryDependencyPlanVector() throws -> HomebrewDependencyPlanVector {
    let source = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("vectors/valid/homebrew-dependency-plan-v1.json")
    return try JSONDecoder().decode(
        HomebrewDependencyPlanVector.self,
        from: Data(contentsOf: source)
    )
}

private extension Data {
    init(hex: String) throws {
        guard hex.count.isMultiple(of: 2) else {
            throw CocoaError(.fileReadCorruptFile)
        }
        var bytes: [UInt8] = []
        bytes.reserveCapacity(hex.count / 2)
        var index = hex.startIndex
        while index < hex.endIndex {
            let next = hex.index(index, offsetBy: 2)
            guard let byte = UInt8(hex[index..<next], radix: 16) else {
                throw CocoaError(.fileReadCorruptFile)
            }
            bytes.append(byte)
            index = next
        }
        self.init(bytes)
    }
}
