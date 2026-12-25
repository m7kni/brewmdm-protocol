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

    func testTypedV2RepositoryVectorAndCanonicalization() throws {
        let vector = try repositoryDependencyPlanVectorV2()
        let operation = try XCTUnwrap(HomebrewPolicyOperationV1(rawValue: vector.operation))
        XCTAssertEqual(
            try canonicalizeHomebrewPackageReferencesV1(Array(vector.references.reversed())),
            vector.references
        )
        XCTAssertEqual(
            try buildHomebrewDependencyPlanBytesV2(
                operation: operation, target: vector.target, references: vector.references
            ),
            try Data(hex: vector.framedHex)
        )
        XCTAssertEqual(
            try hashHomebrewDependencyPlanV2(
                operation: operation, target: vector.target, references: vector.references
            ),
            try Data(hex: vector.sha256Hex)
        )
    }

    // Catches a plan input that still rejects tap-add, accepts a package-shaped tap, or permits closure members.
    func testTypedV3TapAddRepositoryVectorAndTargetBinding() throws {
        let vector = try repositoryDependencyPlanVectorV3()
        let operation = try XCTUnwrap(HomebrewPolicyOperationV1(rawValue: vector.operation))
        XCTAssertEqual(
            try buildHomebrewDependencyPlanBytesV3(
                operation: operation, target: vector.target, references: vector.references
            ),
            try Data(hex: vector.framedHex)
        )
        XCTAssertEqual(
            try hashHomebrewDependencyPlanV3(
                operation: operation, target: vector.target, references: vector.references
            ),
            try Data(hex: vector.sha256Hex)
        )
        XCTAssertThrowsError(
            try buildHomebrewDependencyPlanBytesV3(
                operation: .tapAdd,
                target: HomebrewDependencyPlanTargetV1(kind: .formula, identity: "homebrew/core/curl"),
                references: []
            ))
        XCTAssertThrowsError(
            try buildHomebrewDependencyPlanBytesV3(
                operation: .tapAdd,
                target: vector.target,
                references: [HomebrewPackageReferenceV1(kind: .formula, identity: "homebrew/core/curl")]
            ))
        let package = HomebrewPackageReferenceV1(kind: .formula, identity: "homebrew/core/curl")
        XCTAssertThrowsError(
            try buildHomebrewDependencyPlanBytesV2(
                operation: .tapAdd, target: package, references: [package]
            ))
    }
}

private struct HomebrewDependencyPlanVectorV3: Decodable {
    let operation: String
    let target: HomebrewDependencyPlanTargetV1
    let references: [HomebrewPackageReferenceV1]
    let framedHex: String
    let sha256Hex: String
}

private struct HomebrewDependencyPlanVectorV2: Decodable {
    let operation: String
    let target: HomebrewPackageReferenceV1
    let references: [HomebrewPackageReferenceV1]
    let framedHex: String
    let sha256Hex: String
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

private func repositoryDependencyPlanVectorV2() throws -> HomebrewDependencyPlanVectorV2 {
    let source = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("vectors/valid/homebrew-dependency-plan-v2.json")
    return try JSONDecoder().decode(
        HomebrewDependencyPlanVectorV2.self,
        from: Data(contentsOf: source)
    )
}

private func repositoryDependencyPlanVectorV3() throws -> HomebrewDependencyPlanVectorV3 {
    let source = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("vectors/valid/homebrew-dependency-plan-v3.json")
    return try JSONDecoder().decode(
        HomebrewDependencyPlanVectorV3.self,
        from: Data(contentsOf: source)
    )
}

extension Data {
    fileprivate init(hex: String) throws {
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
