import Foundation
import XCTest

@testable import BrewMDMProtocol

final class RuntimeSurfaceStatusProtocolTests: XCTestCase {
    private struct InvalidVector: Decodable {
        struct Case: Decodable {
            let id: String
            let raw: String?
            let hex: String?
            let generator: String?
            let minimumBytes: Int?
        }
        let cases: [Case]
    }

    private func data(_ path: String) throws -> Data {
        try Data(
            contentsOf: URL(
                fileURLWithPath: "../../../\(path)",
                relativeTo: URL(fileURLWithPath: #filePath).deletingLastPathComponent()
            )
        )
    }

    func testAcceptsValidVectorAndClosedBoundaries() throws {
        let vector = try data("vectors/valid/runtime-surface-status-v1.json")
        XCTAssertEqual(
            try RuntimeSurfaceStatusProtocolV1.decode(vector).state,
            .surfacesReady
        )
        let zero = Data(
            #"{"schemaId":"urn:brewmdm:protocol:runtime-surface-status:v1","protocolVersion":1,"state":"startup-retrying","reportedAtUnixMilliseconds":0}"#.utf8
        )
        XCTAssertEqual(try RuntimeSurfaceStatusProtocolV1.decode(zero).state, .startupRetrying)
        let maximum = Data(
            #"{"schemaId":"urn:brewmdm:protocol:runtime-surface-status:v1","protocolVersion":1,"state":"surfaces-ready","reportedAtUnixMilliseconds":253402300799000}"#.utf8
        )
        XCTAssertEqual(
            try RuntimeSurfaceStatusProtocolV1.decode(maximum).reportedAtUnixMilliseconds,
            RuntimeSurfaceStatusProtocolV1.maximumUnixMilliseconds
        )
    }

    func testRejectsSharedInvalidVectors() throws {
        let vector = try JSONDecoder().decode(
            InvalidVector.self,
            from: data("vectors/invalid/runtime-surface-status-v1.json")
        )
        for testCase in vector.cases {
            let raw: Data
            if let hex = testCase.hex {
                raw = Data(
                    (0..<(hex.count / 2)).compactMap { index in
                        UInt8(hex[hex.index(hex.startIndex, offsetBy: index * 2)..<hex.index(hex.startIndex, offsetBy: index * 2 + 2)], radix: 16)
                    })
            } else if testCase.generator == "valid-plus-spaces" {
                let base = Data(
                    #"{"schemaId":"urn:brewmdm:protocol:runtime-surface-status:v1","protocolVersion":1,"state":"surfaces-ready","reportedAtUnixMilliseconds":1}"#.utf8
                )
                raw = base + Data(repeating: 0x20, count: (testCase.minimumBytes ?? 0) - base.count)
            } else if let text = testCase.raw {
                raw = Data(text.utf8)
            } else {
                XCTFail("missing source for \(testCase.id)")
                continue
            }
            XCTAssertThrowsError(
                try RuntimeSurfaceStatusProtocolV1.decode(raw),
                testCase.id
            )
        }
    }
}
