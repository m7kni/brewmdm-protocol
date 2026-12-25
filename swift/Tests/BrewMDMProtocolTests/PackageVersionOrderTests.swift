import BrewMDMProtocol
import Foundation
import Testing

@Suite struct PackageVersionOrderTests {
    private var root: URL {
        URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
    }
    private struct Fixtures: Decodable {
        struct Case: Decodable {
            var id: String
            var kind: String
            var relation: PackageVersionRelationV1
            var reason: PackageVersionReasonV1
            var left: String?
            var right: String?
            var leftHex: String?
            var rightHex: String?
        }
        var cases: [Case]
    }
    private func hex(_ value: String) throws -> [UInt8] {
        let chars = Array(value)
        #expect(chars.count.isMultiple(of: 2))
        return try stride(from: 0, to: chars.count, by: 2).map {
            try #require(UInt8(String(chars[$0...($0 + 1)]), radix: 16))
        }
    }
    @Test func sharedStringsAndRealRawBytes() throws {
        for name in ["package-version-order-v1", "package-version-order-bytes-v1"] {
            let data = try Data(contentsOf: root.appendingPathComponent("vectors/comparison/\(name).json"))
            let fixtures = try JSONDecoder().decode(Fixtures.self, from: data)
            for item in fixtures.cases {
                let result: PackageVersionComparisonV1
                if let left = item.left, let right = item.right {
                    result = PackageVersionOrderV1.compare(kind: item.kind, left: left, right: right)
                } else {
                    result = try PackageVersionOrderV1.compareUTF8(
                        kind: item.kind,
                        left: hex(#require(item.leftHex)), right: hex(#require(item.rightHex)))
                }
                #expect(result == PackageVersionComparisonV1(relation: item.relation, reason: item.reason), "\(item.id)")
            }
        }
    }

    @Test func floatingMarkersUseExactUTF8() {
        let cases: [(String, PackageVersionReasonV1)] = [
            ("HEAD-\u{0301}", .floatingVersion),
            ("HEAD-\u{FE0F}", .floatingVersion),
            ("HEAD", .floatingVersion),
            ("latest", .floatingVersion),
            ("HEAD\u{0301}", .unsupportedSyntax),
            ("latest\u{0301}", .unsupportedSyntax),
            ("ＨＥＡＤ", .unsupportedSyntax),
        ]
        for kind in ["formula", "cask"] {
            for (text, reason) in cases {
                // Also collide with unsupported syntax: floating markers take pair-wide priority.
                for other in ["1", "unsupported"] {
                    for (left, right) in [(text, other), (other, text)] {
                        let expected = PackageVersionComparisonV1(relation: .incomparable, reason: reason)
                        #expect(
                            PackageVersionOrderV1.compare(kind: kind, left: left, right: right) == expected,
                            "\(kind): \(left.debugDescription), \(right.debugDescription)")
                        #expect(
                            PackageVersionOrderV1.compareUTF8(
                                kind: kind,
                                left: Array(left.utf8), right: Array(right.utf8)) == expected,
                            "raw \(kind): \(left.debugDescription), \(right.debugDescription)")
                    }
                }
            }
        }
    }

    @Test func registryBoundariesEnforcePublicAPIs() throws {
        struct Limits: Decodable {
            var comparisonTextUtf8Bytes: Int
            var maximumFormulaRevision: UInt64
        }
        let limits = try JSONDecoder().decode(
            Limits.self,
            from: Data(
                contentsOf:
                    root.appendingPathComponent("schema/package-version-order-limits.v1.json")))
        for kind in ["formula", "cask"] {
            let exact = String(repeating: "9", count: limits.comparisonTextUtf8Bytes)
            #expect(PackageVersionOrderV1.compare(kind: kind, left: exact, right: "1").relation == .greater)
            #expect(PackageVersionOrderV1.compareUTF8(kind: kind, left: Array(exact.utf8), right: [49]).relation == .greater)
            for text in [exact + "9", String(repeating: "é", count: limits.comparisonTextUtf8Bytes / 2) + "1"] {
                #expect(PackageVersionOrderV1.compare(kind: kind, left: text, right: "1").reason == .versionTooLong)
                #expect(PackageVersionOrderV1.compareUTF8(kind: kind, left: Array(text.utf8), right: [49]).reason == .versionTooLong)
            }
        }
        let maximum = String(limits.maximumFormulaRevision)
        let over = String(limits.maximumFormulaRevision + 1)
        for prefix in ["", "000"] {
            let exact = "1_" + prefix + maximum
            let excess = "1_" + prefix + over
            #expect(PackageVersionOrderV1.compare(kind: "formula", left: exact, right: "1").relation == .greater)
            #expect(PackageVersionOrderV1.compare(kind: "formula", left: excess, right: "1").reason == .revisionOutOfRange)
            #expect(PackageVersionOrderV1.compareUTF8(kind: "formula", left: Array(exact.utf8), right: [49]).relation == .greater)
            #expect(PackageVersionOrderV1.compareUTF8(kind: "formula", left: [49], right: Array(excess.utf8)).reason == .revisionOutOfRange)
        }
    }

    @Test func independentCoordinateAndSpellingLaws() {
        // Expected order comes from small integer coordinates, not the helper's normalization.
        let coordinates = [(0, 0), (0, 1), (2, 9), (2, 10), (9, 0), (10, 0), (99, 99)]
        for kind in ["formula", "cask"] {
            for (i, a) in coordinates.enumerated() {
                for (j, b) in coordinates.enumerated() {
                    let expected: PackageVersionRelationV1 = i < j ? .less : (i == j ? .equal : .greater)
                    let left = "\(a.0).\(a.1)"
                    let right = "000\(b.0).00\(b.1).0.000" + (kind == "formula" ? "_000" : "")
                    #expect(PackageVersionOrderV1.compare(kind: kind, left: left, right: right).relation == expected)
                    #expect(PackageVersionOrderV1.compareUTF8(kind: kind, left: Array(left.utf8), right: Array(right.utf8)).relation == expected)
                }
            }
        }
        for core in ["1", "1.0", "0001.000"] {
            for a in 0...4 {
                for b in 0...4 {
                    let expected: PackageVersionRelationV1 = a < b ? .less : (a == b ? .equal : .greater)
                    #expect(PackageVersionOrderV1.compare(kind: "formula", left: core + "_00\(a)", right: "1_\(b)").relation == expected)
                }
            }
        }
        // Beyond exact Double and UInt64 ranges, independently known adjacent decimal magnitudes.
        for (left, right) in [
            ("9007199254740992", "9007199254740993"),
            ("18446744073709551616", "18446744073709551617"),
            (String(repeating: "9", count: 80), "1" + String(repeating: "0", count: 80)),
        ] {
            #expect(PackageVersionOrderV1.compare(kind: "formula", left: left, right: right).relation == .less)
            #expect(PackageVersionOrderV1.compare(kind: "cask", left: right, right: left).relation == .greater)
        }
    }
}
