import Foundation
import XCTest

@testable import BrewMDMProtocol

final class HomebrewContainmentReportTests: XCTestCase {
    func testTapAddRequiresTapTarget() throws {
        let fixture = containmentReport()
        let report = HomebrewContainmentReportV1(
            executionId: fixture.executionId,
            containmentOperation: .tapAdd,
            containmentTarget: HomebrewContainmentTargetV1(kind: .tap, identity: "brewmdm/tools"),
            effectiveRevision: fixture.effectiveRevision,
            authenticatedEnvelopeDigest: fixture.authenticatedEnvelopeDigest,
            planDigest: fixture.planDigest,
            preStateDigest: fixture.preStateDigest,
            postStateDigest: fixture.postStateDigest,
            outcome: fixture.outcome,
            unexpectedChanges: fixture.unexpectedChanges
        )
        XCTAssertNoThrow(try buildHomebrewContainmentReportBytesV1(report))
        var wrong = report
        wrong.operation = .install
        XCTAssertThrowsError(try buildHomebrewContainmentReportBytesV1(wrong))
        wrong.operation = .tapAdd
        wrong.target = HomebrewContainmentTargetV1(kind: .formula, identity: "homebrew/core/example")
        XCTAssertThrowsError(try buildHomebrewContainmentReportBytesV1(wrong))
    }
    func testMatchesSharedByteAndDigestVector() throws {
        let vector = try readContainmentVector()
        XCTAssertEqual(
            try buildHomebrewContainmentReportBytesV1(vector.report).map {
                String(format: "%02x", $0)
            }.joined(),
            vector.framedHex
        )
        XCTAssertEqual(
            try hashHomebrewContainmentReportV1(vector.report).map {
                String(format: "%02x", $0)
            }.joined(),
            vector.sha256Hex
        )
    }

    func testCanonicalizesChangesByTypedReferenceThenChange() throws {
        let changes = [
            HomebrewContainmentChangeV1(
                reference: .init(kind: .formula, identity: "homebrew/core/zlib"),
                change: .removed,
                admission: .denied
            ),
            HomebrewContainmentChangeV1(
                reference: .init(kind: .cask, identity: "homebrew/cask/firefox"),
                change: .added,
                admission: .admitted
            ),
        ]

        XCTAssertEqual(
            try canonicalizeHomebrewContainmentChangesV1(changes),
            [changes[1], changes[0]]
        )
    }

    func testBuildHashVerifyAndStrictDecode() throws {
        let report = containmentReport()
        let bytes = try buildHomebrewContainmentReportBytesV1(report)
        let digest = try hashHomebrewContainmentReportV1(report)

        XCTAssertFalse(bytes.isEmpty)
        XCTAssertTrue(try verifyHomebrewContainmentReportV1(report, digest: digest))
        XCTAssertEqual(
            try decodeHomebrewContainmentReportV1(JSONEncoder().encode(report)),
            report
        )
    }

    func testBuildRejectsNonCanonicalChanges() throws {
        var report = containmentReport()
        report.unexpectedChanges.reverse()

        XCTAssertThrowsError(try buildHomebrewContainmentReportBytesV1(report))
    }

    func testRejectsDuplicateReferencesWithDifferentChanges() throws {
        let change = containmentReport().unexpectedChanges[0]
        let duplicate = HomebrewContainmentChangeV1(
            reference: change.reference,
            change: .removed,
            admission: .admitted
        )

        XCTAssertThrowsError(
            try canonicalizeHomebrewContainmentChangesV1([change, duplicate])
        )
    }

    func testRejectsIncoherentOutcomeEvidence() throws {
        var deniedButContained = containmentReport()
        deniedButContained.outcome = .executedContained
        XCTAssertThrowsError(try buildHomebrewContainmentReportBytesV1(deniedButContained))

        var breachWithoutDenial = containmentReport()
        breachWithoutDenial.unexpectedChanges = breachWithoutDenial.unexpectedChanges.map {
            .init(reference: $0.reference, change: $0.change, admission: .admitted)
        }
        XCTAssertThrowsError(try buildHomebrewContainmentReportBytesV1(breachWithoutDenial))

        var unknownWithPostState = containmentReport()
        unknownWithPostState.outcome = .containmentUnknown
        XCTAssertThrowsError(try buildHomebrewContainmentReportBytesV1(unknownWithPostState))
    }

    func testStrictDecodeRejectsUnknownAndDuplicateMembers() throws {
        let encoded = try JSONEncoder().encode(containmentReport())
        var object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: encoded) as? [String: Any]
        )
        object["unknown"] = true

        XCTAssertThrowsError(
            try decodeHomebrewContainmentReportV1(JSONSerialization.data(withJSONObject: object))
        )

        let duplicate = Data("{\"schemaId\":\"a\",\"schemaId\":\"b\"}".utf8)
        XCTAssertThrowsError(try decodeHomebrewContainmentReportV1(duplicate))
    }

    private func containmentReport() -> HomebrewContainmentReportV1 {
        HomebrewContainmentReportV1(
            executionId: "01234567-89ab-cdef-0123-456789abcdef",
            operation: .install,
            target: .init(kind: .cask, identity: "homebrew/cask/firefox"),
            effectiveRevision: HomebrewContainmentReportV1Limits.minimumEffectiveRevision,
            authenticatedEnvelopeDigest: digest(0x11),
            planDigest: digest(0x22),
            preStateDigest: digest(0x33),
            postStateDigest: digest(0x44),
            outcome: .containmentBreach,
            unexpectedChanges: [
                .init(
                    reference: .init(kind: .cask, identity: "homebrew/cask/firefox"),
                    change: .added,
                    admission: .denied
                ),
                .init(
                    reference: .init(kind: .formula, identity: "homebrew/core/zlib"),
                    change: .removed,
                    admission: .admitted
                ),
            ]
        )
    }

    private func digest(_ byte: UInt8) -> String {
        Data(repeating: byte, count: EffectivePolicyV2Generated.payloadDigestBytes)
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

private struct HomebrewContainmentVector: Decodable {
    let report: HomebrewContainmentReportV1
    let framedHex: String
    let sha256Hex: String
}

private func readContainmentVector() throws -> HomebrewContainmentVector {
    let url = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .deletingLastPathComponent()
        .appendingPathComponent("vectors/valid/homebrew-containment-report-v1.json")
    return try JSONDecoder().decode(HomebrewContainmentVector.self, from: Data(contentsOf: url))
}
