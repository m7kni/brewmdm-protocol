import Foundation
import XCTest

@testable import BrewMDMProtocol

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

final class HomebrewMirrorAssignmentProtocolTests: XCTestCase {
    private var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private func vector(_ path: String) throws -> Data {
        try Data(contentsOf: repositoryRoot.appendingPathComponent(path))
    }

    private func lifecycleVector() throws -> [String: Any] {
        try XCTUnwrap(
            JSONSerialization.jsonObject(
                with: vector("vectors/valid/homebrew-mirror-assignment-lifecycle-v1.json")
            ) as? [String: Any]
        )
    }

    private func invalidVector() throws -> [String: Any] {
        try XCTUnwrap(
            JSONSerialization.jsonObject(
                with: vector("vectors/invalid/homebrew-mirror-assignment-lifecycle-v1.json")
            ) as? [String: Any]
        )
    }

    private func object(_ value: Any, _ label: String) throws -> [String: Any] {
        try XCTUnwrap(value as? [String: Any], "expected \(label) object")
    }

    private func recordData(_ value: Any, _ label: String) throws -> Data {
        try JSONSerialization.data(withJSONObject: try object(value, label))
    }

    private func mutated(_ source: [String: Any], with mutation: [String: Any]) throws -> Data {
        var value = source
        for (key, replacement) in mutation {
            let components = key.split(separator: ".", maxSplits: 1).map(String.init)
            if components.count == 1 {
                value[components[0]] = replacement
            } else {
                var nested = try XCTUnwrap(value[components[0]] as? [String: Any])
                nested[components[1]] = replacement
                value[components[0]] = nested
            }
        }
        return try JSONSerialization.data(withJSONObject: value)
    }

    private func digest(_ data: Data) -> String {
        Data(BrewMDMCryptoSHA256.hash(data: data))
            .base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    func testSharedValidRecordsRoundTripAndVerifyPublishedDigest() throws {
        let vector = try lifecycleVector()
        let assignmentBody = Data(try XCTUnwrap(vector["assignmentBodyUTF8"] as? String).utf8)
        let assignment = try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(assignmentBody)
        let receipt = try HomebrewMirrorAssignmentProtocolV1.decodeReceipt(
            try recordData(try XCTUnwrap(vector["receipt"]), "receipt")
        )
        let selected = try HomebrewMirrorAssignmentProtocolV1.decodeEffectiveReport(
            try recordData(try XCTUnwrap(vector["selectedReport"]), "selected report")
        )
        let cleared = try HomebrewMirrorAssignmentProtocolV1.decodeEffectiveReport(
            try recordData(try XCTUnwrap(vector["clearedReport"]), "cleared report")
        )
        let rollback = try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(
            Data(try XCTUnwrap(vector["rollbackAssignmentBodyUTF8"] as? String).utf8)
        )

        XCTAssertEqual(
            HomebrewMirrorAssignmentProtocolV1.assignmentBodySHA256Base64URL(assignmentBody),
            try XCTUnwrap(vector["assignmentDigest"] as? String)
        )
        XCTAssertEqual(
            HomebrewMirrorAssignmentProtocolV1.assignmentBodyDigest(assignmentBody),
            try XCTUnwrap(vector["assignmentDigest"] as? String)
        )
        XCTAssertEqual(
            try HomebrewMirrorAssignmentProtocolV1.computeAssignmentDigest(assignmentBody),
            try XCTUnwrap(vector["assignmentDigest"] as? String)
        )
        XCTAssertEqual(assignment.assignmentRevision, 42)
        XCTAssertEqual(rollback.assignmentRevision, 43)
        XCTAssertEqual(rollback.configuration, assignment.configuration)
        XCTAssertEqual(
            HomebrewMirrorAssignmentProtocolV1.assignmentBodySHA256Base64URL(
                Data(try XCTUnwrap(vector["rollbackAssignmentBodyUTF8"] as? String).utf8)
            ),
            try XCTUnwrap(vector["rollbackAssignmentDigest"] as? String)
        )
        XCTAssertEqual(selected.effectiveState, .selected)
        XCTAssertEqual(cleared.effectiveState, .cleared)

        XCTAssertEqual(
            try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(
                HomebrewMirrorAssignmentProtocolV1.encodeAssignment(assignment)
            ),
            assignment
        )
        XCTAssertEqual(
            try HomebrewMirrorAssignmentProtocolV1.encodeAssignment(assignment),
            assignmentBody
        )
        XCTAssertEqual(
            try HomebrewMirrorAssignmentProtocolV1.decodeReceipt(
                HomebrewMirrorAssignmentProtocolV1.encodeReceipt(receipt)
            ),
            receipt
        )
        XCTAssertEqual(
            String(decoding: try HomebrewMirrorAssignmentProtocolV1.encodeReceipt(receipt), as: UTF8.self),
            "{\"schemaId\":\"urn:brewmdm:protocol:homebrew-mirror-assignment-receipt:v1\","
                + "\"protocolVersion\":1,\"receiptId\":\"018f3f66-2bd9-7b70-8000-000000000301\","
                + "\"instanceId\":\"00112233-4455-6677-8899-aabbccddeeff\","
                + "\"deviceId\":\"10112233-4455-6778-899a-bbccddeeff00\","
                + "\"assignmentId\":\"018f3f66-2bd9-7b70-8000-000000000101\","
                + "\"assignmentRevision\":42,"
                + "\"materialisationPlanId\":\"018f3f66-2bd9-7b70-8000-000000000201\","
                + "\"materialisationPlanDigest\":\"uQgbRg2H75v55-0A0c8Rj9N4FhVAYQ2EqWPyZ0lQF7M\","
                + "\"assignmentDigest\":\"e2baRlDYVfAiHXty7zd1GeQP4iRoNGr8ARalOGp_1Tg\","
                + "\"retainedAt\":\"2026-08-18T06:30:00Z\"}"
        )
        XCTAssertEqual(
            try HomebrewMirrorAssignmentProtocolV1.decodeEffectiveReport(
                HomebrewMirrorAssignmentProtocolV1.encodeEffectiveReport(selected)
            ),
            selected
        )
        XCTAssertEqual(
            String(
                decoding: try HomebrewMirrorAssignmentProtocolV1.encodeEffectiveReport(selected),
                as: UTF8.self
            ),
            "{\"schemaId\":\"urn:brewmdm:protocol:homebrew-mirror-effective-report:v1\","
                + "\"protocolVersion\":1,\"reportId\":\"018f3f66-2bd9-7b70-8000-000000000401\","
                + "\"instanceId\":\"00112233-4455-6677-8899-aabbccddeeff\","
                + "\"deviceId\":\"10112233-4455-6778-899a-bbccddeeff00\","
                + "\"effectiveState\":\"selected\","
                + "\"assignmentId\":\"018f3f66-2bd9-7b70-8000-000000000101\","
                + "\"assignmentRevision\":42,"
                + "\"materialisationPlanId\":\"018f3f66-2bd9-7b70-8000-000000000201\","
                + "\"materialisationPlanDigest\":\"uQgbRg2H75v55-0A0c8Rj9N4FhVAYQ2EqWPyZ0lQF7M\","
                + "\"assignmentDigest\":\"e2baRlDYVfAiHXty7zd1GeQP4iRoNGr8ARalOGp_1Tg\","
                + "\"transitionedAt\":\"2026-08-18T06:30:01Z\"}"
        )
        XCTAssertEqual(
            try HomebrewMirrorAssignmentProtocolV1.decodeEffectiveReport(
                HomebrewMirrorAssignmentProtocolV1.encodeEffectiveReport(cleared)
            ),
            cleared
        )

        var fractionalReceipt = receipt
        fractionalReceipt.retainedAt = "2026-08-18T06:30:00.123+01:00"
        XCTAssertTrue(HomebrewMirrorAssignmentProtocolV1.valid(fractionalReceipt))
        XCTAssertNoThrow(try HomebrewMirrorAssignmentProtocolV1.encodeReceipt(fractionalReceipt))
    }

    func testIdentityHelpersCompareEveryRepeatedMemberAndEndpoint() throws {
        let vector = try lifecycleVector()
        let assignmentBody = Data(try XCTUnwrap(vector["assignmentBodyUTF8"] as? String).utf8)
        let assignment = try HomebrewMirrorAssignmentProtocolV1.decode(assignmentBody)
        let receipt = try HomebrewMirrorAssignmentProtocolV1.decodeReceipt(
            try recordData(try XCTUnwrap(vector["receipt"]), "receipt")
        )
        let selected = try HomebrewMirrorAssignmentProtocolV1.decodeEffectiveReport(
            try recordData(try XCTUnwrap(vector["selectedReport"]), "selected report")
        )
        let assignmentDigest = try XCTUnwrap(vector["assignmentDigest"] as? String)

        XCTAssertTrue(
            HomebrewMirrorAssignmentProtocolV1.identityMatchesReceipt(
                assignment: assignment,
                receipt: receipt,
                expectedDeviceId: receipt.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        XCTAssertTrue(
            HomebrewMirrorAssignmentProtocolV1.identityMatchesEffectiveReport(
                assignment: assignment,
                report: selected,
                expectedDeviceId: selected.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        XCTAssertTrue(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: assignment,
                assignmentBody: assignmentBody,
                receipt: receipt,
                expectedDeviceId: receipt.deviceId
            )
        )
        XCTAssertTrue(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: assignment,
                assignmentBody: assignmentBody,
                report: selected,
                expectedDeviceId: selected.deviceId
            )
        )
        var incoherentAssignment = assignment
        incoherentAssignment.configuration.publicEgress = "allow"
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: incoherentAssignment,
                assignmentBody: assignmentBody,
                receipt: receipt,
                expectedDeviceId: receipt.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: incoherentAssignment,
                assignmentBody: assignmentBody,
                report: selected,
                expectedDeviceId: selected.deviceId
            )
        )
        let oversizedBody =
            assignmentBody
            + Data(
                repeating: 0x20,
                count: Int(HomebrewMirrorAssignmentLimitsV1.assignmentIngressBytes) + 1
                    - assignmentBody.count
            )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: assignment,
                assignmentBody: oversizedBody,
                receipt: receipt,
                expectedDeviceId: receipt.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: assignment,
                assignmentBody: oversizedBody,
                report: selected,
                expectedDeviceId: selected.deviceId
            )
        )

        var wrongDevice = receipt
        wrongDevice.deviceId = "11112233-4455-6778-899a-bbccddeeff00"
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.identityMatchesReceipt(
                assignment: assignment,
                receipt: wrongDevice,
                expectedDeviceId: receipt.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        var wrongDigest = receipt
        wrongDigest.assignmentDigest = String(repeating: "A", count: 43)
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.identityMatchesReceipt(
                assignment: assignment,
                receipt: wrongDigest,
                expectedDeviceId: receipt.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        var wrongRevision = selected
        wrongRevision.assignmentRevision += 1
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.identityMatchesEffectiveReport(
                assignment: assignment,
                report: wrongRevision,
                expectedDeviceId: selected.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
    }

    func testSharedInvalidMembersAndIdentityCases() throws {
        let valid = try lifecycleVector()
        let invalid = try invalidVector()
        let assignment = try object(valid["assignment"] as Any, "assignment")
        let receipt = try object(valid["receipt"] as Any, "receipt")
        let report = try object(valid["selectedReport"] as Any, "selected report")

        for member in try XCTUnwrap(invalid["assignmentRequiredMembers"] as? [String]) {
            var candidate = assignment
            candidate.removeValue(forKey: member)
            XCTAssertThrowsError(
                try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(
                    JSONSerialization.data(withJSONObject: candidate)
                ),
                "missing assignment member \(member)"
            )
        }
        for member in try XCTUnwrap(invalid["receiptRequiredMembers"] as? [String]) {
            var candidate = receipt
            candidate.removeValue(forKey: member)
            XCTAssertThrowsError(
                try HomebrewMirrorAssignmentProtocolV1.decodeReceipt(
                    JSONSerialization.data(withJSONObject: candidate)
                ),
                "missing receipt member \(member)"
            )
        }
        for member in try XCTUnwrap(invalid["reportRequiredMembers"] as? [String]) {
            var candidate = report
            candidate.removeValue(forKey: member)
            XCTAssertThrowsError(
                try HomebrewMirrorAssignmentProtocolV1.decodeEffectiveReport(
                    JSONSerialization.data(withJSONObject: candidate)
                ),
                "missing report member \(member)"
            )
        }

        for item in try XCTUnwrap(invalid["cases"] as? [[String: Any]]) {
            let id = try XCTUnwrap(item["id"] as? String)
            let record = try XCTUnwrap(item["record"] as? String)
            let mutation = try XCTUnwrap(item["mutation"] as? [String: Any])
            switch record {
            case "assignment":
                XCTAssertThrowsError(
                    try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(
                        mutated(assignment, with: mutation)
                    ),
                    id
                )
            case "receipt":
                let data = try mutated(receipt, with: mutation)
                if id.hasSuffix("-mismatch") {
                    let decoded = try HomebrewMirrorAssignmentProtocolV1.decodeReceipt(data)
                    let assignmentValue = try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(
                        Data(try XCTUnwrap(valid["assignmentBodyUTF8"] as? String).utf8)
                    )
                    let digest = try XCTUnwrap(valid["assignmentDigest"] as? String)
                    let expectedDeviceId = try XCTUnwrap(receipt["deviceId"] as? String)
                    XCTAssertFalse(
                        HomebrewMirrorAssignmentProtocolV1.identityMatchesReceipt(
                            assignment: assignmentValue,
                            receipt: decoded,
                            expectedDeviceId: expectedDeviceId,
                            assignmentDigest: digest
                        ),
                        id
                    )
                } else {
                    XCTAssertThrowsError(
                        try HomebrewMirrorAssignmentProtocolV1.decodeReceipt(data),
                        id
                    )
                }
            case "report":
                let data = try mutated(report, with: mutation)
                if id.hasSuffix("-mismatch") {
                    let decoded = try HomebrewMirrorAssignmentProtocolV1.decodeEffectiveReport(data)
                    let assignmentValue = try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(
                        Data(try XCTUnwrap(valid["assignmentBodyUTF8"] as? String).utf8)
                    )
                    let digest = try XCTUnwrap(valid["assignmentDigest"] as? String)
                    let expectedDeviceId = try XCTUnwrap(report["deviceId"] as? String)
                    XCTAssertFalse(
                        HomebrewMirrorAssignmentProtocolV1.identityMatchesEffectiveReport(
                            assignment: assignmentValue,
                            report: decoded,
                            expectedDeviceId: expectedDeviceId,
                            assignmentDigest: digest
                        ),
                        id
                    )
                } else {
                    XCTAssertThrowsError(
                        try HomebrewMirrorAssignmentProtocolV1.decodeEffectiveReport(data),
                        id
                    )
                }
            default:
                XCTFail("unknown invalid record \(record)")
            }
        }
    }

    func testPublicMatchersRejectCrossDeviceEvidence() throws {
        let vector = try lifecycleVector()
        let assignmentBody = Data(try XCTUnwrap(vector["assignmentBodyUTF8"] as? String).utf8)
        let assignment = try HomebrewMirrorAssignmentProtocolV1.decode(assignmentBody)
        let receipt = try HomebrewMirrorAssignmentProtocolV1.decodeReceipt(
            try recordData(try XCTUnwrap(vector["receipt"]), "receipt")
        )
        let selected = try HomebrewMirrorAssignmentProtocolV1.decodeEffectiveReport(
            try recordData(try XCTUnwrap(vector["selectedReport"]), "selected report")
        )
        let assignmentDigest = try XCTUnwrap(vector["assignmentDigest"] as? String)
        var wrongReceipt = receipt
        wrongReceipt.deviceId = "11112233-4455-6778-899a-bbccddeeff00"
        var wrongReport = selected
        wrongReport.deviceId = wrongReceipt.deviceId

        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesHomebrewMirrorAssignmentIdentityV1(
                assignment: assignment, assignmentDigest: assignmentDigest, receipt: wrongReceipt,
                expectedDeviceId: receipt.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesHomebrewMirrorAssignmentIdentityV1(
                assignment: assignment, assignmentDigest: assignmentDigest, report: wrongReport,
                expectedDeviceId: selected.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentityV1(
                assignment: assignment, assignmentDigest: assignmentDigest, receipt: wrongReceipt,
                expectedDeviceId: receipt.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentityV1(
                assignment: assignment, assignmentDigest: assignmentDigest, report: wrongReport,
                expectedDeviceId: selected.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: assignment, assignmentDigest: assignmentDigest, receipt: wrongReceipt,
                expectedDeviceId: receipt.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: assignment, assignmentDigest: assignmentDigest, report: wrongReport,
                expectedDeviceId: selected.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: assignment, assignmentBody: assignmentBody, receipt: wrongReceipt,
                expectedDeviceId: receipt.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.matchesAssignmentIdentity(
                assignment: assignment, assignmentBody: assignmentBody, report: wrongReport,
                expectedDeviceId: selected.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.homebrewMirrorAssignmentIdentityMatchesReceiptV1(
                assignment: assignment, assignmentDigest: assignmentDigest, receipt: wrongReceipt,
                expectedDeviceId: receipt.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.homebrewMirrorAssignmentIdentityMatchesReceiptV1(
                assignment: assignment,
                receipt: wrongReceipt,
                expectedDeviceId: receipt.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.homebrewMirrorAssignmentIdentityMatchesEffectiveReportV1(
                assignment: assignment, assignmentDigest: assignmentDigest, report: wrongReport,
                expectedDeviceId: selected.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.homebrewMirrorAssignmentIdentityMatchesEffectiveReportV1(
                assignment: assignment,
                report: wrongReport,
                expectedDeviceId: selected.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.homebrewMirrorAssignmentIdentityMatchesV1(
                assignment: assignment, assignmentDigest: assignmentDigest, receipt: wrongReceipt,
                expectedDeviceId: receipt.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.homebrewMirrorAssignmentIdentityMatchesV1(
                assignment: assignment, assignmentDigest: assignmentDigest, report: wrongReport,
                expectedDeviceId: selected.deviceId
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.identityMatchesReceipt(
                assignment: assignment,
                receipt: wrongReceipt,
                expectedDeviceId: receipt.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.identityMatchesReceipt(
                assignment: assignment,
                receipt: wrongReceipt,
                expectedDeviceID: receipt.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.identityMatchesEffectiveReport(
                assignment: assignment,
                report: wrongReport,
                expectedDeviceId: selected.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.identityMatchesEffectiveReport(
                assignment: assignment,
                report: wrongReport,
                expectedDeviceID: selected.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.homebrewMirrorAssignmentReceiptIdentityMatchesV1(
                receipt: wrongReceipt,
                assignment: assignment,
                expectedDeviceId: receipt.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.homebrewMirrorAssignmentEffectiveReportIdentityMatchesV1(
                report: wrongReport,
                assignment: assignment,
                expectedDeviceId: selected.deviceId,
                assignmentDigest: assignmentDigest
            )
        )
    }

    func testPartialIdentityHelpersAreNotPublic() throws {
        let source = try String(
            contentsOf: repositoryRoot.appendingPathComponent(
                "swift/Sources/BrewMDMProtocol/HomebrewMirrorAssignmentProtocol.swift"
            ),
            encoding: .utf8
        )
        for declaration in [
            "public static func homebrewMirrorAssignmentIdentityV1",
            "public static func sameHomebrewMirrorAssignmentIdentityV1",
        ] {
            XCTAssertFalse(source.contains(declaration), declaration)
        }
    }

    func testRawInvalidVectorsRejectDuplicateNestedMembersAndNumericSpellings() throws {
        for name in [
            "homebrew-mirror-assignment-duplicate-key.raw",
            "homebrew-mirror-assignment-nested-duplicate-key.raw",
            "homebrew-mirror-assignment-fractional-revision.raw",
            "homebrew-mirror-assignment-exponent-revision.raw",
            "homebrew-mirror-assignment-signed-revision.raw",
        ] {
            XCTAssertThrowsError(
                try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(
                    vector("vectors/invalid/\(name)")
                ),
                name
            )
        }

        let valid = try lifecycleVector()
        var assignment = try object(valid["assignment"] as Any, "assignment")
        var configuration = try XCTUnwrap(assignment["configuration"] as? [String: Any])
        configuration["unknown"] = true
        assignment["configuration"] = configuration
        XCTAssertThrowsError(
            try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(
                JSONSerialization.data(withJSONObject: assignment)
            ),
            "unknown nested configuration member"
        )
    }

    func testGeneratedLimitsAreAppliedToRawIngressNestingAndNodes() throws {
        let vector = try lifecycleVector()
        let receipt = try object(vector["receipt"] as Any, "receipt")
        let assignmentBody = Data(try XCTUnwrap(vector["assignmentBodyUTF8"] as? String).utf8)
        let receiptBody = try JSONSerialization.data(withJSONObject: receipt, options: [.sortedKeys])
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.formatVersion, 1)
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.protocolVersion, 1)
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.assignmentIngressBytes, 65_536)
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.reportIngressBytes, 4_096)
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.nestingDepth, 13)
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.assignmentAggregateJsonNodes, 8_202)
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes, 16)
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.maximumSafeInteger, 9_007_199_254_740_991)
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.uuidUTF8Bytes, 36)
        XCTAssertEqual(HomebrewMirrorAssignmentLimitsV1.sha256Base64URLUTF8Bytes, 43)

        let assignmentAtLimit =
            assignmentBody
            + Data(
                repeating: 0x20,
                count: Int(HomebrewMirrorAssignmentLimitsV1.assignmentIngressBytes) - assignmentBody.count
            )
        XCTAssertNoThrow(try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(assignmentAtLimit))
        XCTAssertThrowsError(
            try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(assignmentAtLimit + Data([0x20]))
        )
        let receiptAtLimit =
            receiptBody
            + Data(
                repeating: 0x20,
                count: Int(HomebrewMirrorAssignmentLimitsV1.reportIngressBytes) - receiptBody.count
            )
        XCTAssertNoThrow(try HomebrewMirrorAssignmentProtocolV1.decodeReceipt(receiptAtLimit))
        XCTAssertThrowsError(
            try HomebrewMirrorAssignmentProtocolV1.decodeReceipt(receiptAtLimit + Data([0x20]))
        )

        var nested = Data("null".utf8)
        for _ in 0...Int(HomebrewMirrorAssignmentLimitsV1.nestingDepth) {
            nested = Data([0x5B]) + nested + Data([0x5D])
        }
        XCTAssertThrowsError(
            try StrictJSONPreflight.validate(
                nested,
                maximumBytes: nested.count,
                maximumNestingDepth: Int(HomebrewMirrorAssignmentLimitsV1.nestingDepth),
                maximumNodes: Int(HomebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes)
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewInventoryProtocolError, .init(.limitExceeded))
        }
        XCTAssertNoThrow(
            try StrictJSONPreflight.validate(
                nested,
                maximumBytes: nested.count,
                maximumNestingDepth: Int(HomebrewMirrorAssignmentLimitsV1.nestingDepth) + 1,
                maximumNodes: Int(HomebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes)
            )
        )

        let nodes = Data(
            ("["
                + String(
                    repeating: "null,",
                    count: Int(HomebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes) - 1
                ) + "null]").utf8
        )
        XCTAssertThrowsError(
            try StrictJSONPreflight.validate(
                nodes,
                maximumBytes: nodes.count,
                maximumNestingDepth: Int(HomebrewMirrorAssignmentLimitsV1.nestingDepth),
                maximumNodes: Int(HomebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes)
            )
        ) { error in
            XCTAssertEqual(error as? HomebrewInventoryProtocolError, .init(.limitExceeded))
        }
        XCTAssertNoThrow(
            try StrictJSONPreflight.validate(
                nodes,
                maximumBytes: nodes.count,
                maximumNestingDepth: Int(HomebrewMirrorAssignmentLimitsV1.nestingDepth),
                maximumNodes: Int(HomebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes) + 1
            )
        )
    }

    func testDigestUsesRawBytesRatherThanReserialization() throws {
        let vector = try lifecycleVector()
        let body = Data(try XCTUnwrap(vector["assignmentBodyUTF8"] as? String).utf8)
        let decoded = try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(body)
        let reencoded = try HomebrewMirrorAssignmentProtocolV1.encodeAssignment(decoded)
        let rawWithWhitespace = Data(" \n".utf8) + body + Data("\n ".utf8)

        XCTAssertEqual(
            HomebrewMirrorAssignmentProtocolV1.assignmentBodySHA256Base64URL(body),
            try XCTUnwrap(vector["assignmentDigest"] as? String)
        )
        XCTAssertEqual(HomebrewMirrorAssignmentProtocolV1.assignmentBodySHA256Base64URL(body), digest(body))
        XCTAssertEqual(HomebrewMirrorAssignmentProtocolV1.assignmentBodySHA256Base64URL(reencoded), digest(reencoded))
        XCTAssertNotEqual(
            HomebrewMirrorAssignmentProtocolV1.assignmentBodySHA256Base64URL(rawWithWhitespace),
            HomebrewMirrorAssignmentProtocolV1.assignmentBodySHA256Base64URL(reencoded)
        )
        XCTAssertTrue(
            HomebrewMirrorAssignmentProtocolV1.verifyAssignmentDigest(body, digest: digest(body))
        )
        let oversizedBody = Data(
            repeating: 0x20,
            count: Int(HomebrewMirrorAssignmentLimitsV1.assignmentIngressBytes) + 1
        )
        XCTAssertFalse(
            HomebrewMirrorAssignmentProtocolV1.verifyAssignmentDigest(
                oversizedBody,
                digest: digest(oversizedBody)
            )
        )
        XCTAssertNoThrow(try HomebrewMirrorAssignmentProtocolV1.decodeAssignment(rawWithWhitespace))
    }
}
