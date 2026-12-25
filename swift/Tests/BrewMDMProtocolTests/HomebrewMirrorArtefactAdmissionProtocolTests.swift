import Foundation
import XCTest

@testable import BrewMDMProtocol

final class HomebrewMirrorArtefactAdmissionProtocolTests: XCTestCase {
    private var repositoryRoot: URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .deletingLastPathComponent()
    }

    private func data(_ path: String) throws -> Data {
        try Data(contentsOf: repositoryRoot.appendingPathComponent(path))
    }

    private func json(_ path: String) throws -> [String: Any] {
        try XCTUnwrap(JSONSerialization.jsonObject(with: data(path)) as? [String: Any])
    }

    private func body(_ object: [String: Any]) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    func testSharedValidVectorsDecodeAnswerAndRoundTrip() throws {
        let valid = try json("vectors/valid/homebrew-mirror-artefact-admission-v1.json")
        let requestBody = Data(try XCTUnwrap(valid["offerRequestBodyUTF8"] as? String).utf8)
        let admissionBody = Data(try XCTUnwrap(valid["admissionBodyUTF8"] as? String).utf8)
        let request = try HomebrewMirrorArtefactAdmissionProtocolV1.decodeOfferRequest(requestBody)
        let admission = try HomebrewMirrorArtefactAdmissionProtocolV1.decodeAdmission(admissionBody)
        XCTAssertEqual(request.bottleTag, "arm64_tahoe")
        XCTAssertEqual(admission.formulaName, "homebrew/core/wget")
        XCTAssertTrue(HomebrewMirrorArtefactAdmissionProtocolV1.answers(request, with: admission))
        var other = request
        other.bottleTag = "x86_64_linux"
        XCTAssertFalse(HomebrewMirrorArtefactAdmissionProtocolV1.answers(other, with: admission))
        XCTAssertEqual(try HomebrewMirrorArtefactAdmissionProtocolV1.encode(request), requestBody)
        XCTAssertEqual(try HomebrewMirrorArtefactAdmissionProtocolV1.encode(admission), admissionBody)
        let boundary = try body(try XCTUnwrap(valid["boundaryAdmission"] as? [String: Any]))
        let decodedBoundary = try HomebrewMirrorArtefactAdmissionProtocolV1.decodeAdmission(boundary)
        XCTAssertEqual(
            try HomebrewMirrorArtefactAdmissionProtocolV1.decodeAdmission(
                HomebrewMirrorArtefactAdmissionProtocolV1.encode(decodedBoundary)
            ),
            decodedBoundary
        )
    }

    func testGeneratedLimitsAreTheLimitsFileAndTheIngressBoundIsApplied() throws {
        let limits = try json("schema/homebrew-mirror-artefact-admission-limits.v1.json")
        let generated: [String: UInt64] = [
            "formatVersion": HomebrewMirrorArtefactAdmissionLimitsV1.formatVersion,
            "protocolVersion": HomebrewMirrorArtefactAdmissionLimitsV1.protocolVersion,
            "ingressBytes": HomebrewMirrorArtefactAdmissionLimitsV1.ingressBytes,
            "nestingDepth": HomebrewMirrorArtefactAdmissionLimitsV1.nestingDepth,
            "offerRequestAggregateJsonNodes": HomebrewMirrorArtefactAdmissionLimitsV1.offerRequestAggregateJsonNodes,
            "admissionAggregateJsonNodes": HomebrewMirrorArtefactAdmissionLimitsV1.admissionAggregateJsonNodes,
            "maximumSafeInteger": HomebrewMirrorArtefactAdmissionLimitsV1.maximumSafeInteger,
            "uuidUTF8Bytes": HomebrewMirrorArtefactAdmissionLimitsV1.uuidUTF8Bytes,
            "sha256Base64URLUTF8Bytes": HomebrewMirrorArtefactAdmissionLimitsV1.sha256Base64URLUTF8Bytes,
            "formulaNameUTF8Bytes": HomebrewMirrorArtefactAdmissionLimitsV1.formulaNameUTF8Bytes,
            "bottleTagUTF8Bytes": HomebrewMirrorArtefactAdmissionLimitsV1.bottleTagUTF8Bytes,
            "artefactSHA256HexUTF8Bytes": HomebrewMirrorArtefactAdmissionLimitsV1.artefactSHA256HexUTF8Bytes,
            "mirrorURLUTF8Bytes": HomebrewMirrorArtefactAdmissionLimitsV1.mirrorURLUTF8Bytes,
        ]
        XCTAssertEqual(limits.count, generated.count)
        for (key, value) in limits {
            XCTAssertEqual((value as? NSNumber)?.uint64Value, generated[key], key)
        }
        let valid = try json("vectors/valid/homebrew-mirror-artefact-admission-v1.json")
        let text = try XCTUnwrap(valid["admissionBodyUTF8"] as? String)
        let atBound = text + String(repeating: " ", count: Int(HomebrewMirrorArtefactAdmissionLimitsV1.ingressBytes) - text.utf8.count)
        XCTAssertNoThrow(try HomebrewMirrorArtefactAdmissionProtocolV1.decodeAdmission(Data(atBound.utf8)))
        XCTAssertThrowsError(try HomebrewMirrorArtefactAdmissionProtocolV1.decodeAdmission(Data((atBound + " ").utf8)))
    }

    func testSharedInvalidVectorsAreRefused() throws {
        let valid = try json("vectors/valid/homebrew-mirror-artefact-admission-v1.json")
        let invalid = try json("vectors/invalid/homebrew-mirror-artefact-admission-v1.json")
        func decode(_ record: String, _ data: Data) throws {
            if record == "offerRequest" {
                _ = try HomebrewMirrorArtefactAdmissionProtocolV1.decodeOfferRequest(data)
            } else {
                _ = try HomebrewMirrorArtefactAdmissionProtocolV1.decodeAdmission(data)
            }
        }
        for (record, key) in [("offerRequest", "offerRequestRequiredMembers"), ("admission", "admissionRequiredMembers")] {
            let base = try XCTUnwrap(valid[record] as? [String: Any])
            for member in try XCTUnwrap(invalid[key] as? [String]) {
                var value = base
                value.removeValue(forKey: member)
                XCTAssertThrowsError(try decode(record, body(value)), "missing \(record).\(member)")
            }
        }
        let cases = try XCTUnwrap(invalid["cases"] as? [[String: Any]])
        XCTAssertEqual(cases.count, 36)
        for item in cases {
            let record = try XCTUnwrap(item["record"] as? String)
            var value = try XCTUnwrap(valid[record] as? [String: Any])
            for (key, member) in try XCTUnwrap(item["mutation"] as? [String: Any]) { value[key] = member }
            XCTAssertThrowsError(try decode(record, body(value)), String(describing: item["id"]))
        }
        for (name, record) in [
            ("homebrew-mirror-artefact-admission-duplicate-key.raw", "admission"),
            ("homebrew-mirror-artefact-admission-fractional-revision.raw", "admission"),
            ("homebrew-mirror-artefact-admission-nested-member.raw", "admission"),
            ("homebrew-mirror-artefact-offer-request-leading-zero-version.raw", "offerRequest"),
        ] {
            XCTAssertThrowsError(try decode(record, data("vectors/invalid/\(name)")), name)
        }
    }

    func testMirrorAdmissionJournalReasonsArePrelaunchFailedOnly() throws {
        let corpus = try json("vectors/valid/operation-canonical-v1.json")
        let cases = try XCTUnwrap(corpus["cases"] as? [[String: Any]])
        func journal(_ disposition: String) throws -> [String: Any] {
            try XCTUnwrap(cases.compactMap { $0["value"] as? [String: Any] }.first { ($0["terminalDisposition"] as? String) == disposition })
        }
        func decode(_ disposition: String, _ reason: String) throws {
            var value = try journal(disposition)
            value["failureReason"] = reason
            _ = try decodeOperationJournalRecordV1(body(value))
        }
        XCTAssertNoThrow(try decode("post-start-failed", "authoritative-state-unavailable"))
        for reason in ["mirror-admission-refused", "mirror-admission-unavailable"] {
            XCTAssertNoThrow(try decode("prelaunch-failed", reason), reason)
            XCTAssertThrowsError(try decode("post-start-failed", reason), reason)
        }
    }

    func testMirrorAdmissionFailureReasonsArePrelaunchOnly() throws {
        func failure(_ stage: String, _ reason: String) -> Data {
            Data(
                (#"{"schemaId":"urn:brewmdm:protocol:operation-failure-request:v1","protocolVersion":1,"operationId":"018f3f66-2bd9-7b70-8000-000000000501","deliveryAttemptId":"018f3f66-2bd9-7b70-8000-000000000502","offerDigest":"Yq7eWLp1SAU4zy7d0PF7dwRjNRSc99V_9-V8OoPvl6o","journalDigest":"E2Stb-2Wax_Bns6u3iRSNwatmKOUH0DAgE1pbFUEzrY","stage":""#
                    + stage + #"","failureReason":""# + reason + #"","failedAt":1}"#).utf8
            )
        }
        for reason in ["mirror-admission-refused", "mirror-admission-unavailable"] {
            XCTAssertNoThrow(try decodeOperationFailureRequestV1(failure("prelaunch", reason)), reason)
            XCTAssertThrowsError(try decodeOperationFailureRequestV1(failure("post-start", reason)), reason)
        }
    }
}
