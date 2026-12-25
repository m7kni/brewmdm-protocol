import Foundation
import XCTest

@testable import BrewMDMProtocol
@testable import BrewMDMProtocolTestTrust

final class EndpointUpdateProtocolTests: XCTestCase {
    func testSharedSignedByteDigestAndSignatureVectors() throws {
        let vector = try EndpointUpdatePublishedTestVectorsV1.endpointUpdateV1()
        let source = try Data(contentsOf: root().appendingPathComponent("vectors/valid/endpoint-update-v1.json"))
        XCTAssertEqual(EndpointUpdatePublishedTestVectorsV1.sourceJSON, source)
        XCTAssertEqual(
            SHA256.hash(EndpointUpdatePublishedTestVectorsV1.sourceJSON).map { String(format: "%02x", $0) }.joined(),
            EndpointUpdatePublishedTestVectorsV1.sourceSHA256,
        )
        XCTAssertEqual(try EndpointUpdateProtocolV1.manifestSignedBytes(vector.manifest).map { String(format: "%02x", $0) }.joined(), vector.manifestSignedBytesHex)
        XCTAssertEqual(try EndpointUpdateProtocolV1.manifestDigest(vector.manifest), vector.manifestDigest)
        XCTAssertFalse(try EndpointUpdateProtocolV1.verifyManifest(vector.manifest))
        XCTAssertTrue(try EndpointUpdateTestTrustV1.verifyManifestTestVector(vector.manifest))
        XCTAssertEqual(
            try EndpointUpdateProtocolV1.rollbackDirectiveSignedBytes(vector.rollbackDirective).map { String(format: "%02x", $0) }.joined(), vector.rollbackDirectiveSignedBytesHex)
        XCTAssertFalse(try EndpointUpdateProtocolV1.verifyRollbackDirective(vector.rollbackDirective))
        XCTAssertTrue(try EndpointUpdateTestTrustV1.verifyRollbackDirectiveTestVector(vector.rollbackDirective))
        var releaseSignedRollback = vector.rollbackDirective
        releaseSignedRollback.signature = vector.rollbackDirectiveProjectReleaseSignature
        XCTAssertFalse(try EndpointUpdateTestTrustV1.verifyRollbackDirectiveTestVector(releaseSignedRollback))
        var unknownRoot = vector.manifest
        unknownRoot.projectTrustRootId = "unknown-root"
        XCTAssertThrowsError(try EndpointUpdateTestTrustV1.verifyManifestTestVector(unknownRoot))
        XCTAssertEqual(try EndpointUpdateProtocolV1.decodeManifest(JSONEncoder().encode(vector.manifest)), vector.manifest)
        XCTAssertEqual(try EndpointUpdateProtocolV1.decodeRollbackDirective(JSONEncoder().encode(vector.rollbackDirective)), vector.rollbackDirective)
        for ring in [EndpointUpdateRolloutRingV1.canary, .early, .broad] {
            var manifest = vector.manifest
            manifest.rolloutRing = ring
            XCTAssertNoThrow(try EndpointUpdateProtocolV1.manifestSignedBytes(manifest))
        }
        let general = try JSONSerialization.jsonObject(with: JSONEncoder().encode(vector.manifest)) as! [String: Any]
        var generalManifest = general
        generalManifest["rolloutRing"] = "general"
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeManifest(JSONSerialization.data(withJSONObject: generalManifest)))
    }

    func testRotationOverlapRootsRemainValidWhileProductionStaysClosed() throws {
        let vector = try JSONDecoder().decode(OverlapVector.self, from: Data(contentsOf: root().appendingPathComponent("vectors/valid/endpoint-update-overlap-v1.json")))
        XCTAssertTrue(try EndpointUpdateTestTrustV1.verifyManifestTestVector(vector.manifest))
        XCTAssertTrue(try EndpointUpdateTestTrustV1.verifyRollbackDirectiveTestVector(vector.rollbackDirective))
        XCTAssertFalse(try EndpointUpdateProtocolV1.verifyManifest(vector.manifest))
        XCTAssertFalse(try EndpointUpdateProtocolV1.verifyRollbackDirective(vector.rollbackDirective))
    }

    func testTransportDecodeRejectsDuplicateKeysAndUnknownFields() throws {
        let vector = try EndpointUpdatePublishedTestVectorsV1.endpointUpdateV1()
        let duplicate = Data(
            "{\"schemaId\":\"urn:brewmdm:protocol:endpoint-update-manifest:v1\",\"schemaId\":\"urn:brewmdm:protocol:endpoint-update-manifest:v1\",\"protocolVersion\":1,\"manifestId\":\"\(vector.manifest.manifestId)\",\"packageIdentifier\":\"\(vector.manifest.packageIdentifier)\",\"developerTeamIdentifier\":\"\(vector.manifest.developerTeamIdentifier)\",\"releaseVersion\":\"\(vector.manifest.releaseVersion)\",\"packageSha256\":\"\(vector.manifest.packageSha256)\",\"compatibility\":{\"minimumAgentVersion\":\"\(vector.manifest.compatibility.minimumAgentVersion)\",\"maximumAgentVersion\":\"\(vector.manifest.compatibility.maximumAgentVersion)\",\"minimumMacOSVersion\":\"\(vector.manifest.compatibility.minimumMacOSVersion)\",\"maximumMacOSVersion\":\"\(vector.manifest.compatibility.maximumMacOSVersion)\"},\"rolloutRing\":\"\(vector.manifest.rolloutRing.rawValue)\",\"issuedAt\":\(vector.manifest.issuedAt),\"expiresAt\":\(vector.manifest.expiresAt),\"signature\":\"\(vector.manifest.signature)\"}"
                .utf8)
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeManifest(duplicate))
        var unknown = try JSONSerialization.jsonObject(with: JSONEncoder().encode(vector.rollbackDirective)) as! [String: Any]
        unknown["unknown"] = true
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeRollbackDirective(JSONSerialization.data(withJSONObject: unknown)))
    }

    func testDeliveryDecodersAcceptOnlyClosedVariants() throws {
        let vector = try EndpointUpdatePublishedTestVectorsV1.endpointUpdateV1()
        let idle = Data("{\"assignment\":null,\"rollbackAssignment\":null,\"pollAfterSeconds\":300}".utf8)
        let decodedIdle = try EndpointUpdateProtocolV1.decodeResolveResponse(idle)
        XCTAssertNil(decodedIdle.assignment)
        XCTAssertNil(decodedIdle.rollbackAssignment)
        let assigned = EndpointUpdateResolveResponseV1(
            assignment: EndpointUpdateAssignmentV1(manifest: vector.manifest),
            rollbackAssignment: nil,
            pollAfterSeconds: UInt64(EndpointUpdateRolloutLimitsV1.assignmentPollIntervalFloorSeconds)
        )
        XCTAssertEqual(try EndpointUpdateProtocolV1.decodeResolveResponse(JSONEncoder().encode(assigned)), assigned)
        let rollback = EndpointUpdateResolveResponseV1(
            assignment: nil,
            rollbackAssignment: EndpointUpdateRollbackAssignmentV1(directive: vector.rollbackDirective, destinationManifest: vector.rollbackManifest),
            pollAfterSeconds: UInt64(EndpointUpdateRolloutLimitsV1.assignmentPollIntervalFloorSeconds)
        )
        XCTAssertEqual(try EndpointUpdateProtocolV1.decodeResolveResponse(JSONEncoder().encode(rollback)), rollback)
        let stage = EndpointUpdateStageRequestV1(manifestId: vector.manifest.manifestId)
        XCTAssertEqual(try EndpointUpdateProtocolV1.decodeStageRequest(JSONEncoder().encode(stage)), stage)
        for expected in [
            EndpointUpdateTerminalOutcomeRequestV1(manifestId: vector.manifest.manifestId, outcome: .applied, failure: nil),
            EndpointUpdateTerminalOutcomeRequestV1(manifestId: vector.manifest.manifestId, outcome: .failed, failure: EndpointUpdateFailureV1(stage: .apply, cause: .installerFailed)),
        ] {
            XCTAssertEqual(try EndpointUpdateProtocolV1.decodeTerminalOutcomeRequest(JSONEncoder().encode(expected)), expected)
        }
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeResolveResponse(Data("{\"assignment\":null,\"assignment\":null,\"rollbackAssignment\":null,\"pollAfterSeconds\":300}".utf8)))
        var both = assigned
        both.rollbackAssignment = rollback.rollbackAssignment
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeResolveResponse(JSONEncoder().encode(both)))
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeResolveResponse(Data("{\"assignment\":null,\"rollbackAssignment\":null,\"pollAfterSeconds\":300,\"unknown\":true}".utf8)))
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeResolveResponse(Data("{\"assignment\":null,\"rollbackAssignment\":null,\"pollAfterSeconds\":1}".utf8)))
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeStageRequest(Data("{\"manifestId\":\"invalid\"}".utf8)))
        XCTAssertThrowsError(
            try EndpointUpdateProtocolV1.decodeTerminalOutcomeRequest(Data("{\"manifestId\":\"00000000-0000-4000-8000-000000000001\",\"outcome\":\"pending\",\"failure\":null}".utf8)))
    }

    func testRefusalReportAndOutcomeFailurePairing() throws {
        let manifestID = "00000000-0000-4000-8000-000000000001"
        let refusal = EndpointUpdateRefusalRequestV1(manifestId: manifestID, stage: .admission, cause: .signatureMismatch)
        XCTAssertEqual(try EndpointUpdateProtocolV1.decodeRefusalRequest(JSONEncoder().encode(refusal)), refusal)

        // `session` and `resolve` are absent from the wire stages, and `http-*` and
        // `session-unavailable` from the causes: a refusal the endpoint cannot
        // report is not a wire value. macos-agent#47 is the case this exists for.
        for raw in [
            "{\"manifestId\":\"\(manifestID)\",\"stage\":\"session\",\"cause\":\"signature-mismatch\"}",
            "{\"manifestId\":\"\(manifestID)\",\"stage\":\"resolve\",\"cause\":\"signature-mismatch\"}",
            "{\"manifestId\":\"\(manifestID)\",\"stage\":\"admission\",\"cause\":\"session-unavailable\"}",
            "{\"manifestId\":\"\(manifestID)\",\"stage\":\"admission\",\"cause\":\"http-401\"}",
            "{\"manifestId\":\"invalid\",\"stage\":\"admission\",\"cause\":\"signature-mismatch\"}",
            "{\"manifestId\":\"\(manifestID)\",\"stage\":\"admission\"}",
        ] {
            XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeRefusalRequest(Data(raw.utf8)), raw)
        }

        // An `applied` carrying a failure, or a `failed` carrying none, reads as
        // attributed when it is not -- worse than the boolean it replaces.
        for raw in [
            "{\"manifestId\":\"\(manifestID)\",\"outcome\":\"applied\",\"failure\":{\"stage\":\"apply\",\"cause\":\"installer-failed\"}}",
            "{\"manifestId\":\"\(manifestID)\",\"outcome\":\"failed\",\"failure\":null}",
            "{\"manifestId\":\"\(manifestID)\",\"outcome\":\"applied\"}",
            "{\"manifestId\":\"\(manifestID)\",\"outcome\":\"failed\",\"failure\":{\"stage\":\"apply\"}}",
            "{\"manifestId\":\"\(manifestID)\",\"outcome\":\"failed\",\"failure\":{\"stage\":\"apply\",\"cause\":\"installer-failed\",\"extra\":1}}",
        ] {
            XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeTerminalOutcomeRequest(Data(raw.utf8)), raw)
        }

        // The struct encodes `failure` as an explicit null rather than omitting it,
        // which is what the schema requires and what encodeIfPresent would break.
        let applied = EndpointUpdateTerminalOutcomeRequestV1(manifestId: manifestID, outcome: .applied, failure: nil)
        let encoded = try XCTUnwrap(
            JSONSerialization.jsonObject(with: JSONEncoder().encode(applied)) as? [String: Any]
        )
        XCTAssertEqual(Set(encoded.keys), ["manifestId", "outcome", "failure"])
        XCTAssertTrue(encoded["failure"] is NSNull)
    }

    func testPollAfterSecondsLexicalTransportCases() throws {
        let source = try JSONDecoder().decode(
            EndpointUpdateInvalidTransportVectors.self,
            from: Data(contentsOf: root().appendingPathComponent("vectors/invalid/endpoint-update-v1.json"))
        )
        for candidate in source.transportCases where candidate.recipe == "poll-after-seconds" {
            let spelling = try pollAfterSpelling(candidate.spelling)
            let raw = Data("{\"assignment\":null,\"rollbackAssignment\":null,\"pollAfterSeconds\":\(spelling)}".utf8)
            if candidate.accepted {
                let decoded = try EndpointUpdateProtocolV1.decodeResolveResponse(raw)
                XCTAssertEqual(decoded.pollAfterSeconds, UInt64(EndpointUpdateRolloutLimitsV1.assignmentPollIntervalFloorSeconds), candidate.id)
            } else {
                XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeResolveResponse(raw), candidate.id)
            }
        }
    }

    func testEndpointUpdateStructuralPreflightCases() throws {
        let source = try JSONDecoder().decode(
            EndpointUpdateInvalidTransportVectors.self,
            from: Data(contentsOf: root().appendingPathComponent("vectors/invalid/endpoint-update-v1.json"))
        )
        for candidate in source.transportCases where candidate.recipe != "poll-after-seconds" {
            let raw = try structuralTransport(candidate.recipe)
            let preflight = {
                try StrictJSONPreflight.validate(
                    raw,
                    maximumBytes: Int(EndpointUpdateLimitsV1.outerIngressBytes),
                    maximumNestingDepth: Int(EndpointUpdateLimitsV1.nestingDepth),
                    maximumNodes: Int(EndpointUpdateLimitsV1.aggregateJsonNodes)
                )
            }
            if candidate.accepted { XCTAssertNoThrow(try preflight(), candidate.id) } else { XCTAssertThrowsError(try preflight(), candidate.id) }
            XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeStageRequest(raw), "\(candidate.id) must not bypass the closed decoder")
        }
    }

    func testManifestEnforcesSharedPackageSizeBoundaryVectors() throws {
        let vector = try EndpointUpdatePublishedTestVectorsV1.endpointUpdateV1()
        let boundaries = try JSONDecoder().decode(
            PackageSizeBoundaries.self, from: Data(contentsOf: root().appendingPathComponent("vectors/endpoint-update-package-size-boundaries.v1.json")))
        XCTAssertEqual(boundaries.schemaId, "urn:brewmdm:protocol:endpoint-update-package-size-boundaries:v1")
        for boundary in boundaries.cases {
            var manifest = vector.manifest
            switch boundary.selector {
            case "minimum": manifest.packageSizeBytes = UInt64(EndpointUpdateLimitsV1.minimumPackageSizeBytes)
            case "maximum": manifest.packageSizeBytes = UInt64(EndpointUpdateLimitsV1.maximumPackageSizeBytes)
            case "above-maximum": manifest.packageSizeBytes = UInt64(EndpointUpdateLimitsV1.maximumPackageSizeBytes) + 1
            default:
                XCTFail("unexpected package size selector \(boundary.selector)")
                continue
            }
            if boundary.accepted {
                XCTAssertNoThrow(try EndpointUpdateProtocolV1.manifestSignedBytes(manifest), boundary.id)
            } else {
                XCTAssertThrowsError(try EndpointUpdateProtocolV1.manifestSignedBytes(manifest), boundary.id)
            }
        }
    }

    func testEndpointUpdateEnforcesSharedValidityBoundaryVectors() throws {
        let vector = try EndpointUpdatePublishedTestVectorsV1.endpointUpdateV1()
        let boundaries = try JSONDecoder().decode(ValidityBoundaries.self, from: Data(contentsOf: root().appendingPathComponent("vectors/endpoint-update-validity-boundaries.v1.json")))
        XCTAssertEqual(boundaries.schemaId, "urn:brewmdm:protocol:endpoint-update-validity-boundaries:v1")
        XCTAssertEqual(boundaries.cases.count, 4)
        let bound = UInt64(EndpointUpdateLimitsV1.manifestValiditySeconds)
        XCTAssertLessThanOrEqual(vector.manifest.expiresAt - vector.manifest.issuedAt, bound)
        XCTAssertLessThanOrEqual(vector.rollbackDirective.expiresAt - vector.rollbackDirective.issuedAt, bound)
        for boundary in boundaries.cases {
            let window: UInt64
            switch boundary.selector {
            case "at-bound": window = bound
            case "above-bound": window = bound + 1
            default:
                XCTFail("unexpected validity selector \(boundary.selector)")
                continue
            }
            let decode: () throws -> Void
            let build: () throws -> Void
            switch boundary.document {
            case "manifest":
                var manifest = vector.manifest
                manifest.expiresAt = manifest.issuedAt + window
                decode = { _ = try EndpointUpdateProtocolV1.decodeManifest(JSONEncoder().encode(manifest)) }
                build = { _ = try EndpointUpdateProtocolV1.manifestSignedBytes(manifest) }
            case "rollbackDirective":
                var directive = vector.rollbackDirective
                directive.expiresAt = directive.issuedAt + window
                decode = { _ = try EndpointUpdateProtocolV1.decodeRollbackDirective(JSONEncoder().encode(directive)) }
                build = { _ = try EndpointUpdateProtocolV1.rollbackDirectiveSignedBytes(directive) }
            default:
                XCTFail("unexpected validity document \(boundary.document)")
                continue
            }
            if boundary.accepted {
                XCTAssertNoThrow(try decode(), boundary.id)
                XCTAssertNoThrow(try build(), boundary.id)
            } else {
                XCTAssertThrowsError(try decode(), boundary.id)
                XCTAssertThrowsError(try build(), boundary.id)
            }
        }
    }

    func testRolloutDecodeEnforcesThreeClosedRingsAndHistory() throws {
        let rollout = rolloutDocument()
        XCTAssertEqual(try EndpointUpdateProtocolV1.decodeRollout(JSONEncoder().encode(rollout)), rollout)
        var unknownRing = try JSONSerialization.jsonObject(with: JSONEncoder().encode(rollout)) as! [String: Any]
        var manifests = unknownRing["manifests"] as! [String: Any]
        manifests["general"] = manifests["canary"]
        unknownRing["manifests"] = manifests
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeRollout(JSONSerialization.data(withJSONObject: unknownRing)))
        var invalidReason = rollout
        invalidReason.promotionHistory[0].reason = .manualHalt
        invalidReason.promotionHistory[0].actorUserId = "not-a-uuid"
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeRollout(JSONEncoder().encode(invalidReason)))
        var oversized = rollout
        oversized.promotionHistory = Array(repeating: rollout.promotionHistory[0], count: Int(EndpointUpdateRolloutLimitsV1.promotionHistoryEntriesMaximum) + 1)
        XCTAssertThrowsError(try EndpointUpdateProtocolV1.decodeRollout(JSONEncoder().encode(oversized)))
    }

    private func rolloutDocument() -> EndpointUpdateRolloutV1 {
        let digest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        return EndpointUpdateRolloutV1(
            schemaId: "urn:brewmdm:protocol:endpoint-update-rollout:v1",
            protocolVersion: 1,
            releaseId: "11111111-1111-4111-8111-111111111111",
            releaseVersion: "0.2.0",
            manifests: EndpointUpdateRolloutManifestsV1(
                canary: EndpointUpdateRolloutManifestV1(manifestId: "00000000-0000-4000-8000-000000000001", manifestDigest: digest),
                early: EndpointUpdateRolloutManifestV1(manifestId: "00000000-0000-4000-8000-000000000002", manifestDigest: digest),
                broad: EndpointUpdateRolloutManifestV1(manifestId: "00000000-0000-4000-8000-000000000003", manifestDigest: digest)
            ),
            rings: EndpointUpdateRolloutRingsV1(canary: .active, early: .pending, broad: .pending),
            promotionHistory: [
                EndpointUpdateRolloutPromotionHistoryEntryV1(
                    ring: .canary, fromState: .pending, toState: .active, reason: .manualPromotion, actorUserId: "22222222-2222-4222-8222-222222222222", occurredAt: "2026-08-07T12:00:00Z")
            ]
        )
    }

    private func root() -> URL {
        var candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
        while candidate.path != "/" {
            if FileManager.default.fileExists(atPath: candidate.appendingPathComponent("vectors/valid/endpoint-update-v1.json").path) { return candidate }
            candidate.deleteLastPathComponent()
        }
        preconditionFailure("repository root not found")
    }

    private func pollAfterSpelling(_ spelling: String?) throws -> String {
        let canonical = String(EndpointUpdateRolloutLimitsV1.assignmentPollIntervalFloorSeconds)
        switch spelling {
        case "canonical": return canonical
        case "fractional-zero": return canonical + ".0"
        case "exponent":
            let trailingZeros = canonical.reversed().prefix { $0 == "0" }.count
            guard trailingZeros > 0 else { throw EndpointUpdateProtocolError.invalidEnvelope }
            return String(canonical.dropLast(trailingZeros)) + "e" + String(trailingZeros)
        case "negative-zero": return "-0"
        default: throw EndpointUpdateProtocolError.invalidEnvelope
        }
    }

    private func structuralTransport(_ recipe: String) throws -> Data {
        switch recipe {
        case "nested-array-at-limit", "nested-array-above-limit":
            let depth = Int(EndpointUpdateLimitsV1.nestingDepth) + (recipe == "nested-array-above-limit" ? 1 : 0)
            return Data((String(repeating: "[", count: depth) + "null" + String(repeating: "]", count: depth)).utf8)
        case "flat-array-at-limit", "flat-array-above-limit":
            let nodes = Int(EndpointUpdateLimitsV1.aggregateJsonNodes) + (recipe == "flat-array-above-limit" ? 1 : 0)
            let items = nodes - 1
            return Data(("[" + String(repeating: "null,", count: items - 1) + "null]").utf8)
        default:
            throw EndpointUpdateProtocolError.invalidEnvelope
        }
    }
}

private struct OverlapVector: Decodable {
    let manifest: EndpointUpdateManifestV1
    let rollbackDirective: RollbackDirectiveV1
}

private struct PackageSizeBoundaries: Decodable {
    let schemaId: String
    let cases: [Case]

    struct Case: Decodable {
        let id: String
        let selector: String
        let accepted: Bool
    }
}

private struct ValidityBoundaries: Decodable {
    let schemaId: String
    let cases: [Case]

    struct Case: Decodable {
        let id: String
        let document: String
        let selector: String
        let accepted: Bool
    }
}

private struct EndpointUpdateInvalidTransportVectors: Decodable {
    let transportCases: [TransportCase]

    struct TransportCase: Decodable {
        let id: String
        let recipe: String
        let spelling: String?
        let accepted: Bool
    }
}
