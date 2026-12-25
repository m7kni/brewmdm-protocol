import Foundation
import XCTest

@testable import BrewMDMProtocol

final class OperationProtocolTests: XCTestCase {
    func testOfferVectorBindsTheSharedDigest() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("vectors/valid/operation-offer-v1.json")
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let manifest = try JSONSerialization.data(withJSONObject: root["manifest"]!)
        _ = try decodeOperationOutputManifestV1(manifest)
        let outputChunk = try JSONSerialization.data(withJSONObject: root["outputChunk"]!)
        _ = try decodeOperationOutputChunkV1(outputChunk)
        let caskUninstall = try JSONSerialization.data(withJSONObject: root["caskUninstallRequest"]!)
        _ = try decodeOperationRequestV1(caskUninstall)
        _ = try decodeCommandRequestV1(JSONSerialization.data(withJSONObject: root["commandRequest"]!))
        _ = try decodeCommandOfferV1(JSONSerialization.data(withJSONObject: root["commandOffer"]!))
        _ = try decodeCommandRequestV1(JSONSerialization.data(withJSONObject: root["commandRequestWithTarget"]!))
        let data = try JSONSerialization.data(withJSONObject: root["offer"]!)
        let offer = try decodeOperationOfferV1(data)
        let draft = OperationOfferDraftV1(
            operationId: offer.operationId,
            deliveryAttemptId: offer.deliveryAttemptId,
            requestDigest: offer.requestDigest,
            targetBinding: offer.targetBinding,
            operation: offer.operation,
            target: offer.target,
            policyIdentity: offer.policyIdentity,
            offeredAt: offer.offeredAt,
            leaseExpiresAt: offer.leaseExpiresAt
        )
        XCTAssertEqual(try buildOperationOfferV1(draft), offer)
        XCTAssertEqual(
            Base64URL.encode(Array(try hashOperationOfferV1(draft))),
            offer.offerDigest
        )
        var wrongDigest = root["offer"] as! [String: Any]
        wrongDigest["offerDigest"] = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
        XCTAssertThrowsError(try decodeOperationOfferV1(JSONSerialization.data(withJSONObject: wrongDigest)))
        var caskInstall = root["offer"] as! [String: Any]
        caskInstall["target"] = ["kind": "cask", "identity": "homebrew/cask/firefox"]
        XCTAssertThrowsError(try decodeOperationOfferV1(JSONSerialization.data(withJSONObject: caskInstall)))
        // Catches a generic package offer decoder that accidentally admits the new tap-add plan operation.
        var tapThroughPackageOffer = root["offer"] as! [String: Any]
        tapThroughPackageOffer["operation"] = "tap-add"
        XCTAssertThrowsError(
            try decodeOperationOfferV1(
                JSONSerialization.data(withJSONObject: tapThroughPackageOffer)
            ))
    }

    func testOfferDecoderRejectsUnknownMember() throws {
        let data = Data("{\"schemaId\":\"urn:brewmdm:protocol:operation-offer:v1\",\"protocolVersion\":1,\"unknown\":true}".utf8)
        XCTAssertThrowsError(try decodeOperationOfferV1(data))
    }

    func testStrictIntegerTokensDistinguishBooleanAndNumber() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("vectors/valid/operation-offer-v1.json")
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let canonical = try JSONSerialization.data(
            withJSONObject: root["caskUninstallRequest"]!,
            options: [.sortedKeys]
        )
        let raw = String(decoding: canonical, as: UTF8.self)
        let createdAt = (root["caskUninstallRequest"] as! [String: Any])["createdAt"] as! NSNumber
        XCTAssertNoThrow(try decodeOperationRequestV1(canonical))
        for alternativeNumber in [
            raw.replacingOccurrences(of: #""protocolVersion":1"#, with: #""protocolVersion":1.0"#),
            raw.replacingOccurrences(of: #""protocolVersion":1"#, with: #""protocolVersion":1e0"#),
        ] {
            XCTAssertNotEqual(alternativeNumber, raw)
            XCTAssertNoThrow(try decodeOperationRequestV1(Data(alternativeNumber.utf8)))
        }
        for malformed in [
            raw.replacingOccurrences(of: #""protocolVersion":1"#, with: #""protocolVersion":true"#),
            raw.replacingOccurrences(
                of: "\"createdAt\":\(createdAt)",
                with: "\"createdAt\":true"
            ),
        ] {
            XCTAssertNotEqual(malformed, raw)
            XCTAssertThrowsError(try decodeOperationRequestV1(Data(malformed.utf8)), malformed)
        }
    }

    func testCommandResultVectorsRejectContainmentEvidenceAndEnforceGeneratedExitStatusBound() throws {
        let rootURL = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent()
        let valid =
            try JSONSerialization.jsonObject(
                with: Data(contentsOf: rootURL.appendingPathComponent("vectors/valid/command-result-v1.json"))
            ) as! [String: Any]
        let result = try decodeCommandResultV1(JSONSerialization.data(withJSONObject: valid["result"]!))
        XCTAssertEqual(result.exitStatus, CommandLimitsV1.exitStatusMaximum)
        _ = try decodeCommandResultReceiptV1(JSONSerialization.data(withJSONObject: valid["receipt"]!))

        let invalid =
            try JSONSerialization.jsonObject(
                with: Data(contentsOf: rootURL.appendingPathComponent("vectors/invalid/command-result-v1.json"))
            ) as! [String: Any]
        for item in invalid["cases"] as! [[String: Any]] {
            let data = try JSONSerialization.data(withJSONObject: item["value"]!)
            if item["type"] as! String == "commandResult" {
                XCTAssertThrowsError(try decodeCommandResultV1(data), item["reason"] as! String)
            } else {
                XCTAssertThrowsError(try decodeCommandResultReceiptV1(data), item["reason"] as! String)
            }
        }
    }

    func testEverySharedSemanticInvalidOperationMessageIsRejected() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent(
            "vectors/invalid/operation-v1.json")
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        for item in root["cases"] as! [[String: Any]] {
            let data = try JSONSerialization.data(withJSONObject: item["value"]!)
            let type = item["type"] as! String
            XCTAssertThrowsError(try decodeInvalid(type, data), type)
        }
    }

    func testEveryIndependentCanonicalOperationFrameAndDigest() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent(
            "vectors/valid/operation-canonical-v1.json")
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        for item in root["cases"] as! [[String: Any]] {
            let name = (item["type"] as! String) + ((item["phase"] as? String).map { ":\($0)" } ?? "")
            do {
                let data = try JSONSerialization.data(withJSONObject: item["value"]!)
                let value = try decodeOperationMessageV1(data)
                let framed: Data
                do { framed = try buildOperationBytesV1(value) } catch {
                    XCTFail("build \(name): \(error)")
                    continue
                }
                let canonical = item["canonicalJson"] as! String
                XCTAssertEqual(Base64URL.encode(Array(framed)), item["framedBytesBase64url"] as! String, name)
                XCTAssertEqual(String(data: framed.suffix(canonical.utf8.count), encoding: .utf8), canonical, name)
                XCTAssertEqual(Base64URL.encode(Array(try hashOperationV1(value))), item["digest"] as! String, name)
            } catch { XCTFail("\(name): \(error)") }
        }
    }

    func testCommandEncodingKeepsExplicitNullTargetAndRejectsNonEmptyFlags() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent(
            "vectors/valid/operation-offer-v1.json")
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let requestData = try JSONSerialization.data(withJSONObject: root["commandRequest"]!)
        let request = try decodeCommandRequestV1(requestData)
        let requestFrame = try buildOperationBytesV1(.commandRequest(request))
        XCTAssertTrue(String(decoding: requestFrame, as: UTF8.self).contains(#""target":null"#))

        let offerData = try JSONSerialization.data(withJSONObject: root["commandOffer"]!)
        let offer = try decodeCommandOfferV1(offerData)
        let offerFrame = try buildOperationBytesV1(.commandOffer(offer))
        XCTAssertTrue(String(decoding: offerFrame, as: UTF8.self).contains(#""target":null"#))
        let draft = CommandOfferDraftV1(
            operationId: offer.operationId, deliveryAttemptId: offer.deliveryAttemptId, requestDigest: offer.requestDigest, targetBinding: offer.targetBinding, subcommand: offer.subcommand,
            mutating: offer.mutating, target: offer.target, flags: offer.flags, policyIdentity: offer.policyIdentity, offeredAt: offer.offeredAt, leaseExpiresAt: offer.leaseExpiresAt)
        XCTAssertEqual(try buildCommandOfferV1(draft), offer)
        XCTAssertTrue(verifyCommandOfferDigestV1(offer))

        let invalid = CommandRequestV1(
            operationId: request.operationId,
            subcommand: request.subcommand,
            mutating: request.mutating,
            target: request.target,
            flags: ["--force"],
            targetSnapshotDigest: request.targetSnapshotDigest,
            creator: request.creator,
            createdAt: request.createdAt
        )
        XCTAssertThrowsError(try buildOperationBytesV1(.commandRequest(invalid)))
    }

    func testOutputManifestVerifierRejectsMultiChunkManifest() {
        let digestA = Base64URL.encode(SHA256.hash(Data("a".utf8)))
        let digestB = Base64URL.encode(SHA256.hash(Data("b".utf8)))
        let aggregate = Base64URL.encode(SHA256.hash(Data("ab".utf8)))
        let chunks = [
            OperationOutputChunkV1(
                operationId: "11111111-1111-4111-8111-111111111111", deliveryAttemptId: "22222222-2222-4222-8222-222222222222", offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                ordinal: 0, payloadDigest: digestA, payload: "YQ"),
            OperationOutputChunkV1(
                operationId: "11111111-1111-4111-8111-111111111111", deliveryAttemptId: "22222222-2222-4222-8222-222222222222", offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                ordinal: 1, payloadDigest: digestB, payload: "Yg"),
        ]
        let manifest = OperationOutputManifestV1(disposition: "captured", chunkDigests: [digestA, digestB], aggregateDigest: aggregate, redactedBytes: 2, truncated: false)
        XCTAssertFalse(
            verifyOperationOutputManifestV1(
                manifest, chunks: chunks, expectedOperationId: "11111111-1111-4111-8111-111111111111", expectedDeliveryAttemptId: "22222222-2222-4222-8222-222222222222",
                expectedOfferDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
        XCTAssertFalse(
            verifyOperationOutputManifestV1(
                manifest, chunks: chunks.reversed(), expectedOperationId: "11111111-1111-4111-8111-111111111111", expectedDeliveryAttemptId: "22222222-2222-4222-8222-222222222222",
                expectedOfferDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"))
    }

    func testOutputSummaryAcceptsTheMissingBottleCategory() throws {
        let summary = OperationOutputSummaryV1(
            stdoutCategories: [], stderrCategories: ["failure-missing-bottle"], termination: "exited-nonzero")
        XCTAssertEqual(try decodeOperationOutputSummaryV1(try buildOperationOutputSummaryBytesV1(summary)), summary)
    }

    func testOutputSummaryIsCanonicalAndBindsTheOnlyCapturedChunk() throws {
        let summary = OperationOutputSummaryV1(
            stdoutCategories: ["progress-install", "warning"],
            stderrCategories: ["failure-network"],
            termination: "exited-nonzero"
        )
        let payload = try buildOperationOutputSummaryBytesV1(summary)
        XCTAssertEqual(try decodeOperationOutputSummaryV1(payload), summary)
        let frame = try buildOperationBytesV1(.outputSummary(summary))
        XCTAssertEqual(frame.suffix(payload.count), payload)

        let digest = Base64URL.encode(SHA256.hash(payload))
        let chunk = OperationOutputChunkV1(
            operationId: "11111111-1111-4111-8111-111111111111",
            deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
            offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ordinal: 0,
            payloadDigest: digest,
            payload: Base64URL.encode(Array(payload))
        )
        let manifest = OperationOutputManifestV1(
            disposition: "captured", chunkDigests: [digest], aggregateDigest: digest,
            redactedBytes: UInt64(payload.count), truncated: false
        )
        XCTAssertTrue(
            verifyOperationOutputManifestV1(
                manifest, chunks: [chunk], expectedOperationId: chunk.operationId, expectedDeliveryAttemptId: chunk.deliveryAttemptId, expectedOfferDigest: chunk.offerDigest))
        XCTAssertFalse(
            verifyOperationOutputManifestV1(
                manifest, chunks: [chunk], expectedOperationId: "33333333-3333-4333-8333-333333333333", expectedDeliveryAttemptId: chunk.deliveryAttemptId,
                expectedOfferDigest: chunk.offerDigest))

        let truncated = OperationOutputManifestV1(
            disposition: "truncated", chunkDigests: [digest], aggregateDigest: digest,
            redactedBytes: UInt64(payload.count), truncated: true
        )
        XCTAssertTrue(
            verifyOperationOutputManifestV1(
                truncated, chunks: [chunk], expectedOperationId: chunk.operationId, expectedDeliveryAttemptId: chunk.deliveryAttemptId, expectedOfferDigest: chunk.offerDigest))

        let nonCanonical = Data(
            #"{"schemaId":"urn:brewmdm:protocol:operation-output-summary:v1","protocolVersion":1,"stdoutCategories":["warning","progress-install"],"stderrCategories":["failure-network"],"termination":"exited-nonzero"}"#
                .utf8)
        XCTAssertThrowsError(try decodeOperationOutputSummaryV1(nonCanonical))
    }

    func testJournalCaptureLatchRequiresStartAndPinsZeroOrdinalUntilCapture() throws {
        let journal: [String: Any] = [
            "schemaId": OperationSchemaIDsV1.operation_journal_record,
            "protocolVersion": 1,
            "operationId": "11111111-1111-4111-8111-111111111111",
            "deliveryAttemptId": "22222222-2222-4222-8222-222222222222",
            "offerDigest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "targetBinding": [
                "endpointId": "33333333-3333-4333-8333-333333333333",
                "deviceKeyId": "44444444-4444-4444-8444-444444444444",
                "deviceKeyFingerprint": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "authorityVersion": 1,
            ],
            "phase": "start-accepted",
            "policyIdentity": ["effectiveRevision": 1, "authenticatedEnvelopeDigest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"],
            "preStateDigest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "startReceiptDigest": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            "containmentReportDigest": NSNull(),
            "resultDigest": NSNull(),
            "terminalDisposition": NSNull(),
            "failureReason": NSNull(),
            "outputCaptureStarted": false,
            "nextOutputOrdinal": 0,
            "updatedAt": 1,
        ]
        XCTAssertNoThrow(try decodeOperationJournalRecordV1(JSONSerialization.data(withJSONObject: journal)))

        var progressedWithoutLatch = journal
        progressedWithoutLatch["nextOutputOrdinal"] = 1
        XCTAssertThrowsError(try decodeOperationJournalRecordV1(JSONSerialization.data(withJSONObject: progressedWithoutLatch)))

        var started = journal
        started["outputCaptureStarted"] = true
        started["nextOutputOrdinal"] = 1
        XCTAssertNoThrow(try decodeOperationJournalRecordV1(JSONSerialization.data(withJSONObject: started)))
    }

    func testOutputChunkOnlyAdmitsTheCanonicalSummaryAtOrdinalZero() throws {
        let payload = Data("not-a-summary".utf8)
        let chunk = OperationOutputChunkV1(
            operationId: "11111111-1111-4111-8111-111111111111",
            deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
            offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ordinal: 0,
            payloadDigest: Base64URL.encode(SHA256.hash(payload)),
            payload: Base64URL.encode(Array(payload))
        )
        XCTAssertThrowsError(try decodeOperationOutputChunkV1(JSONEncoder().encode(chunk)))
    }

    func testOperationFramesUseGeneratedSchemaSpecificWidthsWithoutUInt32Framing() throws {
        XCTAssertEqual(OperationOutputLimitsV1.frameLengthBytes, 4)
        XCTAssertEqual(CommandLimitsV1.frameLengthBytes, 4)
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("vectors/valid/operation-offer-v1.json")
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        let output = try buildOperationBytesV1(try decodeOperationMessageV1(JSONSerialization.data(withJSONObject: root["outputChunk"]!)))
        let command = try buildOperationBytesV1(try decodeOperationMessageV1(JSONSerialization.data(withJSONObject: root["caskUninstallRequest"]!)))
        XCTAssertEqual(framePrefix(output, width: Int(OperationOutputLimitsV1.frameLengthBytes)), operationDomainV1.utf8.count)
        XCTAssertEqual(framePrefix(command, width: Int(CommandLimitsV1.frameLengthBytes)), operationDomainV1.utf8.count)
        XCTAssertEqual(output[Int(OperationOutputLimitsV1.frameLengthBytes)], Character("b").asciiValue)
        XCTAssertEqual(command[Int(CommandLimitsV1.frameLengthBytes)], Character("b").asciiValue)
        let source = try String(
            contentsOf: URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent(
                "Sources/BrewMDMProtocol/OperationProtocol.swift"))
        XCTAssertTrue(source.contains("operationOutputSchemaV1(schemaId) ? OperationOutputLimitsV1.frameLengthBytes : CommandLimitsV1.frameLengthBytes"))
        XCTAssertTrue(source.contains("frameLengthBytes: UInt64"))
        XCTAssertFalse(source.contains("UInt32(value.count)"))
    }

    func testUnifiedOperationDispatchAppliesOutputAdmissionAfterBoundedSchemaIdentification() throws {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().appendingPathComponent("vectors/valid/operation-offer-v1.json")
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        var padded = try JSONSerialization.data(withJSONObject: root["outputChunk"]!)
        padded.append(Data(repeating: 0x20, count: Int(OperationOutputLimitsV1.ingressBytes) + 1 - padded.count))
        XCTAssertLessThanOrEqual(padded.count, Int(OperationTransportLimitsV1.messageIngressBytes))
        XCTAssertThrowsError(try decodeOperationMessageV1(padded))
    }

    private func decodeInvalid(_ type: String, _ data: Data) throws {
        switch type {
        case "snapshot": _ = try decodeOperationTargetSnapshotV1(data)
        case "request": _ = try decodeOperationRequestV1(data)
        case "commandRequest": _ = try decodeCommandRequestV1(data)
        case "commandOffer": _ = try decodeCommandOfferV1(data)
        case "offer": _ = try decodeOperationOfferV1(data)
        case "ack": _ = try decodeOperationAcknowledgementRequestV1(data)
        case "ackReceipt": _ = try decodeOperationAcknowledgementReceiptV1(data)
        case "start": _ = try decodeOperationStartRequestV1(data)
        case "startReceipt": _ = try decodeOperationStartReceiptV1(data)
        case "chunk": _ = try decodeOperationOutputChunkV1(data)
        case "chunkReceipt": _ = try decodeOperationOutputChunkReceiptV1(data)
        case "manifest": _ = try decodeOperationOutputManifestV1(data)
        case "result": _ = try decodeOperationResultV1(data)
        case "resultReceipt": _ = try decodeOperationResultReceiptV1(data)
        case "failureRequest": _ = try decodeOperationFailureRequestV1(data)
        case "failureReceipt": _ = try decodeOperationFailureReceiptV1(data)
        case "journal": _ = try decodeOperationJournalRecordV1(data)
        default: XCTFail("unknown invalid vector type \(type)")
        }
    }

    // Both halves of the cask upgrade contract. Lifting the gate without the
    // forbidding half would let a formula operation carry a policy nobody reads;
    // without the requiring half a cask upgrade would acquire a silent default
    // at whichever consumer decided first.
    func testCaskUpgradeCarriesAnExplicitSelfUpdatingPolicy() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("vectors/valid/operation-offer-v1.json")
        let root = try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as! [String: Any]
        var record = root["caskUpgradeRequest"] as! [String: Any]
        let request = try decodeOperationRequestV1(JSONSerialization.data(withJSONObject: record))
        XCTAssertEqual(request.operation, .upgrade)
        XCTAssertEqual(request.target.kind, .cask)
        XCTAssertEqual(request.caskUpgradePolicy, .includeSelfUpdating)
        func refuses(_ edit: (inout [String: Any]) -> Void) throws {
            var mutated = record
            edit(&mutated)
            XCTAssertThrowsError(try decodeOperationRequestV1(JSONSerialization.data(withJSONObject: mutated)))
        }
        try refuses { $0.removeValue(forKey: "caskUpgradePolicy") }
        try refuses { $0["caskUpgradePolicy"] = "greedy" }
        try refuses { $0["operation"] = "install" }
        try refuses { $0["operation"] = "uninstall" }
        try refuses { $0["target"] = ["kind": "formula", "identity": "homebrew/core/curl"] }
        record.removeValue(forKey: "caskUpgradePolicy")
        record["operation"] = "uninstall"
        XCTAssertNoThrow(try decodeOperationRequestV1(JSONSerialization.data(withJSONObject: record)))

        // The policy is inside the offer digest preimage.
        let binding = TargetBindingV1(
            endpointId: "33333333-3333-4333-8333-333333333333", deviceKeyId: "44444444-4444-4444-8444-444444444444", deviceKeyFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            authorityVersion: 1)
        let identity = PolicyIdentityV1(effectiveRevision: 1, authenticatedEnvelopeDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        let cask = HomebrewPackageReferenceV1(kind: .cask, identity: "homebrew/cask/firefox")
        func draft(_ operation: HomebrewPolicyOperationV1, _ target: HomebrewPackageReferenceV1, _ policy: HomebrewCaskUpgradePolicyV1?) -> OperationOfferDraftV1 {
            OperationOfferDraftV1(
                operationId: "11111111-1111-4111-8111-111111111111", deliveryAttemptId: "22222222-2222-4222-8222-222222222222", requestDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                targetBinding: binding, operation: operation, target: target, caskUpgradePolicy: policy, policyIdentity: identity, offeredAt: 1, leaseExpiresAt: 2)
        }
        XCTAssertThrowsError(try buildOperationOfferV1(draft(.upgrade, cask, nil)))
        XCTAssertThrowsError(try buildOperationOfferV1(draft(.install, cask, nil)))
        XCTAssertThrowsError(try buildOperationOfferV1(draft(.uninstall, cask, .skipSelfUpdating)))
        XCTAssertThrowsError(try buildOperationOfferV1(draft(.upgrade, HomebrewPackageReferenceV1(kind: .formula, identity: "homebrew/core/curl"), .skipSelfUpdating)))
        let conservative = try buildOperationOfferV1(draft(.upgrade, cask, .skipSelfUpdating))
        let greedy = try buildOperationOfferV1(draft(.upgrade, cask, .includeSelfUpdating))
        XCTAssertNotEqual(conservative.offerDigest, greedy.offerDigest)
        XCTAssertTrue(verifyOperationOfferDigestV1(greedy))
    }

    private func framePrefix(_ frame: Data, width: Int) -> Int { frame.prefix(width).reduce(0) { $0 * 256 + Int($1) } }
}
