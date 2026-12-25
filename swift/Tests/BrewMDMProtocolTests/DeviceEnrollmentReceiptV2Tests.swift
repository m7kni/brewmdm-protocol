import Foundation
import XCTest

@testable import BrewMDMProtocol

final class DeviceEnrollmentReceiptV2Tests: XCTestCase {
    private typealias Receipts = DeviceEnrollmentReceiptProtocolV2
    private typealias Bindings = DeviceEnrollmentBindingProtocolV5

    func testCompletionReceiptVectors() throws {
        let vectors: ReceiptVectors = try readVectors("device-enrollment-receipt-v2")
        XCTAssertEqual(vectors.schemaId, DeviceEnrollmentReceiptV2.schemaID)
        XCTAssertEqual(vectors.cases.map(\.name), ["macos", "linux"])
        for (index, item) in vectors.cases.enumerated() {
            let receipt = try Receipts.decodeReceipt(Data(item.receipt.utf8))
            let expected = try JSONDecoder().decode(DeviceEnrollmentReceiptV2.self, from: Data(item.receipt.utf8))
            XCTAssertEqual(receipt, expected)

            let issued = try Receipts.decodeCompletion(Data(item.issued.utf8))
            XCTAssertEqual(issued.credentialState, .issued)
            XCTAssertEqual(issued.receipt, receipt)
            XCTAssertNotNil(issued.sessionToken)
            let replay = try Receipts.decodeCompletion(Data(item.notReissued.utf8))
            XCTAssertEqual(replay.credentialState, .notReissued)
            XCTAssertEqual(replay.receipt, receipt)
            XCTAssertNil(replay.sessionToken)
            XCTAssertThrowsError(try Receipts.decodeCompletion(Data(item.receipt.utf8)))
            XCTAssertThrowsError(try Receipts.decodeReceipt(Data(item.notReissued.utf8)))

            XCTAssertNoThrow(try Receipts.requireMatch(held: held(item), receipt: receipt))
            // Both receipts are valid, so only the claim can tell them apart.
            XCTAssertThrowsError(try Receipts.requireMatch(held: held(vectors.cases[1 - index]), receipt: receipt))
        }
    }

    func testCompletionReceiptRefusals() throws {
        let vectors: ReceiptVectors = try readVectors("device-enrollment-receipt-v2")
        let linux = vectors.cases[1]
        for edit in vectors.receiptRefusals {
            let receipt = try edit.apply(linux.receipt)
            let replay = try edit.apply(linux.notReissued)
            XCTAssertThrowsError(try Receipts.decodeReceipt(receipt), edit.to)
            XCTAssertThrowsError(try Receipts.decodeCompletion(replay), edit.to)
        }
        for edit in vectors.completionRefusals {
            let completion = try edit.apply(linux.issued)
            XCTAssertThrowsError(try Receipts.decodeCompletion(completion), edit.to)
        }
        for edit in vectors.receiptMismatches {
            let receipt = try Receipts.decodeReceipt(edit.apply(linux.receipt))
            XCTAssertThrowsError(try Receipts.requireMatch(held: held(linux), receipt: receipt), edit.to)
        }
        let raw = Data(linux.issued.utf8)
        let limit = Int(DeviceEnrollmentCommitmentV1Limits.ingressBytes)
        let padded = raw + Data(repeating: 0x20, count: limit - raw.count)
        XCTAssertNoThrow(try Receipts.decodeCompletion(padded))
        for invalid in [padded + Data([0x20]), Data([0xEF, 0xBB, 0xBF]) + raw, raw + Data("{}".utf8), Data("{}".utf8), Data("[]".utf8)] {
            XCTAssertThrowsError(try Receipts.decodeCompletion(invalid))
        }
    }

    func testLocalBindingVectors() throws {
        let vectors: BindingVectors = try readVectors("device-enrollment-binding-v5")
        let receipts: ReceiptVectors = try readVectors("device-enrollment-receipt-v2")
        XCTAssertEqual(vectors.schemaId, DeviceEnrollmentBindingV5.schemaID)
        XCTAssertEqual(vectors.cases.count, receipts.cases.count)
        for (index, item) in vectors.cases.enumerated() {
            let receipt = try Receipts.decodeReceipt(Data(receipts.cases[index].receipt.utf8))
            let source = try XCTUnwrap(DeviceEnrollmentApprovalSourceV5(rawValue: item.binding.approvalSource))
            let binding = try Bindings.makeBinding(
                origin: item.binding.origin, approvalSource: source, publicKey: vectors.publicKey,
                held: held(receipts.cases[index]), receipt: receipt
            )
            XCTAssertEqual(binding, item.binding)
            XCTAssertThrowsError(
                try Bindings.makeBinding(
                    origin: item.binding.origin, approvalSource: source, publicKey: vectors.publicKey,
                    held: held(receipts.cases[index], claimId: "00000000-0000-0000-0000-000000000001"), receipt: receipt
                ))

            let signed = try Bindings.buildSignedBytes(binding)
            XCTAssertEqual(signed, try bytes(item.signedBytesHex))
            XCTAssertEqual(Data(BrewMDMCryptoSHA256.hash(data: signed)), try bytes(item.signedBytesSha256))
            let record = try Bindings.encodeRecord(binding, publicKey: vectors.publicKey, signature: item.signature)
            XCTAssertThrowsError(
                try Bindings.encodeRecord(
                    binding, publicKey: vectors.otherPublicKey, signature: item.signature
                ))
            XCTAssertThrowsError(
                try Bindings.encodeRecord(
                    binding, publicKey: vectors.publicKey, signature: vectors.cases[1 - index].signature
                ))

            let own = context(binding)
            XCTAssertEqual(try Bindings.openRecord(record, publicKey: vectors.publicKey, context: own), binding)
            // A slice keeps its parent's indices, so a reader must not assume that it starts at zero.
            let slice = (Data([0]) + record).dropFirst()
            XCTAssertEqual(try Bindings.openRecord(slice, publicKey: vectors.publicKey, context: own), binding)
            XCTAssertThrowsError(try Bindings.openRecord(record, publicKey: vectors.otherPublicKey, context: own))
            let other = context(vectors.cases[1 - index].binding)
            for wrong in [
                DeviceEnrollmentBindingContextV5(
                    origin: other.origin, platform: own.platform, deviceIdentityCustody: own.deviceIdentityCustody),
                DeviceEnrollmentBindingContextV5(
                    origin: own.origin, platform: other.platform, deviceIdentityCustody: own.deviceIdentityCustody),
                DeviceEnrollmentBindingContextV5(
                    origin: own.origin, platform: own.platform, deviceIdentityCustody: other.deviceIdentityCustody),
            ] {
                XCTAssertThrowsError(try Bindings.openRecord(record, publicKey: vectors.publicKey, context: wrong))
            }
        }
    }

    func testLocalBindingRecordRefusals() throws {
        let vectors: BindingVectors = try readVectors("device-enrollment-binding-v5")
        let own = context(vectors.cases[1].binding)
        XCTAssertFalse(vectors.recordRefusals.isEmpty)
        for item in vectors.recordRefusals {
            let record = try bytes(item.record)
            // Offer each fault its own origin and platform, so that the context cannot hide it.
            var contexts = [own]
            let count = DeviceEnrollmentBindingV5Limits.signedFrames
            if let frames = try? DeviceEnrollmentCommitmentProtocolV1.parseFrames(
                Data(record.dropLast(64)), maximumCount: count), frames.count == count
            {
                contexts.append(
                    DeviceEnrollmentBindingContextV5(
                        origin: String(decoding: frames[2], as: UTF8.self),
                        platform: String(decoding: frames[10], as: UTF8.self),
                        deviceIdentityCustody: String(decoding: frames[11], as: UTF8.self)
                    ))
            }
            for context in contexts {
                XCTAssertThrowsError(
                    try Bindings.openRecord(record, publicKey: vectors.publicKey, context: context), item.name)
            }
        }
    }

    private struct ReceiptVectors: Decodable {
        let schemaId: String
        let cases: [ReceiptCase]
        let receiptRefusals: [Edit]
        let completionRefusals: [Edit]
        let receiptMismatches: [Edit]
    }

    private struct ReceiptCase: Decodable {
        let name: String
        let challenge: String
        let claimId: String
        let deviceName: String
        let placement: String?
        let receipt: String
        let issued: String
        let notReissued: String
    }

    private struct Edit: Decodable {
        let from: String
        let to: String

        /// Edits bytes, because `String` replacement may match canonically equivalent text.
        func apply(_ raw: String) throws -> Data {
            var data = Data(raw.utf8)
            let range = try XCTUnwrap(data.range(of: Data(from.utf8)), from)
            data.replaceSubrange(range, with: Data(to.utf8))
            return data
        }
    }

    private struct BindingVectors: Decodable {
        struct Case: Decodable {
            let binding: DeviceEnrollmentBindingV5
            let signedBytesHex: String
            let signedBytesSha256: String
            let signature: String
        }

        struct Refusal: Decodable {
            let name: String
            let record: String
        }

        let schemaId: String
        let publicKey: String
        let otherPublicKey: String
        let cases: [Case]
        let recordRefusals: [Refusal]
    }

    private func held(_ item: ReceiptCase, claimId: String? = nil) throws -> DeviceEnrollmentHeldClaimV2 {
        DeviceEnrollmentHeldClaimV2(
            claimId: claimId ?? item.claimId, deviceName: item.deviceName, placement: item.placement,
            commitment: try DeviceEnrollmentCommitmentProtocolV2.decodeChallengeTransport(Data(item.challenge.utf8))
        )
    }

    private func context(_ binding: DeviceEnrollmentBindingV5) -> DeviceEnrollmentBindingContextV5 {
        DeviceEnrollmentBindingContextV5(
            origin: binding.origin, platform: binding.platform, deviceIdentityCustody: binding.deviceIdentityCustody
        )
    }

    private func bytes(_ hex: String) throws -> Data {
        let digits = Array(hex.utf8)
        return try Data(
            stride(from: 0, to: digits.count, by: 2).map { index in
                try XCTUnwrap(UInt8(String(decoding: digits[index..<index + 2], as: UTF8.self), radix: 16))
            })
    }

    private func readVectors<Value: Decodable>(_ name: String) throws -> Value {
        let url = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("vectors/valid/\(name).json")
        return try JSONDecoder().decode(Value.self, from: Data(contentsOf: url))
    }
}
