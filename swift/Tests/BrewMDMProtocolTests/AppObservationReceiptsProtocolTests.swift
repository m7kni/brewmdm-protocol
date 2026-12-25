import Foundation
import XCTest

@testable import BrewMDMProtocol

final class AppObservationReceiptsProtocolTests: XCTestCase {
    private typealias Object = [String: Any]
    private typealias AuthLimits = DeviceAuthenticationV2Limits
    private typealias ReceiptLimits = AppObservationReceiptsLimitsV1

    private enum Receipt: String, CaseIterable {
        case patcherProgressReceipt, pendingAppReceipt

        var other: Self {
            self == .patcherProgressReceipt ? .pendingAppReceipt : .patcherProgressReceipt
        }

        func decode(_ bytes: Data) throws -> any Encodable {
            switch self {
            case .patcherProgressReceipt: return try AppObservationReceiptsProtocolV1.decodePatcherProgressReceipt(bytes)
            case .pendingAppReceipt: return try AppObservationReceiptsProtocolV1.decodePendingAppReceipt(bytes)
            }
        }
    }

    private func corpus(_ version: String = "v1") throws -> Object {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("vectors/app-observation-receipts-\(version).json"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? Object)
    }

    private func seed(_ receipt: Receipt, in corpus: Object) throws -> Object {
        let valid = try XCTUnwrap(corpus["valid"] as? Object)
        return try XCTUnwrap(valid[receipt.rawValue] as? Object)
    }

    private func encode(_ object: Object) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    private func assertDecodes(
        _ receipt: Receipt, _ bytes: Data, as expected: Object, _ message: String = "",
        file: StaticString = #filePath, line: UInt = #line
    ) throws {
        let decoded = try receipt.decode(bytes)
        let encoded = try JSONEncoder().encode(decoded)
        let actual = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? Object, file: file, line: line)
        XCTAssertEqual(try encode(actual), try encode(expected), message, file: file, line: line)
    }

    private func changed(_ object: Object, at path: ArraySlice<String>, to replacement: Any?) throws -> Object {
        var result = object
        let key = try XCTUnwrap(path.first)
        if path.count == 1 {
            if replacement == nil { _ = try XCTUnwrap(object[key]) }
            result[key] = replacement
        } else {
            let child = try XCTUnwrap(object[key] as? Object)
            result[key] = try changed(child, at: path.dropFirst(), to: replacement)
        }
        return result
    }

    func testSharedSeedsAndEvidenceDecodeExactlyAndOnlyInTheirOwnFamily() throws {
        let corpus = try corpus()
        let evidence = try XCTUnwrap(corpus["validEvidence"] as? Object)
        for receipt in Receipt.allCases {
            let seed = try seed(receipt, in: corpus)
            var valid = [seed]
            for branch in try XCTUnwrap(evidence[receipt.rawValue] as? [Object]) {
                var candidate = seed
                candidate["evidence"] = branch
                valid.append(candidate)
            }
            for candidate in valid {
                let bytes = try encode(candidate)
                try assertDecodes(receipt, bytes, as: candidate)
                XCTAssertThrowsError(try receipt.other.decode(bytes), receipt.rawValue)
            }
        }
    }

    func testPatcherReceiptV2CarriesTheInstalledSignatureAndSharesNoFormWithV1() throws {
        let corpus = try corpus("v2")
        let seed = try XCTUnwrap(corpus["valid"] as? Object)
        var valid = [seed]
        for entry in try XCTUnwrap(corpus["validMembers"] as? [Object]) {
            let path = try XCTUnwrap(entry["path"] as? [String])
            try valid.append(changed(seed, at: path[...], to: entry["value"]))
        }
        for candidate in valid {
            let bytes = try encode(candidate)
            let decoded = try AppObservationReceiptsProtocolV1.decodePatcherProgressReceiptV2(bytes)
            let actual = try JSONSerialization.jsonObject(with: JSONEncoder().encode(decoded))
            XCTAssertEqual(try encode(XCTUnwrap(actual as? Object)), bytes)
            XCTAssertThrowsError(try Receipt.patcherProgressReceipt.decode(bytes))
        }
        let invalid = try XCTUnwrap(corpus["invalidMembers"] as? [Object])
        XCTAssertFalse(invalid.isEmpty)
        for entry in invalid {
            let path = try XCTUnwrap(entry["path"] as? [String])
            let bytes = try encode(changed(seed, at: path[...], to: entry["value"]))
            XCTAssertThrowsError(
                try AppObservationReceiptsProtocolV1.decodePatcherProgressReceiptV2(bytes), "\(entry["id"] ?? "")"
            )
        }
        let old = try encode(self.seed(.patcherProgressReceipt, in: self.corpus()))
        XCTAssertThrowsError(try AppObservationReceiptsProtocolV1.decodePatcherProgressReceiptV2(old))
    }

    func testSharedMemberAndSemanticMutationsAreRefused() throws {
        let corpus = try corpus()
        for group in ["invalidMembers", "invalidSemantics"] {
            for entry in try XCTUnwrap(corpus[group] as? [Object]) {
                let receiptName = try XCTUnwrap(entry["receipt"] as? String)
                let receipt = try XCTUnwrap(Receipt(rawValue: receiptName))
                let id = try XCTUnwrap(entry["id"] as? String)
                let path = try XCTUnwrap(entry["path"] as? [String])
                let seed = try seed(receipt, in: corpus)
                let bytes = try encode(changed(seed, at: path[...], to: entry["value"]))
                XCTAssertNotEqual(bytes, try encode(seed), id)
                XCTAssertThrowsError(try receipt.decode(bytes), id)
            }
        }
    }

    func testEvidenceBranchesDoNotTreatNullAsAnOmittedMember() throws {
        let corpus = try corpus()
        for receipt in Receipt.allCases {
            let seed = try seed(receipt, in: corpus)
            let fact = receipt == .patcherProgressReceipt ? "stage" : "runningState"
            var observed = try XCTUnwrap(seed["evidence"] as? Object)
            observed[fact] = NSNull()
            let invalid: [Object] = [
                observed,
                ["result": "stale", "observedAt": NSNull()],
                ["result": "unknown", "observedAt": NSNull()],
                ["result": "unrecognised"],
            ]
            for branch in invalid {
                var candidate = seed
                candidate["evidence"] = branch
                let bytes = try encode(candidate)
                XCTAssertThrowsError(try receipt.decode(bytes), "\(receipt): \(branch)")
            }
        }
    }

    private enum FixtureError: Error { case invalidHex, invalidPadding }

    private func hexBytes(_ hex: String) throws -> Data {
        let bytes = Array(hex.utf8)
        guard bytes.count.isMultiple(of: 2) else { throw FixtureError.invalidHex }
        return Data(
            try stride(from: 0, to: bytes.count, by: 2).map { index in
                try XCTUnwrap(UInt8(String(decoding: bytes[index..<(index + 2)], as: UTF8.self), radix: 16))
            })
    }

    func testSharedRawMutationsAreAppliedWithoutRepairingBytes() throws {
        let corpus = try corpus()
        for entry in try XCTUnwrap(corpus["raw"] as? [Object]) {
            let id = try XCTUnwrap(entry["id"] as? String)
            let receiptName = try XCTUnwrap(entry["receipt"] as? String)
            let receipt = try XCTUnwrap(Receipt(rawValue: receiptName))
            let seed = try seed(receipt, in: corpus)
            let original = try encode(seed)
            var bytes = original
            if let find = entry["find"] as? String {
                let needle = Data(find.utf8)
                XCTAssertFalse(needle.isEmpty, id)
                let match = try XCTUnwrap(bytes.range(of: needle), id)
                XCTAssertNil(bytes.range(of: needle, in: (match.lowerBound + 1)..<bytes.endIndex), id)
                let replacement: Data
                if let text = entry["replace"] as? String {
                    replacement = Data(text.utf8)
                } else {
                    replacement = try hexBytes(XCTUnwrap(entry["replaceHex"] as? String))
                }
                bytes.replaceSubrange(match, with: replacement)
            }
            if let prefix = entry["prependHex"] as? String {
                bytes = try hexBytes(prefix) + bytes
            }
            if let suffix = entry["appendHex"] as? String {
                bytes.append(try hexBytes(suffix))
            }
            XCTAssertNotEqual(bytes, original, id)
            if try XCTUnwrap(entry["accept"] as? Bool) {
                try assertDecodes(receipt, bytes, as: seed, id)
                XCTAssertThrowsError(try receipt.other.decode(bytes), id)
            } else {
                XCTAssertThrowsError(try receipt.decode(bytes), id)
            }
        }
    }

    func testIngressByteCapIncludesWhitespaceForBothFamilies() throws {
        let corpus = try corpus()
        let maximum = Int(AuthLimits.authenticationIngressBytes)
        for receipt in Receipt.allCases {
            let seed = try seed(receipt, in: corpus)
            var bytes = try encode(seed)
            let padding = maximum - bytes.count
            guard padding > 0 else { throw FixtureError.invalidPadding }
            bytes.append(Data(repeating: 0x20, count: padding))
            try assertDecodes(receipt, bytes, as: seed, receipt.rawValue)
            bytes.append(0x0A)
            XCTAssertThrowsError(try receipt.decode(bytes), receipt.rawValue)
        }
    }

    func testTextByteBoundsAndCompleteASCIIMatches() throws {
        let corpus = try corpus()
        for receipt in Receipt.allCases {
            let seed = try seed(receipt, in: corpus)
            var fields = [("bundleIdentifier", ReceiptLimits.bundleIdentifierUtf8Bytes)]
            if receipt == .patcherProgressReceipt {
                fields.append(("expectedPatcherRelease", ReceiptLimits.patcherReleaseAsciiBytes))
            }
            for (field, bound) in fields {
                var candidate = seed
                let exact = String(repeating: "A", count: Int(bound))
                candidate[field] = exact
                try assertDecodes(receipt, encode(candidate), as: candidate, field)
                for invalid in [exact + "A", "Aé", "A\n", ""] {
                    candidate[field] = invalid
                    let bytes = try encode(candidate)
                    XCTAssertThrowsError(try receipt.decode(bytes), field)
                }
            }
        }
    }

    func testUnixSecondBoundsPreservePresentZeroAndMaximum() throws {
        let corpus = try corpus()
        let maximum = UInt64(AuthLimits.maximumUnixSeconds)
        for receipt in Receipt.allCases {
            let seed = try seed(receipt, in: corpus)
            let observed = try XCTUnwrap(seed["evidence"] as? Object)
            for branch in [observed, ["result": "stale"]] {
                for time in [0, maximum, maximum + 1] {
                    var candidate = seed
                    var evidence = branch
                    candidate["sampledAt"] = time
                    evidence["observedAt"] = time
                    candidate["evidence"] = evidence
                    let bytes = try encode(candidate)
                    if time <= maximum {
                        try assertDecodes(receipt, bytes, as: candidate, receipt.rawValue)
                    } else {
                        XCTAssertThrowsError(try receipt.decode(bytes), receipt.rawValue)
                    }
                }
            }
            var unknown = seed
            unknown["evidence"] = ["result": "unknown"]
            unknown["sampledAt"] = maximum
            try assertDecodes(receipt, encode(unknown), as: unknown)
            unknown["sampledAt"] = maximum + 1
            let bytes = try encode(unknown)
            XCTAssertThrowsError(try receipt.decode(bytes), receipt.rawValue)
        }
    }

    // No valid receipt can reach either boundary. Probe the shared byte preflight
    // before member checks, and give the node probe room beyond the body cap.
    func testPreflightEnforcesDepthAndNodeBoundsIndependently() throws {
        let depth = Int(AuthLimits.nestingDepth)
        func nested(_ depth: Int) -> Data {
            Data((String(repeating: "[", count: depth) + "0" + String(repeating: "]", count: depth)).utf8)
        }
        try AppObservationReceiptsProtocolV1.preflight(nested(depth))
        XCTAssertThrowsError(try AppObservationReceiptsProtocolV1.preflight(nested(depth + 1)))

        let nodes = Int(AuthLimits.aggregateJsonNodes)
        func arrayWithNodes(_ count: Int) -> Data {
            Data(("[" + Array(repeating: "0", count: count - 1).joined(separator: ",") + "]").utf8)
        }
        let overNodes = arrayWithNodes(nodes + 1)
        let testBytes = overNodes.count
        try AppObservationReceiptsProtocolV1.preflight(arrayWithNodes(nodes), maximumBytes: testBytes)
        XCTAssertThrowsError(try AppObservationReceiptsProtocolV1.preflight(overNodes, maximumBytes: testBytes))
    }
}
