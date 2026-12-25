import BrewMDMProtocol
import Foundation
import XCTest

final class PendingNativeUpdatesProtocolTests: XCTestCase {
    private struct Vectors: Decodable {
        let valid: [String: String]
        let invalid: [Mutation]
    }

    private struct Mutation: Decodable {
        let id: String
        let anchor: String
        let replacement: String?
        let withHex: String?
    }

    private func vectorBytes(_ name: String) throws -> Data {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        return try Data(contentsOf: root.appendingPathComponent("vectors/\(name).json"))
    }

    private func corpus() throws -> Vectors {
        try JSONDecoder().decode(Vectors.self, from: vectorBytes("pending-native-updates-v1"))
    }

    func testSharedPacketsAreExactAndSeparatelySelected() throws {
        let valid = try corpus().valid
        typealias Read = (Data) throws -> Void
        let legacy: [String: Read] = [
            "queryRequest": { _ = try CompanionNoticesProtocolV1.decodeQueryRequest($0) },
            "queryResponse": { _ = try CompanionNoticesProtocolV1.decodeQueryResponse($0) },
            "receiptRequest": { _ = try CompanionNoticesProtocolV1.decodeReceiptRequest($0) },
            "receiptResponse": { _ = try CompanionNoticesProtocolV1.decodeReceiptResponse($0) },
        ]
        for (name, raw) in valid {
            let bytes = Data(raw.utf8)
            _ = try PendingNativeUpdatesProtocolV1.decodeResponse(bytes)
            for (direction, read) in legacy {
                XCTAssertThrowsError(try read(bytes), "\(name) as \(direction)")
            }
        }
        let notices = try XCTUnwrap(JSONSerialization.jsonObject(with: vectorBytes("companion-notices-v1")) as? [String: Any])
        let oldPackets = try XCTUnwrap(notices["valid"] as? [String: Any])
        for (direction, read) in legacy {
            let bytes = try JSONSerialization.data(withJSONObject: XCTUnwrap(oldPackets[direction]))
            try read(bytes)
            XCTAssertThrowsError(try PendingNativeUpdatesProtocolV1.decodeResponse(bytes), direction)
        }
        func decode(_ key: String) throws -> PendingNativeUpdatesResponseV1 {
            try PendingNativeUpdatesProtocolV1.decodeResponse(Data(XCTUnwrap(valid[key]).utf8))
        }
        let known = try decode("known")
        XCTAssertEqual(known.state, .known)
        XCTAssertEqual(known.updates.count, 4)
        let row = try XCTUnwrap(known.updates.first)
        XCTAssertEqual(Array(row.title.utf8), Array("Synthetic <App> 😀 e\u{301}".utf8))
        XCTAssertEqual(row.targetVersion, "2.0 (candidate 1)")
        XCTAssertEqual(row.deadlineAt, "2032-02-29T12:00:00.1Z")
        XCTAssertEqual(known.updates.map(\.process.result), [.observed, .observed, .stale, .unknown])
        XCTAssertEqual(known.updates.map(\.process.runningState), [.running, .notRunning, nil, nil])
        XCTAssertEqual(row.process.observedAt, "2032-02-28T12:00:00.000000001Z")
        XCTAssertEqual(known.updates.first { $0.process.result == .stale }?.process.observedAt, "2032-02-27T12:00:00Z")
        XCTAssertNil(known.updates.last?.process.observedAt)
        let prefix = try decode("prefix")
        XCTAssertEqual(prefix.state, .incomplete)
        XCTAssertEqual(prefix.updates, [row])
        let completeEmpty = try decode("knownEmpty")
        let incompleteEmpty = try decode("incompleteEmpty")
        XCTAssertEqual(completeEmpty.state, .known)
        XCTAssertEqual(incompleteEmpty.state, .incomplete)
        XCTAssertTrue(completeEmpty.updates.isEmpty && incompleteEmpty.updates.isEmpty)
    }

    func testSharedRawRefusalsWithoutReserialising() throws {
        let corpus = try corpus()
        let base = Data(try XCTUnwrap(corpus.valid["known"]).utf8)
        for entry in corpus.invalid {
            let replacement: Data
            if let hex = entry.withHex {
                let ascii = Array(hex.utf8)
                XCTAssertEqual(ascii.count % 2, 0, entry.id)
                replacement = try Data(
                    stride(from: 0, to: ascii.count, by: 2).map { index in
                        try XCTUnwrap(UInt8(String(decoding: ascii[index..<index + 2], as: UTF8.self), radix: 16))
                    })
            } else {
                replacement = try Data(XCTUnwrap(entry.replacement).utf8)
            }
            let needle = Data(entry.anchor.utf8)
            let match = try XCTUnwrap(base.range(of: needle), entry.id)
            XCTAssertNil(base.range(of: needle, in: match.upperBound..<base.endIndex), entry.id)
            XCTAssertNotEqual(needle, replacement, entry.id)
            var bytes = base
            bytes.replaceSubrange(match, with: replacement)
            XCTAssertThrowsError(try PendingNativeUpdatesProtocolV1.decodeResponse(bytes), entry.id)
        }
    }

    func testReusesWireBounds() throws {
        let raw = try XCTUnwrap(corpus().valid["prefix"])
        let decode = PendingNativeUpdatesProtocolV1.decodeResponse
        var bytes = Data(raw.utf8)
        bytes.append(Data(repeating: 0x20, count: Int(CompanionNoticesLimitsV1.responseBytes) - bytes.count))
        _ = try decode(bytes)
        bytes.append(0x0a)
        XCTAssertThrowsError(try decode(bytes))
        let cap = Int(CatalogueLimitsV1.managedTextUtf8BytesMaximum)
        let text = String(repeating: "é", count: cap / 2) + String(repeating: "a", count: cap % 2)
        for anchor in [#"Synthetic <App> \ud83d\ude00 e\u0301"#, "2.0 (candidate 1)"] {
            XCTAssertTrue(raw.contains(anchor))
            _ = try decode(Data(raw.replacingOccurrences(of: anchor, with: text).utf8))
            XCTAssertThrowsError(try decode(Data(raw.replacingOccurrences(of: anchor, with: text + "a").utf8)))
        }
        var packet = try XCTUnwrap(JSONSerialization.jsonObject(with: Data(raw.utf8)) as? [String: Any])
        let rows = try XCTUnwrap(packet["updates"] as? [[String: Any]])
        let sample = try XCTUnwrap(rows.first)
        let maximum = Int(CompanionNoticesLimitsV1.deviceChanges)
        let candidates = (0...maximum).map { index in
            var row = sample
            row["itemId"] = String(format: "11111111-1111-4111-8111-%012lld", Int64(index))
            return row
        }
        packet["updates"] = Array(candidates.prefix(maximum))
        _ = try decode(JSONSerialization.data(withJSONObject: packet))
        packet["updates"] = candidates
        XCTAssertThrowsError(try decode(JSONSerialization.data(withJSONObject: packet)))
    }
}
