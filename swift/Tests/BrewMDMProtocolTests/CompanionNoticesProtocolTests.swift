import BrewMDMProtocol
import Foundation
import XCTest

final class CompanionNoticesProtocolTests: XCTestCase {
    private typealias Object = [String: Any]

    private enum Packet: String, CaseIterable {
        case queryRequest, queryResponse, receiptRequest, receiptResponse

        func decode(_ bytes: Data) throws {
            switch self {
            case .queryRequest: _ = try CompanionNoticesProtocolV1.decodeQueryRequest(bytes)
            case .queryResponse: _ = try CompanionNoticesProtocolV1.decodeQueryResponse(bytes)
            case .receiptRequest: _ = try CompanionNoticesProtocolV1.decodeReceiptRequest(bytes)
            case .receiptResponse: _ = try CompanionNoticesProtocolV1.decodeReceiptResponse(bytes)
            }
        }
    }

    private func corpus() throws -> Object {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("vectors/companion-notices-v1.json"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? Object)
    }

    private func valid(_ packet: Packet, in corpus: Object) throws -> Object {
        let packets = try XCTUnwrap(corpus["valid"] as? Object)
        return try XCTUnwrap(packets[packet.rawValue] as? Object)
    }

    private func encode(_ object: Object) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    private func editing(_ node: Any, at path: ArraySlice<Any>, to replacement: Any?) throws -> Any {
        let head = try XCTUnwrap(path.first)
        let tail = path.dropFirst()
        if let key = head as? String {
            var object = try XCTUnwrap(node as? Object)
            object[key] = tail.isEmpty ? replacement : try editing(XCTUnwrap(object[key]), at: tail, to: replacement)
            return object
        }
        var array = try XCTUnwrap(node as? [Any])
        let index = try XCTUnwrap(head as? Int)
        guard array.indices.contains(index) else { throw FixtureError.invalidMutation }
        if !tail.isEmpty {
            array[index] = try editing(array[index], at: tail, to: replacement)
        } else if let replacement {
            array[index] = replacement
        } else {
            // A JSON array has no missing slots; corpus deletion applies only to object fields.
            throw FixtureError.invalidMutation
        }
        return array
    }

    private enum FixtureError: Error { case invalidMutation }

    private func changed(_ object: Object, _ path: [Any], _ value: Any?) throws -> Object {
        try XCTUnwrap(editing(object, at: path[...], to: value) as? Object)
    }

    func testSharedPacketsAreAcceptedOnlyInTheirRouteAndDirection() throws {
        let corpus = try corpus()
        for packet in Packet.allCases {
            let bytes = try encode(valid(packet, in: corpus))
            for route in Packet.allCases {
                if route == packet {
                    try route.decode(bytes)
                } else {
                    XCTAssertThrowsError(try route.decode(bytes), "\(packet) as \(route)")
                }
            }
        }
        let query = try CompanionNoticesProtocolV1.decodeQueryResponse(encode(valid(.queryResponse, in: corpus)))
        XCTAssertEqual(Array(query.messages[0].body.utf8), Array("Synthetic text: 😀 e\u{301}".utf8))
        XCTAssertNil(query.messages[0].deadlineText)
        XCTAssertEqual(query.pendingChanges.operations[1].notBefore, "2032-02-29T12:00:00.000000001Z")
        let response = try changed(valid(.receiptResponse, in: corpus), ["receipt", "acknowledgedAt"], NSNull())
        XCTAssertNil(try CompanionNoticesProtocolV1.decodeReceiptResponse(encode(response)).receipt.acknowledgedAt)
        let empty = try changed(
            valid(.queryResponse, in: corpus), ["pendingChanges"],
            [
                "osUpdateState": "not-enrolled", "osUpdates": [Any](), "operations": [Any](),
                "operationsTruncated": false,
            ] as Object)
        XCTAssertEqual(try CompanionNoticesProtocolV1.decodeQueryResponse(encode(empty)).pendingChanges.osUpdateState, .notEnrolled)
    }

    func testSharedMemberAndSemanticMutationsAreRefused() throws {
        let corpus = try corpus()
        for group in ["invalidMembers", "invalidSemantics"] {
            for entry in try XCTUnwrap(corpus[group] as? [Object]) {
                let packet = try XCTUnwrap(Packet(rawValue: XCTUnwrap(entry["packet"] as? String)))
                let id = try XCTUnwrap(entry["id"] as? String)
                let path = try XCTUnwrap(entry["path"] as? [Any])
                let bytes = try encode(changed(valid(packet, in: corpus), path, entry["value"]))
                XCTAssertThrowsError(try packet.decode(bytes), id)
            }
        }
    }

    func testSharedRawCasesAreRefusedWithoutRepairingBytes() throws {
        let corpus = try corpus()
        for entry in try XCTUnwrap(corpus["invalidRaw"] as? [Object]) {
            let packet = try XCTUnwrap(Packet(rawValue: XCTUnwrap(entry["packet"] as? String)))
            let id = try XCTUnwrap(entry["id"] as? String)
            let bytes: Data
            if let raw = entry["raw"] as? String {
                bytes = Data(raw.utf8)
            } else {
                let needle = try XCTUnwrap(entry["replaceUtf8"] as? String)
                let hex = Array(try XCTUnwrap(entry["withHex"] as? String).utf8)
                XCTAssertFalse(needle.isEmpty, id)
                XCTAssertEqual(hex.count % 2, 0, id)
                let replacement = try stride(from: 0, to: hex.count, by: 2).map { index in
                    try XCTUnwrap(UInt8(String(decoding: hex[index..<min(index + 2, hex.count)], as: UTF8.self), radix: 16))
                }
                var compact = try encode(valid(packet, in: corpus))
                let match = try XCTUnwrap(compact.range(of: Data(needle.utf8)), id)
                XCTAssertNil(compact.range(of: Data(needle.utf8), in: match.upperBound..<compact.endIndex), id)
                compact.replaceSubrange(match, with: replacement)
                bytes = compact
            }
            XCTAssertThrowsError(try packet.decode(bytes), id)
        }
    }

    func testTimestampAndIntegerSpellingsAreNotCoerced() throws {
        let corpus = try corpus()
        let query = try valid(.queryResponse, in: corpus)
        let path: [Any] = ["messages", 0, "sentAt"]
        for bad in [
            "0000-02-28T00:00:00Z", "1900-02-29T00:00:00Z", "2032-02-28T00:00:60Z",
            "2032-02-28T00:00:00.0000000001Z", "2032-02-28T00:00:00+00:00",
        ] {
            XCTAssertThrowsError(try Packet.queryResponse.decode(encode(changed(query, path, bad))), bad)
        }
        let receipt = try valid(.receiptResponse, in: corpus)
        let time = "2032-02-29T12:00:00"
        let fraction = try changed(receipt, ["receipt", "displayedAt"], time + ".10Z")
        try Packet.receiptResponse.decode(encode(changed(fraction, ["receipt", "acknowledgedAt"], time + ".1Z")))
        let request = try encode(valid(.queryRequest, in: corpus))
        let raw = String(decoding: request, as: UTF8.self)
        for spelling in ["-0", "01", "1.0", "1e0", "+1", "true", "\"1\""] {
            let changed = raw.replacingOccurrences(of: "\"auditSessionId\":23", with: "\"auditSessionId\":\(spelling)")
            XCTAssertNotEqual(raw, changed)
            XCTAssertThrowsError(try Packet.queryRequest.decode(Data(changed.utf8)), spelling)
        }
    }

    func testIngressByteBoundsIncludeFramingForEveryPacket() throws {
        let corpus = try corpus()
        for packet in Packet.allCases {
            var bytes = try encode(valid(packet, in: corpus))
            var bom = Data([0xEF, 0xBB, 0xBF])
            bom.append(bytes)
            XCTAssertThrowsError(try packet.decode(bom), packet.rawValue)
            let maximum =
                switch packet {
                case .queryRequest, .receiptRequest: Int(DeviceAuthenticationV2Limits.authenticationIngressBytes)
                case .queryResponse, .receiptResponse: Int(CompanionNoticesLimitsV1.responseBytes)
                }
            XCTAssertLessThan(bytes.count, maximum)
            bytes.append(Data(repeating: 0x20, count: maximum - bytes.count - 1))
            bytes.append(0x0A)
            try packet.decode(bytes)
            bytes.append(0x20)
            XCTAssertThrowsError(try packet.decode(bytes), packet.rawValue)
        }
    }

    func testTextBoundsCountScalarsWithoutNormalising() throws {
        let query = try valid(.queryResponse, in: corpus())
        for (key, bound) in [
            ("title", CompanionNoticesLimitsV1.titleMaximumCharacters),
            ("body", CompanionNoticesLimitsV1.bodyMaximumCharacters),
            ("deadlineText", CompanionNoticesLimitsV1.deadlineTextMaximumCharacters),
        ] {
            let path: [Any] = ["messages", 0, key]
            let count = Int(bound)
            let astral = String(repeating: "😀", count: count)
            let exact = try changed(query, path, astral)
            try Packet.queryResponse.decode(encode(exact))
            let tooMany = try changed(query, path, astral + "😀")
            XCTAssertThrowsError(try Packet.queryResponse.decode(encode(tooMany)), key)
            let decomposed = String(repeating: "e\u{301}", count: count / 2) + (count % 2 == 0 ? "" : "e")
            try Packet.queryResponse.decode(encode(changed(query, path, decomposed)))
            XCTAssertThrowsError(try Packet.queryResponse.decode(encode(changed(query, path, decomposed + "\u{301}"))), key)
        }
    }

    func testLocalUserAndQualifiedPackageBounds() throws {
        let corpus = try corpus()
        for packet in [Packet.queryRequest, .receiptRequest] {
            let request = try valid(packet, in: corpus)
            for (key, minimum, maximum) in [
                ("uid", CatalogueLimitsV1.localUserUIDMinimum, CatalogueLimitsV1.localUserUIDMaximum),
                (
                    "auditSessionId", CatalogueLimitsV1.localUserAuditSessionIDMinimum,
                    CatalogueLimitsV1.localUserAuditSessionIDMaximum
                ),
            ] {
                let path = ["localUser", key]
                for inside in [minimum, maximum] {
                    try packet.decode(encode(changed(request, path, inside)))
                }
                for outside in [minimum - 1, maximum + 1] {
                    XCTAssertThrowsError(try packet.decode(encode(changed(request, path, outside))), key)
                }
            }
        }
        let query = try valid(.queryResponse, in: corpus)
        let path: [Any] = ["pendingChanges", "operations", 0, "packageIdentity"]
        let prefix = String(repeating: "a", count: 39) + "/" + String(repeating: "b", count: 99) + "/"
        let identity = prefix + String(repeating: "c", count: Int(CommandLimitsV1.packageIdentityUtf8Bytes) - prefix.utf8.count)
        try Packet.queryResponse.decode(encode(changed(query, path, identity)))
        XCTAssertThrowsError(try Packet.queryResponse.decode(encode(changed(query, path, identity + "c"))))
        XCTAssertThrowsError(try Packet.queryResponse.decode(encode(changed(query, path, "unqualified"))))
    }

    func testPendingListsHaveIndependentBoundsAndOSOrderUsesNormalisedTargets() throws {
        let query = try valid(.queryResponse, in: corpus())
        let messages = try XCTUnwrap(query["messages"] as? [Object])
        let pending = try XCTUnwrap(query["pendingChanges"] as? Object)
        let osUpdates = try XCTUnwrap(pending["osUpdates"] as? [Object])
        let operations = try XCTUnwrap(pending["operations"] as? [Object])
        let message = try XCTUnwrap(messages.first)
        let os = try XCTUnwrap(osUpdates.first)
        let operation = try XCTUnwrap(operations.first)
        let messageBound = Int(CompanionNoticesLimitsV1.deviceMessages)
        let changeBound = Int(CompanionNoticesLimitsV1.deviceChanges)
        func row(_ source: Object, _ key: String, _ value: String) -> Object {
            var result = source
            result[key] = value
            return result
        }
        func id(_ index: Int) -> String {
            String(format: "44444444-4444-4444-8444-%012lld", Int64(index))
        }
        let boundedMessages = (0...messageBound).map { row(message, "id", id($0)) }
        let boundedOS = (0...changeBound).map { row(os, "targetOsVersion", "99.\($0)") }
        let boundedOperations = (0...changeBound).map { row(operation, "id", id($0)) }
        let messagePath: [Any] = ["messages"]
        let osPath: [Any] = ["pendingChanges", "osUpdates"]
        let operationPath: [Any] = ["pendingChanges", "operations"]
        let full = try changed(
            changed(changed(query, messagePath, Array(boundedMessages.dropLast())), osPath, Array(boundedOS.dropLast())),
            operationPath, Array(boundedOperations.dropLast())
        )
        try Packet.queryResponse.decode(encode(full))
        for (path, rows) in [(messagePath, boundedMessages), (osPath, boundedOS), (operationPath, boundedOperations)] {
            XCTAssertThrowsError(try Packet.queryResponse.decode(encode(changed(full, path, rows))), "\(path)")
        }
        let osVersion = try XCTUnwrap(os["targetOsVersion"] as? String)
        let sameTarget = row(os, "targetOsVersion", osVersion + ".0.0")
        XCTAssertThrowsError(try Packet.queryResponse.decode(encode(changed(query, osPath, [os, sameTarget]))))
        try Packet.queryResponse.decode(encode(changed(query, osPath, [os, row(sameTarget, "targetBuildVersion", "99A1")])))
        let wideVersion = row(os, "targetOsVersion", String(repeating: "9", count: 100))
        try Packet.queryResponse.decode(encode(changed(query, osPath, [wideVersion])))
        XCTAssertThrowsError(try Packet.queryResponse.decode(encode(changed(query, osPath, [row(os, "targetOsVersion", "99.01")]))))
        XCTAssertThrowsError(try Packet.queryResponse.decode(encode(changed(query, osPath, Array(osUpdates.reversed())))))
    }
}
