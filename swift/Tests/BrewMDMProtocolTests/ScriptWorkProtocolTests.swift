import BrewMDMProtocol
import Foundation
import XCTest

final class ScriptWorkProtocolTests: XCTestCase {
    private typealias Object = [String: Any]

    private struct RawVectors: Decodable {
        struct Record: Decodable {
            let id, seed, raw: String
        }
        let raw: [Record]
    }

    private let root = URL(fileURLWithPath: #filePath)
        .deletingLastPathComponent().deletingLastPathComponent()
        .deletingLastPathComponent().deletingLastPathComponent()

    private func read(_ path: String) throws -> Object {
        let data = try Data(contentsOf: root.appendingPathComponent(path))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? Object)
    }

    private func decode(_ seed: String, _ data: Data) throws {
        switch seed {
        case "scriptWorkPayload": _ = try ScriptWorkProtocolV1.decodePayload(data)
        case "scriptWorkStatus", "scriptWorkStatusWithoutKey":
            _ = try ScriptWorkProtocolV1.decodeStatus(data)
        case "policyRoot": _ = try ScriptWorkProtocolV1.decodePolicyRoot(data)
        default: _ = try ScriptWorkProtocolV1.decodeRun(data)
        }
    }

    private func accepts(_ seed: String, _ data: Data) -> Bool {
        do {
            try decode(seed, data)
            return true
        } catch {
            XCTAssertEqual((error as? ScriptWorkRefusalV1)?.code, "malformed")
            return false
        }
    }

    private func encode(_ value: Any) throws -> Data {
        try JSONSerialization.data(
            withJSONObject: value, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    private func editing(_ node: Any, _ path: ArraySlice<Any>, _ value: Any?) throws -> Any {
        let head = try XCTUnwrap(path.first)
        let tail = path.dropFirst()
        if let key = head as? String {
            var object = try XCTUnwrap(node as? Object)
            object[key] = tail.isEmpty ? value : try editing(XCTUnwrap(object[key]), tail, value)
            return object
        }
        var array = try XCTUnwrap(node as? [Any])
        let index = try XCTUnwrap(head as? Int)
        array[index] = tail.isEmpty ? try XCTUnwrap(value) : try editing(array[index], tail, value)
        return array
    }

    private func id(_ index: Int) -> String {
        "90000000-0000-4000-8000-" + String(repeating: "0", count: 12 - String(index + 1).count)
            + String(index + 1)
    }

    private func bound(_ rule: Object, _ limits: Object) throws -> Int {
        try XCTUnwrap(limits[XCTUnwrap(rule["limit"] as? String)] as? Int)
            + XCTUnwrap(rule["plus"] as? Int)
    }

    private func padded(_ data: Data, to count: Int) -> Data {
        data + Data(repeating: 0x20, count: count - data.count)
    }

    private func replacement(_ member: Object, seed: Object, limits: Object) throws -> Any? {
        func count(_ rule: Object) throws -> Int { try bound(rule, limits) }
        if let rule = member["text"] as? Object {
            let prefix = rule["prefix"] as? String ?? ""
            let unit = try XCTUnwrap(rule["unit"] as? String)
            return try prefix + String(repeating: unit, count: count(rule) - prefix.count)
        }
        if let rule = member["number"] as? Object { return try count(rule) }
        if let rule = member["copies"] as? Object {
            let entries = try XCTUnwrap(seed["entries"] as? [Object])
            let row = try entries[XCTUnwrap(rule["index"] as? Int)]
            return try (0..<count(rule)).map { index in
                var copy = row
                copy["entryId"] = id(index)
                if row["entryId"] as? String == row["scriptId"] as? String { copy["scriptId"] = id(index) }
                return copy
            }
        }
        if let rule = member["parameters"] as? Object {
            return try (0..<count(rule)).map { ["name": "PARAM_\($0)", "value": ""] }
        }
        if let rule = member["waiting"] as? Object {
            return try (0..<count(rule)).map { ["entryId": id($0), "reason": "clock-behind"] }
        }
        if let rule = member["zeros"] as? Object { return try [Int](repeating: 0, count: count(rule)) }
        return member["value"]
    }

    func testSharedRecords() throws {
        let vectors = try read("vectors/script-work-v1.json")
        let limits = try read("schema/script-work-limits.v1.json")
        let valid = try XCTUnwrap(vectors["valid"] as? Object)
        XCTAssertFalse(valid.isEmpty)
        for (seed, value) in valid { XCTAssertNoThrow(try decode(seed, encode(value)), seed) }
        for member in try XCTUnwrap(vectors["members"] as? [Object]) {
            let name = try XCTUnwrap(member["id"] as? String)
            let seed = try XCTUnwrap(member["seed"] as? String)
            let record = try XCTUnwrap(valid[seed] as? Object)
            let path = try XCTUnwrap(member["path"] as? [Any])
            let changed = try editing(
                record, path[...], replacement(member, seed: record, limits: limits))
            XCTAssertEqual(accepts(seed, try encode(changed)), member["accept"] as? Bool, name)
        }
        for test in try XCTUnwrap(vectors["sized"] as? [Object]) {
            let name = try XCTUnwrap(test["id"] as? String)
            let seed = try XCTUnwrap(test["seed"] as? String)
            let data = try padded(encode(XCTUnwrap(valid[seed])), to: bound(test, limits))
            XCTAssertEqual(accepts(seed, data), test["accept"] as? Bool, name)
        }
        // JSONSerialization drops a byte order mark that starts a string, so the raw
        // records are read with JSONDecoder.
        let records = try JSONDecoder().decode(
            RawVectors.self, from: Data(contentsOf: root.appendingPathComponent("vectors/script-work-v1.json"))
        ).raw
        XCTAssertFalse(records.isEmpty)
        for entry in records {
            XCTAssertFalse(accepts(entry.seed, Data(entry.raw.utf8)), entry.id)
        }
    }

    func testSharedEnvelopes() throws {
        let vectors = try read("vectors/script-work-v1.json")
        let limits = try read("schema/script-work-limits.v1.json")
        let held = try XCTUnwrap(vectors["trust"] as? Object)
        let shared = try ScriptWorkTrustV1(
            instanceId: XCTUnwrap(held["instanceId"] as? String), signingKeyEpoch: 0,
            publicKey: XCTUnwrap(held["publicKey"] as? String),
            deviceKeySha256: XCTUnwrap(held["deviceKeySha256"] as? String))
        for test in try XCTUnwrap(vectors["envelopes"] as? [Object]) {
            let name = try XCTUnwrap(test["id"] as? String)
            var payload = try XCTUnwrap(test["payload"] as? String)
            if let fill = test["fill"] as? Object {
                let unit = try XCTUnwrap(fill["unit"] as? String)
                payload = try payload.replacingOccurrences(
                    of: XCTUnwrap(fill["marker"] as? String),
                    with: String(repeating: unit, count: fill["count"] as? Int ?? bound(fill, limits)))
            }
            let encoded = DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(Data(payload.utf8))
            let signature = try XCTUnwrap(test["signature"] as? String)
            var raw = #"{"schemaVersion":1,"payload":"\#(encoded)","signature":"\#(signature)"}"#
            if let edit = test["edit"] as? Object {
                raw = try raw.replacingOccurrences(
                    of: XCTUnwrap(edit["find"] as? String), with: XCTUnwrap(edit["replace"] as? String))
            }
            var trust = shared
            if let key = test["publicKey"] as? String { trust.publicKey = key }
            var data = Data(raw.utf8)
            if let pad = test["pad"] as? Object { data = try padded(data, to: bound(pad, limits)) }
            let now = try XCTUnwrap(test["now"] as? Int)
            do {
                let value = try ScriptWorkProtocolV1.authenticate(
                    data, trust: trust, nowMilliseconds: UInt64(now))
                XCTAssertTrue(test["refusal"] is NSNull, name)
                XCTAssertEqual(
                    value.payload, try ScriptWorkProtocolV1.decodePayload(Data(payload.utf8)), name)
                XCTAssertEqual(value.payloadSha256, test["payloadSha256"] as? String, name)
            } catch {
                XCTAssertEqual((error as? ScriptWorkRefusalV1)?.code, test["refusal"] as? String, name)
            }
        }
    }

    func testRunnerRecordsRoundTripAndRefuseWhatTheReaderRefuses() throws {
        let valid = try XCTUnwrap(read("vectors/script-work-v1.json")["valid"] as? Object)
        for seed in [
            "scriptWorkRun", "scriptWorkAttributeRun", "scriptWorkNotStarted", "scriptWorkSignalledRun",
        ] {
            var run = try ScriptWorkProtocolV1.decodeRun(encode(XCTUnwrap(valid[seed])))
            XCTAssertEqual(
                try ScriptWorkProtocolV1.decodeRun(ScriptWorkProtocolV1.encodeRun(run)), run)
            run.runId = "x"
            XCTAssertThrowsError(try ScriptWorkProtocolV1.encodeRun(run))
        }
        var status = try ScriptWorkProtocolV1.decodeStatus(
            encode(XCTUnwrap(valid["scriptWorkStatus"])))
        XCTAssertEqual(
            try ScriptWorkProtocolV1.decodeStatus(ScriptWorkProtocolV1.encodeStatus(status)), status)
        status.pinned = nil
        XCTAssertThrowsError(try ScriptWorkProtocolV1.encodeStatus(status))
        status.pinned = true
        status.lastRefusal = "other"
        XCTAssertThrowsError(try ScriptWorkProtocolV1.encodeStatus(status))
    }

    func testDeviceKeyDigestCoversTheWholePoint() throws {
        let root = try XCTUnwrap(
            (read("vectors/script-work-v1.json")["valid"] as? Object)?["policyRoot"] as? Object)
        let key = try XCTUnwrap(root["publicKey"] as? String)
        XCTAssertEqual(
            try ScriptWorkProtocolV1.deviceKeySHA256(publicKey: key),
            "qpHwpy6hfk-OjB42SN5X7W0_uYCF57hOFkc7aaNkxEs")
        XCTAssertThrowsError(try ScriptWorkProtocolV1.deviceKeySHA256(publicKey: "AAAA"))
    }

    func testRefusesBytesThatAreNotUTF8() throws {
        let valid = try XCTUnwrap(read("vectors/script-work-v1.json")["valid"] as? Object)
        var data = try encode(XCTUnwrap(valid["scriptWorkRun"]))
        let stdout = try XCTUnwrap(data.range(of: Data("London".utf8)))
        data.replaceSubrange(stdout, with: Data([0xff]))
        XCTAssertFalse(accepts("scriptWorkRun", data))
    }

    func testPayloadFrameIsBounded() throws {
        let limit = Int(ScriptWorkLimitsV1.payloadBytes)
        XCTAssertThrowsError(try ScriptWorkProtocolV1.signedBytes(payload: Data()))
        XCTAssertEqual(
            try ScriptWorkProtocolV1.signedBytes(payload: Data(count: limit)).count, limit + 30)
        XCTAssertThrowsError(try ScriptWorkProtocolV1.signedBytes(payload: Data(count: limit + 1)))
    }
}
