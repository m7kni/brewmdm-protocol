import BrewMDMProtocol
import Foundation
import XCTest

final class UbuntuSecurityUpdateProtocolTests: XCTestCase {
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
        if seed == "requestPayload" {
            _ = try UbuntuSecurityUpdateProtocolV1.decodePayload(data)
        } else if seed.hasPrefix("status") {
            _ = try UbuntuSecurityUpdateProtocolV1.decodeStatus(data)
        } else {
            _ = try UbuntuSecurityUpdateProtocolV1.decodeResult(data)
        }
    }

    private func accepts(_ seed: String, _ data: Data) -> Bool {
        do {
            try decode(seed, data)
            return true
        } catch {
            XCTAssertEqual((error as? UbuntuSecurityUpdateRefusalV1)?.code, "malformed")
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

    private func pad4(_ index: Int) -> String {
        let digits = String(index)
        return String(repeating: "0", count: max(0, 4 - digits.count)) + digits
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
        if let rule = member["planPackages"] as? Object {
            let base = try XCTUnwrap((seed["packages"] as? [Object])?.first)
            return try (0..<count(rule)).map { index -> Object in
                var copy = base
                copy["name"] = "pkg-\(pad4(index))"
                copy["architecture"] = "amd64"
                return copy
            }
        }
        if let rule = member["statusUpdates"] as? Object {
            let assessment = try XCTUnwrap(seed["assessment"] as? Object)
            let updates = try XCTUnwrap(assessment["updates"] as? [Object])
            let base = updates[2]
            return try (0..<count(rule)).map { index -> Object in
                var copy = base
                copy["name"] = "pkg-\(pad4(index))"
                copy["architecture"] = "amd64"
                copy["requiredUpgrades"] = [Object]()
                return copy
            }
        }
        if let rule = member["statusRequiredUpgrades"] as? Object {
            let assessment = try XCTUnwrap(seed["assessment"] as? Object)
            let updates = try XCTUnwrap(assessment["updates"] as? [Object])
            let base = updates[2]
            var deps: [Object] = []
            var refs: [Object] = []
            let total = try count(rule)
            for index in 0..<total {
                let name = "dep-\(pad4(index))"
                var dep = base
                dep["name"] = name
                dep["architecture"] = "amd64"
                dep["requiredUpgrades"] = [Object]()
                deps.append(dep)
                refs.append(["name": name, "architecture": "amd64"])
            }
            var rootPkg = base
            rootPkg["name"] = "aaa-root"
            rootPkg["architecture"] = "amd64"
            rootPkg["requiredUpgrades"] = refs
            return [rootPkg] + deps
        }
        if let rule = member["resultPackages"] as? Object {
            let base = try XCTUnwrap((seed["packages"] as? [Object])?.first)
            return try (0..<count(rule)).map { index -> Object in
                var copy = base
                copy["name"] = "pkg-\(pad4(index))"
                copy["architecture"] = "amd64"
                return copy
            }
        }
        if let rule = member["resultPackagesWorstCase"] as? Object {
            let base = try XCTUnwrap((seed["packages"] as? [Object])?.first)
            let arch = String(
                repeating: "a", count: try XCTUnwrap(limits["packageArchitectureUtf8Bytes"] as? Int)
            )
            let versionLen = try XCTUnwrap(limits["packageVersionUtf8Bytes"] as? Int)
            let installed = String(repeating: "1", count: versionLen)
            let candidate = String(repeating: "2", count: versionLen)
            let namePad = String(
                repeating: "a", count: try XCTUnwrap(limits["packageNameUtf8Bytes"] as? Int) - 9)
            let total = try count(rule)
            return (0..<total).map { index -> Object in
                var copy = base
                copy["name"] = "pkg-\(pad4(index))-\(namePad)"
                copy["architecture"] = arch
                copy["expectedInstalled"] = installed
                copy["expectedCandidate"] = candidate
                copy["observedBefore"] = installed
                copy["observedAfter"] = candidate
                copy["status"] = "upgraded"
                return copy
            }
        }
        return member["value"]
    }

    func testSharedRecords() throws {
        let vectors = try read("vectors/ubuntu-security-update-v1.json")
        let limits = try read("schema/ubuntu-security-update-limits.v1.json")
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
        let records = try JSONDecoder().decode(
            RawVectors.self,
            from: Data(contentsOf: root.appendingPathComponent("vectors/ubuntu-security-update-v1.json"))
        ).raw
        XCTAssertFalse(records.isEmpty)
        for entry in records {
            XCTAssertFalse(accepts(entry.seed, Data(entry.raw.utf8)), entry.id)
        }
    }

    func testSharedEnvelopes() throws {
        let vectors = try read("vectors/ubuntu-security-update-v1.json")
        let limits = try read("schema/ubuntu-security-update-limits.v1.json")
        let held = try XCTUnwrap(vectors["trust"] as? Object)
        let shared = try UbuntuSecurityUpdateTrustV1(
            instanceId: XCTUnwrap(held["instanceId"] as? String),
            signingKeyEpoch: UInt64(XCTUnwrap(held["signingKeyEpoch"] as? Int)),
            publicKey: XCTUnwrap(held["publicKey"] as? String),
            deviceId: XCTUnwrap(held["deviceId"] as? String),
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
                let value = try UbuntuSecurityUpdateProtocolV1.authenticate(
                    data, trust: trust, nowMilliseconds: UInt64(now))
                XCTAssertTrue(test["refusal"] is NSNull, name)
                XCTAssertEqual(
                    value.payload,
                    try UbuntuSecurityUpdateProtocolV1.decodePayload(Data(payload.utf8)), name)
                XCTAssertEqual(value.requestDigest, test["requestDigest"] as? String, name)
            } catch {
                XCTAssertEqual(
                    (error as? UbuntuSecurityUpdateRefusalV1)?.code,
                    test["refusal"] as? String, name)
            }
        }
    }

    func testEncodingPreservesRequiredNullsAndRefusesInvalidRecords() throws {
        let valid = try XCTUnwrap(read("vectors/ubuntu-security-update-v1.json")["valid"] as? Object)
        var status = try UbuntuSecurityUpdateProtocolV1.decodeStatus(
            encode(XCTUnwrap(valid["statusStale"])))
        let encodedStatus = try UbuntuSecurityUpdateProtocolV1.encodeStatus(status)
        XCTAssertTrue(String(decoding: encodedStatus, as: UTF8.self).contains(#""rebootRequired":null"#))
        XCTAssertEqual(try UbuntuSecurityUpdateProtocolV1.decodeStatus(encodedStatus), status)
        status.keyEpoch = 1
        XCTAssertThrowsError(try UbuntuSecurityUpdateProtocolV1.encodeStatus(status))

        var result = try UbuntuSecurityUpdateProtocolV1.decodeResult(
            encode(XCTUnwrap(valid["resultRefused"])))
        let encodedResult = try UbuntuSecurityUpdateProtocolV1.encodeResult(result)
        let resultText = String(decoding: encodedResult, as: UTF8.self)
        XCTAssertTrue(resultText.contains(#""rebootRequiredBefore":null"#))
        XCTAssertTrue(resultText.contains(#""observedBefore":null"#))
        XCTAssertEqual(try UbuntuSecurityUpdateProtocolV1.decodeResult(encodedResult), result)
        result.refusalReason = nil
        XCTAssertThrowsError(try UbuntuSecurityUpdateProtocolV1.encodeResult(result))
    }

    func testDeviceKeyDigestCoversTheWholePoint() throws {
        XCTAssertEqual(
            try UbuntuSecurityUpdateProtocolV1.deviceKeySHA256(
                publicKey: "BKiC5p5cb_f0XLj_GhJGjpKJ9vqSwh4BDkGUrMnPw9OcTSRdt47TtO_LJoywqcEtDpquf0fwa5scw4SJLDjQ3wA"
            ),
            "qpHwpy6hfk-OjB42SN5X7W0_uYCF57hOFkc7aaNkxEs")
        XCTAssertThrowsError(try UbuntuSecurityUpdateProtocolV1.deviceKeySHA256(publicKey: "AAAA"))
    }

    func testRefusesBytesThatAreNotUTF8() throws {
        let valid = try XCTUnwrap(read("vectors/ubuntu-security-update-v1.json")["valid"] as? Object)
        var data = try encode(XCTUnwrap(valid["statusComplete"]))
        let versionRange = try XCTUnwrap(data.range(of: Data("1.4.0".utf8)))
        data.replaceSubrange(versionRange, with: Data([0xff]))
        XCTAssertFalse(accepts("statusComplete", data))
    }

    func testPayloadFrameIsBounded() throws {
        let limit = Int(UbuntuSecurityUpdateLimitsV1.payloadBytes)
        let overhead = 8 + UbuntuSecurityUpdateVocabularyV1.signatureDomain.utf8.count
        XCTAssertThrowsError(try UbuntuSecurityUpdateProtocolV1.signedBytes(payload: Data()))
        XCTAssertEqual(
            try UbuntuSecurityUpdateProtocolV1.signedBytes(payload: Data(count: 65536)).count,
            65536 + overhead)
        XCTAssertEqual(
            try UbuntuSecurityUpdateProtocolV1.signedBytes(payload: Data(count: limit)).count,
            limit + overhead)
        XCTAssertThrowsError(
            try UbuntuSecurityUpdateProtocolV1.signedBytes(payload: Data(count: limit + 1)))
    }
}
