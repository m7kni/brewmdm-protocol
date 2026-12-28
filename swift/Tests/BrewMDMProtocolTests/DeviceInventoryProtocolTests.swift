import Foundation
import XCTest

@testable import BrewMDMProtocol

extension DeviceInventoryProtocolTests {
    private func v2Vector() throws -> Data { try vector("device-facts-prefix-observations-v2.json") }
    private func v2Object() throws -> [String: Any] { try JSONSerialization.jsonObject(with: v2Vector()) as! [String: Any] }
    private func v2Bytes(_ object: [String: Any]) throws -> Data { try JSONSerialization.data(withJSONObject: object) }
    func testV2RevisionMatrixAndRequiredNulls() throws {
        let old = try vector("device-facts-extended-v1.json")
        XCTAssertNoThrow(try DeviceFactsProtocolV1.decode(old))
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(old))
        XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(v2Vector()))
        var facts = try DeviceFactsProtocolV2.decode(v2Vector())
        XCTAssertEqual(facts.homebrewPrefixObservations, HomebrewPrefixObservationsV1(optHomebrew: .present, usrLocal: .undetermined))
        XCTAssertEqual(facts.security.daemonPrivacyGrants?.fullDiskAccess, .denied)
        XCTAssertEqual(facts.configurationProfiles?.count, 2)
        let pairs: [HomebrewPrefixObservationsV1?] = [
            nil, HomebrewPrefixObservationsV1(optHomebrew: .absent, usrLocal: .present), HomebrewPrefixObservationsV1(optHomebrew: .present, usrLocal: .present),
        ]
        for pair in pairs {
            facts.homebrewPrefixObservations = pair
            let encoded = try JSONEncoder().encode(facts)
            XCTAssertEqual(try DeviceFactsProtocolV2.decode(encoded), facts)
            let object = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
            if pair == nil { XCTAssertNil(object["homebrewPrefixObservations"]) }
        }
        facts.hashRevision = "brewmdm.device-facts/v1"
        XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(JSONEncoder().encode(facts)))
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
        facts.hashRevision = "brewmdm.device-facts/v2"
        facts.hardware = DeviceHardwareV1(
            modelIdentifier: nil, marketingName: nil, architecture: .arm64, chip: nil, physicalMemoryBytes: nil, storageCapacityBytes: nil, storageFreeBytes: nil, serialNumber: nil)
        facts.runtime = DeviceRuntimeV1(uptimeSeconds: nil, lastBootAt: nil, locale: nil, timeZone: nil)
        facts.security = DeviceSecurityV1(
            systemIntegrityProtectionEnabled: nil, fileVaultEnabled: nil, gatekeeperEnabled: nil, firewallEnabled: nil, secureBoot: nil, xprotectVersion: nil, daemonPrivacyGrants: nil)
        let encoded = try JSONEncoder().encode(facts)
        var object = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
        for (group, except) in [("hardware", "architecture"), ("runtime", ""), ("security", "")] {
            for (key, value) in object[group] as! [String: Any] where key != except { XCTAssertTrue(value is NSNull, "\(group).\(key)") }
        }
        XCTAssertEqual(try DeviceFactsProtocolV2.decode(encoded), facts)
        var hardware = object["hardware"] as! [String: Any]
        hardware.removeValue(forKey: "serialNumber")
        object["hardware"] = hardware
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(v2Bytes(object)))
    }
    func testV2ClosedPairAndRawStrictness() throws {
        let pairs: [Any] = [
            NSNull(), [:] as [String: Any], ["optHomebrew": "present"], ["optHomebrew": NSNull(), "usrLocal": "absent"], ["optHomebrew": "maybe", "usrLocal": "absent"],
            ["optHomebrew": "present", "usrLocal": "absent", "extra": true], [] as [Any], "present",
        ]
        for pair in pairs {
            var object = try v2Object()
            object["homebrewPrefixObservations"] = pair
            XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(v2Bytes(object)))
        }
        let text = String(decoding: try v2Vector(), as: UTF8.self)
        let replacements = [
            (#""hashRevision":"#, #""hashRevision":"brewmdm.device-facts/v1","hashRevision":"#),
            (#""hashRevision":"#, #""hashRev\u0069sion":"brewmdm.device-facts/v2","hashRevision":"#),
            (#""optHomebrew":"#, #""optHomebrew":"absent","optHomebrew":"#),
            (#""usrLocal":"#, #""usrLoc\u0061l":"absent","usrLocal":"#),
            (#""5301""#, #""\ud800""#),
        ]
        for (from, to) in replacements { XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(Data(text.replacingOccurrences(of: from, with: to).utf8))) }
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(Data([0xef, 0xbb, 0xbf]) + v2Vector()))
        var malformed = try v2Vector()
        let range = try XCTUnwrap(malformed.range(of: Data("5301".utf8)))
        malformed.replaceSubrange(range, with: Data([0xff]))
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(malformed))
    }
    func testV2SharedLimits() throws {
        var facts = try DeviceFactsProtocolV2.decode(v2Vector())
        facts.operatingSystem.version = String(repeating: "x", count: Int(DeviceFactsLimitsV1.osVersionUtf8Bytes))
        XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
        facts.operatingSystem.version += "x"
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
        facts = try DeviceFactsProtocolV2.decode(v2Vector())
        facts.hardware.physicalMemoryBytes = DeviceFactsLimitsV1.maximumByteQuantity
        XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
        facts.hardware.physicalMemoryBytes! += 1
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
        facts = try DeviceFactsProtocolV2.decode(v2Vector())
        facts.configurationProfiles![0].identifier = String(repeating: "x", count: Int(DeviceFactsLimitsV1.profileIdentifierUtf8Bytes))
        XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
        facts.configurationProfiles![0].identifier += "x"
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
        facts = try DeviceFactsProtocolV2.decode(v2Vector())
        facts.configurationProfiles = (0..<Int(DeviceFactsLimitsV1.maximumConfigurationProfiles)).map {
            ConfigurationProfileV1(identifier: "app.brewmdm.test", uuid: "profile-\($0)", displayName: nil, organization: nil, installedAt: nil, scope: .device)
        }
        XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
        facts.configurationProfiles!.append(ConfigurationProfileV1(identifier: "app.brewmdm.test", uuid: "overflow", displayName: nil, organization: nil, installedAt: nil, scope: .device))
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(JSONEncoder().encode(facts)))
        let raw = try v2Vector()
        var atLimit = raw + Data(repeating: 0x20, count: Int(DeviceFactsLimitsV1.outerIngressBytes) - raw.count)
        XCTAssertNoThrow(try DeviceFactsProtocolV2.decode(atLimit))
        atLimit.append(0x20)
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(atLimit))
        var object = try v2Object()
        var nested: Any = "present"
        for _ in 0..<Int(DeviceFactsLimitsV1.nestingDepth) { nested = [nested] }
        object["homebrewPrefixObservations"] = ["optHomebrew": nested, "usrLocal": "present"]
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(v2Bytes(object)))
        object["homebrewPrefixObservations"] = ["optHomebrew": Array(repeating: NSNull(), count: Int(DeviceFactsLimitsV1.aggregateJsonNodes)), "usrLocal": "present"]
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(v2Bytes(object)))
    }
}
extension DeviceInventoryProtocolTests {
    private func v3Object(_ path: String) throws -> [String: Any] {
        let url = URL(fileURLWithPath: "../../../\(path)", relativeTo: URL(fileURLWithPath: #filePath).deletingLastPathComponent())
        return try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
    }
    private func v3Cases(_ path: String) throws -> [[String: Any]] {
        let cases = try XCTUnwrap(try v3Object(path)["cases"] as? [[String: Any]])
        XCTAssertFalse(cases.isEmpty)
        return cases
    }
    private func v3Apply(_ testCase: [String: Any]) throws -> Data {
        let base = try XCTUnwrap(testCase["base"] as? String)
        var record = try v3Object("vectors/valid/device-facts-\(base)-v3.json")
        for change in try XCTUnwrap(testCase["changes"] as? [[String: Any]]) {
            let path = try XCTUnwrap(change["path"] as? [String])
            XCTAssertTrue(path.count == 1 || path.count == 2)
            let key = try XCTUnwrap(path.last)
            var target = try path.count == 2 ? XCTUnwrap(record[path[0]] as? [String: Any]) : record
            if change["remove"] != nil {
                XCTAssertNotNil(target[key])
                target.removeValue(forKey: key)
            } else {
                target[key] = try XCTUnwrap(change["value"])
            }
            if path.count == 2 { record[path[0]] = target } else { record = target }
        }
        return try JSONSerialization.data(withJSONObject: record)
    }
    func testV3CanonicalRecords() throws {
        let records = try XCTUnwrap(try v3Object("vectors/valid/device-facts-cases-v3.json")["records"] as? [[String: Any]])
        XCTAssertEqual(records.count, DeviceFactsPlatformV3.allCases.count)
        for record in records {
            let file = try XCTUnwrap(record["file"] as? String)
            let facts = try DeviceFactsProtocolV3.decode(vector(file))
            XCTAssertEqual(facts.platform.rawValue, record["id"] as? String)
            let encoded = try JSONEncoder().encode(facts)
            XCTAssertEqual(try DeviceFactsProtocolV3.decode(encoded), facts)
            let canonical = try v3CanonicalBytes(encoded)
            XCTAssertEqual(String(decoding: canonical, as: UTF8.self), record["canonical"] as? String)
            XCTAssertEqual(v3Digest(canonical), try XCTUnwrap(record["sha256Hex"] as? String))
        }
    }
    private func v3CanonicalBytes(_ encoded: Data) throws -> Data {
        let object = try JSONSerialization.jsonObject(with: encoded)
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }
    private func v3Digest(_ canonical: Data) -> String {
        BrewMDMCryptoSHA256.hash(data: canonical).map { String(format: "%02x", $0) }.joined()
    }
    func testLegacyDeviceFactsCanonicalDigests() throws {
        let records = try XCTUnwrap(try v3Object("vectors/valid/device-facts-cases-v3.json")["legacyRecords"] as? [[String: Any]])
        XCTAssertEqual(records.count, 3)
        for record in records {
            let file = try XCTUnwrap(record["file"] as? String)
            let raw = try vector(file)
            let encoded: Data
            switch record["revision"] as? Int {
            case 1: encoded = try JSONEncoder().encode(DeviceFactsProtocolV1.decode(raw))
            case 2: encoded = try JSONEncoder().encode(DeviceFactsProtocolV2.decode(raw))
            default: return XCTFail("unexpected legacy revision for \(file)")
            }
            XCTAssertEqual(v3Digest(try v3CanonicalBytes(encoded)), try XCTUnwrap(record["sha256Hex"] as? String), file)
        }
    }
    func testV3ValidCases() throws {
        for testCase in try v3Cases("vectors/valid/device-facts-cases-v3.json") {
            let id = testCase["id"] as? String ?? ""
            let facts = try? DeviceFactsProtocolV3.decode(v3Apply(testCase))
            XCTAssertNotNil(facts, id)
            XCTAssertEqual(facts?.platform.rawValue, testCase["base"] as? String, id)
            if let facts { XCTAssertEqual(try DeviceFactsProtocolV3.decode(JSONEncoder().encode(facts)), facts, id) }
        }
    }
    func testV3InvalidCases() throws {
        for testCase in try v3Cases("vectors/invalid/device-facts-v3.json") {
            let bytes = try v3Apply(testCase)
            XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(bytes), testCase["id"] as? String ?? "")
        }
    }
    func testV3RevisionMatrixAndUnion() throws {
        for name in ["device-facts-macos-v3.json", "device-facts-linux-v3.json"] {
            XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(vector(name)))
            XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(vector(name)))
        }
        for name in ["device-facts-v1.json", "device-facts-extended-v1.json", "device-facts-prefix-observations-v2.json"] {
            XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(vector(name)))
        }
        guard case .linux(var linux) = try DeviceFactsProtocolV3.decode(vector("device-facts-linux-v3.json")) else {
            return XCTFail("the Linux record selected another branch")
        }
        linux.platform = .macos
        XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(JSONEncoder().encode(linux)))
    }
    func testV3RawStrictness() throws {
        let raw = try vector("device-facts-linux-v3.json")
        let text = String(decoding: raw, as: UTF8.self)
        let replacements = [
            (#""platform":"#, #""platform":"macos","platform":"#),
            (#""platform":"#, #""pl\u0061tform":"macos","platform":"#),
            (#""platform":"#, #""Platform":"#),
            (#""selinux":"#, #""selinux":"enforcing","selinux":"#),
            (#""selinux":"#, #""SELinux":"#),
            (#""en_GB""#, #""\ud800""#),
        ]
        for (from, to) in replacements {
            let changed = text.replacingOccurrences(of: from, with: to)
            XCTAssertNotEqual(changed, text)
            XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(Data(changed.utf8)), to)
        }
        let locale = try XCTUnwrap(raw.range(of: Data(#""en_GB""#.utf8)))
        var invalidUtf8 = raw
        invalidUtf8[locale.lowerBound + 1] = 0xff
        XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(invalidUtf8))
        XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(Data([0xef, 0xbb, 0xbf]) + raw))
        XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(raw + Data("{}".utf8)))
        XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(Data("null".utf8)))
        var atLimit = raw + Data(repeating: 0x20, count: Int(DeviceFactsLimitsV1.outerIngressBytes) - raw.count)
        XCTAssertNoThrow(try DeviceFactsProtocolV3.decode(atLimit))
        atLimit.append(0x20)
        XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(atLimit))
    }
    func testV3LimitsMatchAuthoritativeSource() throws {
        let source = try v3Object("schema/device-facts-v3-limits.v1.json")
        for (limit, member) in [("distributionIdUtf8Bytes", "distributionId"), ("kernelReleaseUtf8Bytes", "kernelRelease")] {
            let bound = try XCTUnwrap(source[limit] as? NSNumber).intValue
            for (length, accepted) in [(bound, true), (bound + 1, false)] {
                var record = try v3Object("vectors/valid/device-facts-linux-v3.json")
                var operatingSystem = try XCTUnwrap(record["operatingSystem"] as? [String: Any])
                operatingSystem[member] =
                    member == "kernelRelease"
                    ? String(repeating: "é", count: length / 2) + String(repeating: "a", count: length % 2)
                    : String(repeating: "a", count: length)
                record["operatingSystem"] = operatingSystem
                let bytes = try JSONSerialization.data(withJSONObject: record)
                XCTAssertEqual((try? DeviceFactsProtocolV3.decode(bytes)) != nil, accepted, "\(member) at \(length)")
            }
        }
    }
}
extension DeviceInventoryProtocolTests {
    func testV4CanonicalAndClosed() throws {
        let corpus = try v3Object("vectors/device-facts-v4-cases.json")
        let cases = try XCTUnwrap(corpus["cases"] as? [[String: Any]])
        XCTAssertFalse(cases.isEmpty)
        for testCase in cases {
            let id = try XCTUnwrap(testCase["id"] as? String)
            var object = try v3Object("vectors/valid/device-facts-macos-v4.json")
            let changes = try XCTUnwrap(testCase["changes"] as? [[String: Any]])
            for change in changes {
                let path = try XCTUnwrap(change["path"] as? [String])
                XCTAssertTrue(path.count == 1 || path.count == 2)
                let key = try XCTUnwrap(path.last)
                var target = try path.count == 2 ? XCTUnwrap(object[path[0]] as? [String: Any]) : object
                if change["remove"] as? Bool == true {
                    XCTAssertNotNil(target.removeValue(forKey: key), id)
                } else {
                    target[key] = try XCTUnwrap(change["value"])
                }
                if path.count == 2 { object[path[0]] = target } else { object = target }
            }
            let input = try JSONSerialization.data(withJSONObject: object)
            if try XCTUnwrap(testCase["accept"] as? Bool) {
                let facts = try DeviceFactsProtocolV4.decode(input)
                let encoded = try DeviceFactsProtocolV4.encode(facts)
                let canonical = try v3CanonicalBytes(encoded)
                XCTAssertEqual(canonical, try v3CanonicalBytes(input), id)
                XCTAssertEqual(try DeviceFactsProtocolV4.decode(encoded), facts, id)
                if changes.isEmpty {
                    XCTAssertEqual(v3Digest(canonical), try XCTUnwrap(corpus["canonicalSha256"] as? String))
                    XCTAssertEqual(v3Digest(canonical + Data([0x0a])), try XCTUnwrap(corpus["canonicalLfSha256"] as? String))
                }
            } else {
                XCTAssertThrowsError(try DeviceFactsProtocolV4.decode(input), id)
            }
        }
    }

    func testV4OriginalBytesAndRevisionIsolation() throws {
        let raw = try vector("device-facts-macos-v4.json")
        XCTAssertNoThrow(try DeviceFactsProtocolV4.decode(raw))
        let text = String(decoding: raw, as: UTF8.self)
        let corpus = try v3Object("vectors/device-facts-v4-cases.json")
        let cases = try XCTUnwrap(corpus["rawCases"] as? [[String: String]])
        XCTAssertFalse(cases.isEmpty)
        for edit in cases {
            let find = try XCTUnwrap(edit["find"])
            let replacement = try XCTUnwrap(edit["replace"])
            let range = try XCTUnwrap(text.range(of: find))
            let changed = text.replacingCharacters(in: range, with: replacement)
            XCTAssertNotEqual(changed, text)
            XCTAssertThrowsError(try DeviceFactsProtocolV4.decode(Data(changed.utf8)), edit["id"] ?? "")
        }
        XCTAssertThrowsError(try DeviceFactsProtocolV4.decode(Data([0xef, 0xbb, 0xbf]) + raw))
        XCTAssertThrowsError(try DeviceFactsProtocolV4.decode(raw + Data("{}".utf8)))
        var malformed = raw
        let model = try XCTUnwrap(raw.range(of: Data("VirtualMac2,1".utf8)))
        malformed[model.lowerBound] = 0xff
        XCTAssertThrowsError(try DeviceFactsProtocolV4.decode(malformed))
        XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(raw))
        XCTAssertThrowsError(try DeviceFactsProtocolV2.decode(raw))
        XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(raw))
        let wrongRevision = text.replacingOccurrences(of: "brewmdm.device-facts/v4", with: "brewmdm.device-facts/v3")
        XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(Data(wrongRevision.utf8)))
        for name in ["device-facts-v1.json", "device-facts-extended-v1.json", "device-facts-prefix-observations-v2.json", "device-facts-macos-v3.json", "device-facts-linux-v3.json"] {
            let old = try vector(name)
            XCTAssertThrowsError(try DeviceFactsProtocolV4.decode(old), name)
            if name.hasSuffix("-v3.json") { XCTAssertNoThrow(try DeviceFactsProtocolV3.decode(old), name) }
        }
    }

    func testV4AppliesAuthoritativeLimits() throws {
        let source = try v3Object("schema/device-facts-v4-limits.v1.json")
        let bound = try XCTUnwrap(source["commandLineToolsVersionUtf8Bytes"] as? Int)
        XCTAssertGreaterThan(bound, 0)
        let raw = try vector("device-facts-macos-v4.json")
        let text = String(decoding: raw, as: UTF8.self)
        for length in [bound, bound + 1] {
            let version = String(repeating: "9", count: length)
            let candidate = text.replacingOccurrences(of: "27.0.0.0.1.1000000000", with: version)
            XCTAssertNotEqual(candidate, text)
            let data = Data(candidate.utf8)
            if length == bound {
                XCTAssertEqual(try DeviceFactsProtocolV4.decode(data).commandLineTools.version, version)
            } else {
                XCTAssertThrowsError(try DeviceFactsProtocolV4.decode(data))
            }
        }
        let atLimit = raw + Data(repeating: 0x20, count: Int(DeviceFactsLimitsV1.outerIngressBytes) - raw.count)
        XCTAssertNoThrow(try DeviceFactsProtocolV4.decode(atLimit))
        XCTAssertThrowsError(try DeviceFactsProtocolV4.decode(atLimit + Data([0x20])))
        var invalid = try DeviceFactsProtocolV4.decode(raw)
        invalid.commandLineTools.path = nil
        XCTAssertThrowsError(try DeviceFactsProtocolV4.encode(invalid))
    }
}
extension DeviceInventoryProtocolTests {
    private typealias V5Limits = DeviceFactsLimitsV5

    func testV5SharedWireCases() throws {
        for testCase in try v3Cases("vectors/device-facts-v5-cases.json") {
            let id = try XCTUnwrap(testCase["id"] as? String)
            let input = Data(try XCTUnwrap(testCase["raw"] as? String).utf8)
            if try XCTUnwrap(testCase["accept"] as? Bool) {
                let facts = try DeviceFactsProtocolV5.decode(input)
                let encoded = try DeviceFactsProtocolV5.encode(facts)
                XCTAssertEqual(try DeviceFactsProtocolV5.decode(encoded), facts, id)
                XCTAssertEqual(try JSONSerialization.jsonObject(with: encoded) as? NSDictionary, try JSONSerialization.jsonObject(with: input) as? NSDictionary, id)
            } else {
                XCTAssertThrowsError(try DeviceFactsProtocolV5.decode(input), id)
            }
        }
    }

    func testV5StrictWireAndRevisionIsolation() throws {
        let raw = try vector("device-facts-linux-v5.json")
        XCTAssertThrowsError(try DeviceFactsProtocolV3.decode(raw))
        XCTAssertThrowsError(try DeviceFactsProtocolV4.decode(raw))
        XCTAssertThrowsError(try DeviceFactsProtocolV5.decode(vector("device-facts-linux-v3.json")))
        XCTAssertThrowsError(try DeviceFactsProtocolV5.decode(vector("device-facts-macos-v4.json")))
        let text = String(decoding: raw, as: UTF8.self)
        for (from, to) in [
            (#""candidate":"#, #""cand\u0069date":"2","candidate":"#),
            (#""serialNumber":"#, #""SerialNumber":"#),
            (#""en_GB""#, #""\ud800""#),
            (#""eligible""#, #""eligible\n""#),
        ] {
            let changed = text.replacingOccurrences(of: from, with: to)
            XCTAssertNotEqual(changed, text)
            XCTAssertThrowsError(try DeviceFactsProtocolV5.decode(Data(changed.utf8)), to)
        }
        var malformed = raw
        let package = try XCTUnwrap(raw.range(of: Data(#""jq""#.utf8)))
        malformed[package.lowerBound + 1] = 0xff
        XCTAssertThrowsError(try DeviceFactsProtocolV5.decode(malformed))
        XCTAssertThrowsError(try DeviceFactsProtocolV5.decode(Data([0xef, 0xbb, 0xbf]) + raw))
        XCTAssertThrowsError(try DeviceFactsProtocolV5.decode(raw + Data("{}".utf8)))

        var object = try v3Object("vectors/valid/device-facts-linux-v5.json")
        for key in ["observedAt", "indexExpiresAt", "updates"] {
            object["ubuntuSecurityUpdates"] = ["state": "stale", key: NSNull()] as [String: Any]
            XCTAssertThrowsError(try DeviceFactsProtocolV5.decode(JSONSerialization.data(withJSONObject: object)), key)
        }
        var value = try DeviceFactsProtocolV5.decode(raw)
        value.hardware.serialNumber = "unexpected"
        XCTAssertThrowsError(try DeviceFactsProtocolV5.encode(value))
        value.hardware.serialNumber = nil
        value.ubuntuSecurityUpdates = UbuntuSecurityUpdatesV5(state: "unavailable", updates: [])
        XCTAssertThrowsError(try DeviceFactsProtocolV5.encode(value))
    }

    func testV5UTCAndFreshnessBoundaries() throws {
        var facts = try DeviceFactsProtocolV5.decode(vector("device-facts-linux-v5.json"))
        facts.runtime.lastBootAt = nil
        let formatter = ISO8601DateFormatter()
        let instant = try XCTUnwrap(formatter.date(from: facts.collectedAt))
        let age = TimeInterval(V5Limits.maximumAssessmentAgeSeconds)
        let lifetime = TimeInterval(V5Limits.maximumIndexLifetimeSeconds)
        let observed = instant.addingTimeInterval(-age)
        facts.ubuntuSecurityUpdates.observedAt = formatter.string(from: observed)
        facts.ubuntuSecurityUpdates.indexExpiresAt = formatter.string(from: observed.addingTimeInterval(lifetime))
        XCTAssertNoThrow(try DeviceFactsProtocolV5.encode(facts))
        facts.ubuntuSecurityUpdates.indexExpiresAt = formatter.string(from: observed.addingTimeInterval(lifetime + 1))
        XCTAssertThrowsError(try DeviceFactsProtocolV5.encode(facts))
        facts.ubuntuSecurityUpdates.indexExpiresAt = formatter.string(from: instant.addingTimeInterval(1))
        facts.ubuntuSecurityUpdates.observedAt = formatter.string(from: observed.addingTimeInterval(-1))
        XCTAssertThrowsError(try DeviceFactsProtocolV5.encode(facts))
        facts.ubuntuSecurityUpdates.observedAt = facts.collectedAt
        XCTAssertNoThrow(try DeviceFactsProtocolV5.encode(facts))
        facts.ubuntuSecurityUpdates = UbuntuSecurityUpdatesV5(state: "stale")
        for time in ["0000-01-01T00:00:00Z", "2026-02-29T00:00:00Z", "2026-11-30T12:00:00.0Z", "2026-11-30T12:00:00+00:00"] {
            facts.collectedAt = time
            XCTAssertThrowsError(try DeviceFactsProtocolV5.encode(facts), time)
        }
    }

    func testV5PackageIdentityAndByteBounds() throws {
        var facts = try DeviceFactsProtocolV5.decode(vector("device-facts-linux-v5.json"))
        let row = try XCTUnwrap(facts.ubuntuSecurityUpdates.updates?.first)
        var foreign = row
        foreign.architecture = "all"
        foreign.eligibility = "blocked"
        facts.ubuntuSecurityUpdates.updates = [row, foreign]
        XCTAssertNoThrow(try DeviceFactsProtocolV5.encode(facts))
        for invalid in [row.architecture, "ARM64", "arm64\n"] {
            foreign.architecture = invalid
            facts.ubuntuSecurityUpdates.updates = [row, foreign]
            XCTAssertThrowsError(try DeviceFactsProtocolV5.encode(facts), invalid)
        }
        let fields: [(WritableKeyPath<UbuntuPackageUpdateV5, String>, UInt64)] = [
            (\.name, V5Limits.packageNameUtf8Bytes), (\.architecture, V5Limits.packageArchitectureUtf8Bytes),
            (\.installed, V5Limits.packageVersionUtf8Bytes), (\.candidate, V5Limits.packageVersionUtf8Bytes),
        ]
        for (key, limit) in fields {
            var changed = row
            changed[keyPath: key] = String(repeating: "a", count: Int(limit))
            facts.ubuntuSecurityUpdates.updates = [changed]
            XCTAssertNoThrow(try DeviceFactsProtocolV5.encode(facts))
            changed[keyPath: key].append("a")
            facts.ubuntuSecurityUpdates.updates = [changed]
            XCTAssertThrowsError(try DeviceFactsProtocolV5.encode(facts))
        }
    }

    func testV5AuthoritativeLimitsAndCapacity() throws {
        let source = try v3Object("schema/device-facts-v5-limits.v1.json")
        let generated = [
            "outerIngressBytes": V5Limits.outerIngressBytes, "nestingDepth": V5Limits.nestingDepth, "aggregateJsonNodes": V5Limits.aggregateJsonNodes,
            "maximumUpdates": V5Limits.maximumUpdates, "packageNameUtf8Bytes": V5Limits.packageNameUtf8Bytes, "packageArchitectureUtf8Bytes": V5Limits.packageArchitectureUtf8Bytes,
            "packageVersionUtf8Bytes": V5Limits.packageVersionUtf8Bytes, "maximumAssessmentAgeSeconds": V5Limits.maximumAssessmentAgeSeconds,
            "maximumIndexLifetimeSeconds": V5Limits.maximumIndexLifetimeSeconds,
        ]
        XCTAssertEqual(generated, try source.mapValues { try XCTUnwrap($0 as? NSNumber).uint64Value })
        let raw = try vector("device-facts-linux-v5.json")
        let atLimit = raw + Data(repeating: 0x20, count: Int(V5Limits.outerIngressBytes) - raw.count)
        XCTAssertNoThrow(try DeviceFactsProtocolV5.decode(atLimit))
        XCTAssertThrowsError(try DeviceFactsProtocolV5.decode(atLimit + Data([0x20])))
        var facts = try DeviceFactsProtocolV5.decode(raw)
        let template = try XCTUnwrap(facts.ubuntuSecurityUpdates.updates?.first)
        facts.ubuntuSecurityUpdates.updates = (0..<Int(V5Limits.maximumUpdates)).map { number in
            var row = template
            row.name = "package-\(number)"
            return row
        }
        XCTAssertNoThrow(try DeviceFactsProtocolV5.encode(facts))
        facts.ubuntuSecurityUpdates.updates?.append(template)
        XCTAssertThrowsError(try DeviceFactsProtocolV5.encode(facts))
    }
}
final class DeviceInventoryProtocolTests: XCTestCase {
    func testFutureSkewBoundMatchesAuthoritativeLimits() throws {
        let url = URL(fileURLWithPath: "../../../schema/device-facts-limits.v1.json", relativeTo: URL(fileURLWithPath: #filePath).deletingLastPathComponent())
        let source = try XCTUnwrap(try JSONSerialization.jsonObject(with: Data(contentsOf: url)) as? [String: Any])
        let want = try XCTUnwrap(source["maximumFutureSkewSeconds"] as? NSNumber)
        XCTAssertEqual(DeviceFactsLimitsV1.maximumFutureSkewSeconds, want.uint64Value)
    }
    private func vector(_ name: String) throws -> Data {
        try Data(contentsOf: URL(fileURLWithPath: "../../../vectors/valid/\(name)", relativeTo: URL(fileURLWithPath: #filePath).deletingLastPathComponent()))
    }
    func testFrozenVectors() throws {
        XCTAssertNoThrow(try DeviceFactsProtocolV1.decode(vector("device-facts-v1.json")))
        XCTAssertNoThrow(try CustomAttributesProtocolV1.decodeDefinitions(vector("custom-attribute-definitions-v1.json")))
        XCTAssertNoThrow(try CustomAttributesProtocolV1.decodeValues(vector("custom-attribute-values-v1.json")))
        XCTAssertNoThrow(try HomebrewDependencyEdgesProtocolV1.decode(vector("homebrew-dependency-edges-v1.json")))
    }
    func testDeviceFactsOptionalMembers() throws {
        let legacy = try DeviceFactsProtocolV1.decode(vector("device-facts-v1.json"))
        XCTAssertNil(legacy.configurationProfiles)
        XCTAssertNil(legacy.security.daemonPrivacyGrants)
        let extended = try DeviceFactsProtocolV1.decode(vector("device-facts-extended-v1.json"))
        XCTAssertEqual(extended.configurationProfiles?.count, 2)
        XCTAssertEqual(extended.security.daemonPrivacyGrants?.fullDiskAccess, .denied)
        XCTAssertEqual(extended.security.daemonPrivacyGrants?.appManagement, .undetermined)
        let reencoded = String(decoding: try JSONEncoder().encode(legacy), as: UTF8.self)
        XCTAssertFalse(reencoded.contains("configurationProfiles"))
        XCTAssertFalse(reencoded.contains("daemonPrivacyGrants"))
        func mutated(_ edit: (inout [String: Any]) -> Void) throws -> Data {
            var v = try JSONSerialization.jsonObject(with: vector("device-facts-extended-v1.json")) as! [String: Any]
            edit(&v)
            return try JSONSerialization.data(withJSONObject: v)
        }
        XCTAssertThrowsError(try DeviceFactsProtocolV1.decode(mutated { $0["configurationProfiles"] = NSNull() }))
        XCTAssertThrowsError(
            try DeviceFactsProtocolV1.decode(
                mutated {
                    var s = $0["security"] as! [String: Any]
                    s["daemonPrivacyGrants"] = NSNull()
                    $0["security"] = s
                }))
        XCTAssertThrowsError(
            try DeviceFactsProtocolV1.decode(
                mutated {
                    var s = $0["security"] as! [String: Any]
                    s["daemonPrivacyGrants"] = ["fullDiskAccess": "maybe", "appManagement": "granted"]
                    $0["security"] = s
                }))
        XCTAssertThrowsError(
            try DeviceFactsProtocolV1.decode(
                mutated {
                    var p = $0["configurationProfiles"] as! [[String: Any]]
                    p[1]["scope"] = "device"
                    p[1]["uuid"] = p[0]["uuid"]
                    $0["configurationProfiles"] = p
                }))
        XCTAssertThrowsError(
            try DeviceFactsProtocolV1.decode(
                mutated {
                    var p = $0["configurationProfiles"] as! [[String: Any]]
                    p[0]["installedAt"] = "2026-09-07T00:00:00Z"
                    $0["configurationProfiles"] = p
                }))
        XCTAssertEqual(try DeviceFactsProtocolV1.decode(mutated { $0["configurationProfiles"] = [] }).configurationProfiles?.count, 0)
    }
    func testRequiresExplicitCustomAttributeValue() throws {
        let raw = Data(
            #"{"hashRevision":"brewmdm.custom-attribute-values/v1","collectedAt":"2026-08-11T12:01:00Z","values":[{"definitionId":"018f3f66-2bd9-7b70-8000-000000000001","valueType":"string"}]}"#
                .utf8)
        XCTAssertThrowsError(try CustomAttributesProtocolV1.decodeValues(raw))
    }
    func testNullableMembersEncodeAsExplicitNull() throws {
        let extended = try DeviceFactsProtocolV1.decode(vector("device-facts-extended-v1.json"))
        var facts = extended
        facts.hardware = DeviceHardwareV1(
            modelIdentifier: nil, marketingName: nil, architecture: extended.hardware.architecture, chip: nil, physicalMemoryBytes: nil, storageCapacityBytes: nil, storageFreeBytes: nil,
            serialNumber: nil)
        facts.runtime = DeviceRuntimeV1(uptimeSeconds: nil, lastBootAt: nil, locale: nil, timeZone: nil)
        facts.security = DeviceSecurityV1(
            systemIntegrityProtectionEnabled: nil, fileVaultEnabled: nil, gatekeeperEnabled: nil, firewallEnabled: nil, secureBoot: nil, xprotectVersion: nil, daemonPrivacyGrants: nil)
        facts.configurationProfiles = [
            ConfigurationProfileV1(identifier: "app.brewmdm.enrollment", uuid: "4F4A9A8C-7FBB-4856-8E82-49DF9AB56FEC", displayName: nil, organization: nil, installedAt: nil, scope: .device)
        ]
        let encoded = try JSONEncoder().encode(facts)
        let object = try JSONSerialization.jsonObject(with: encoded) as! [String: Any]
        // The strict decoder requires every one of these keys to be present, so a
        // synthesised encoder that drops the nil members produces a payload the control
        // plane rejects. Assert the keys, not just that decoding happened to work.
        for key in ["modelIdentifier", "marketingName", "chip", "physicalMemoryBytes", "storageCapacityBytes", "storageFreeBytes", "serialNumber"] {
            XCTAssertTrue((object["hardware"] as! [String: Any])[key] is NSNull, "hardware.\(key)")
        }
        for key in ["uptimeSeconds", "lastBootAt", "locale", "timeZone"] { XCTAssertTrue((object["runtime"] as! [String: Any])[key] is NSNull, "runtime.\(key)") }
        for key in ["systemIntegrityProtectionEnabled", "fileVaultEnabled", "gatekeeperEnabled", "firewallEnabled", "secureBoot", "xprotectVersion"] {
            XCTAssertTrue((object["security"] as! [String: Any])[key] is NSNull, "security.\(key)")
        }
        XCTAssertNil((object["security"] as! [String: Any])["daemonPrivacyGrants"])
        for key in ["displayName", "organization", "installedAt"] { XCTAssertTrue(((object["configurationProfiles"] as! [[String: Any]])[0])[key] is NSNull, "configurationProfiles.\(key)") }
        XCTAssertEqual(try DeviceFactsProtocolV1.decode(encoded), facts)
        var without = facts
        without.configurationProfiles = nil
        XCTAssertFalse(String(decoding: try JSONEncoder().encode(without), as: UTF8.self).contains("configurationProfiles"))
        var empty = facts
        empty.configurationProfiles = []
        XCTAssertEqual(try DeviceFactsProtocolV1.decode(try JSONEncoder().encode(empty)).configurationProfiles?.count, 0)
    }
}
