import Foundation
import XCTest

@testable import BrewMDMProtocol

final class DefinitionFilesProtocolTests: XCTestCase {
    private typealias Object = [String: Any]
    private typealias AuthLimits = DeviceAuthenticationV2Limits
    private typealias Limits = DefinitionFilesLimitsV1
    private enum FixtureError: Error { case invalidHex, invalidPath, invalidPadding }

    private enum Record: String, CaseIterable {
        case definitionFileReceipt, definitionFileScopePage

        var other: Self {
            self == .definitionFileReceipt ? .definitionFileScopePage : .definitionFileReceipt
        }

        var maximumBytes: Int {
            switch self {
            case .definitionFileReceipt: return Int(AuthLimits.authenticationIngressBytes)
            case .definitionFileScopePage: return Int(Limits.scopePageBytes)
            }
        }

        func decode(_ bytes: Data) throws -> any Encodable {
            switch self {
            case .definitionFileReceipt: return try DefinitionFilesProtocolV1.decodeReceipt(bytes)
            case .definitionFileScopePage: return try DefinitionFilesProtocolV1.decodeScopePage(bytes)
            }
        }
    }

    private func corpus() throws -> Object {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
        let data = try Data(contentsOf: root.appendingPathComponent("vectors/definition-files-v1.json"))
        return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? Object)
    }

    private func seed(_ record: Record, in corpus: Object) throws -> Object {
        let valid = try XCTUnwrap(corpus["valid"] as? Object)
        return try XCTUnwrap(valid[record.rawValue] as? Object)
    }

    private func record(of entry: Object) throws -> Record {
        try XCTUnwrap(Record(rawValue: XCTUnwrap(entry["record"] as? String)))
    }

    private func encode(_ object: Object) throws -> Data {
        try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys, .withoutEscapingSlashes])
    }

    private func assertDecodes(_ record: Record, _ bytes: Data, as expected: Object, _ message: String = "") throws {
        let encoded = try JSONEncoder().encode(record.decode(bytes))
        let actual = try XCTUnwrap(JSONSerialization.jsonObject(with: encoded) as? Object)
        XCTAssertEqual(try encode(actual), try encode(expected), message)
        XCTAssertThrowsError(try record.other.decode(bytes), message)
    }

    /// A string step names a member and a number step names a list position.
    private func changed(_ value: Any, at path: ArraySlice<Any>, to replacement: Any?) throws -> Any {
        guard let step = path.first else {
            guard let replacement else { throw FixtureError.invalidPath }
            return replacement
        }
        let rest = path.dropFirst()
        if let key = step as? String, var object = value as? Object {
            if rest.isEmpty {
                if replacement == nil, object[key] == nil { throw FixtureError.invalidPath }
                object[key] = replacement
            } else {
                object[key] = try changed(XCTUnwrap(object[key]), at: rest, to: replacement)
            }
            return object
        }
        if let index = step as? Int, var list = value as? [Any], list.indices.contains(index) {
            list[index] = try changed(list[index], at: rest, to: replacement)
            return list
        }
        throw FixtureError.invalidPath
    }

    private func mutated(_ record: Record, in corpus: Object, at path: [Any], to replacement: Any?) throws -> Object {
        let original = try seed(record, in: corpus)
        let result = try XCTUnwrap(changed(original, at: path[...], to: replacement) as? Object)
        XCTAssertNotEqual(try encode(result), try encode(original), "\(path)")
        return result
    }

    func testSharedRecordsDecodeExactlyAndOnlyAsThemselves() throws {
        let corpus = try corpus()
        for record in Record.allCases {
            let seed = try seed(record, in: corpus)
            try assertDecodes(record, encode(seed), as: seed, record.rawValue)
        }
        for entry in try XCTUnwrap(corpus["validMembers"] as? [Object]) {
            let id = try XCTUnwrap(entry["id"] as? String)
            let record = try record(of: entry)
            let path = try XCTUnwrap(entry["path"] as? [Any])
            let value = try mutated(record, in: corpus, at: path, to: entry["value"])
            try assertDecodes(record, encode(value), as: value, id)
        }
    }

    func testSharedMemberAndSemanticMutationsAreRefused() throws {
        let corpus = try corpus()
        for group in ["invalidMembers", "invalidSemantics"] {
            for entry in try XCTUnwrap(corpus[group] as? [Object]) {
                let id = try XCTUnwrap(entry["id"] as? String)
                let record = try record(of: entry)
                let path = try XCTUnwrap(entry["path"] as? [Any])
                let bytes = try encode(mutated(record, in: corpus, at: path, to: entry["value"]))
                XCTAssertThrowsError(try record.decode(bytes), id)
            }
        }
    }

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
            let record = try record(of: entry)
            let seed = try seed(record, in: corpus)
            let original = try encode(seed)
            var bytes = original
            if let find = entry["find"] as? String {
                let needle = Data(find.utf8)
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
                try assertDecodes(record, bytes, as: seed, id)
            } else {
                XCTAssertThrowsError(try record.decode(bytes), id)
            }
        }
    }

    private func identifier(_ prefix: Int, _ index: Int) -> String {
        let digits = String(index)
        return "\(prefix)0000000-0000-4000-8000-" + String(repeating: "0", count: 12 - digits.count) + digits
    }

    private func scopes(_ count: Int, root: String = "/Definitions/", paths: [String] = ["a.sh"], issuedAt: UInt64 = 0)
        -> [Object]
    {
        (0..<count).map { index in
            [
                "scopeId": identifier(1, index), "itemId": identifier(2, index), "attemptId": identifier(3, index),
                "kind": definitionFilesScopeKindV1, "root": root, "paths": paths, "issuedAt": issuedAt,
            ]
        }
    }

    private func paths(_ count: Int, length: Int = 4) -> [String] {
        (0..<count).map { index in "\(100 + index)" + String(repeating: "a", count: length - 3) }
    }

    private func files(_ paths: [String], size: UInt64 = 0) -> [Object] {
        paths.map { ["path": $0, "size": size, "sha256": String(repeating: "a", count: 64)] }
    }

    func testEveryValueAndListIsAcceptedAtItsBoundAndRefusedPastIt() throws {
        let corpus = try corpus()
        let seconds = UInt64(AuthLimits.maximumUnixSeconds)
        let fileCount = Int(Limits.filesPerScope)
        let scopeCount = Int(Limits.scopesPerPage)
        let pathLength = Int(Limits.pathAsciiBytes)
        let rootLength = Int(Limits.rootAsciiBytes)
        // "." sorts before "f", so the longer first path stays in order.
        let longPath = "." + String(repeating: "a", count: pathLength - 1)
        let longRoot = "/" + String(repeating: "a", count: rootLength - 2)
        let cases: [(record: Record, path: [Any], atLimit: Any, over: Any)] = [
            (.definitionFileReceipt, ["files"], files(paths(fileCount)), files(paths(fileCount + 1))),
            (.definitionFileScopePage, ["scopes", 0, "paths"], paths(fileCount), paths(fileCount + 1)),
            (.definitionFileScopePage, ["scopes"], scopes(scopeCount), scopes(scopeCount + 1)),
            (.definitionFileReceipt, ["files", 0, "path"], longPath, longPath + "a"),
            (.definitionFileScopePage, ["scopes", 0, "paths", 0], longPath, longPath + "a"),
            (.definitionFileScopePage, ["scopes", 0, "root"], longRoot + "/", longRoot + "a/"),
            (.definitionFileReceipt, ["files", 0, "size"], Limits.fileSizeBytes, Limits.fileSizeBytes + 1),
            (.definitionFileReceipt, ["observedAt"], seconds, seconds + 1),
            (.definitionFileScopePage, ["scopes", 0, "issuedAt"], seconds, seconds + 1),
        ]
        for entry in cases {
            let accepted = try mutated(entry.record, in: corpus, at: entry.path, to: entry.atLimit)
            try assertDecodes(entry.record, encode(accepted), as: accepted, "\(entry.path)")
            let refused = try encode(mutated(entry.record, in: corpus, at: entry.path, to: entry.over))
            XCTAssertThrowsError(try entry.record.decode(refused), "\(entry.path)")
        }
    }

    // Otherwise a server could issue a scope that no reader can answer.
    func testLargestRecordsFitTheirByteBoundsAndWhitespaceCounts() throws {
        let corpus = try corpus()
        let seconds = UInt64(AuthLimits.maximumUnixSeconds)
        let longest = paths(Int(Limits.filesPerScope), length: Int(Limits.pathAsciiBytes))
        let root = "/" + String(repeating: "a", count: Int(Limits.rootAsciiBytes) - 2) + "/"
        for record in Record.allCases {
            let seed = try seed(record, in: corpus)
            var largest = seed
            switch record {
            case .definitionFileReceipt:
                largest["observedAt"] = seconds
                largest["files"] = files(longest, size: Limits.fileSizeBytes)
            case .definitionFileScopePage:
                let count = Int(Limits.scopesPerPage)
                largest["scopes"] = scopes(count, root: root, paths: longest, issuedAt: seconds)
                largest["nextAfter"] = identifier(2, count)
            }
            try assertDecodes(record, encode(largest), as: largest, record.rawValue)

            var bytes = try encode(seed)
            let padding = record.maximumBytes - bytes.count
            guard padding > 0 else { throw FixtureError.invalidPadding }
            bytes.append(Data(repeating: 0x20, count: padding))
            try assertDecodes(record, bytes, as: seed, record.rawValue)
            bytes.append(0x0A)
            XCTAssertThrowsError(try record.decode(bytes), record.rawValue)
        }
    }
}
