import Foundation
import XCTest

@testable import BrewMDMProtocol

final class RepositoryVectorTests: XCTestCase {
    func testRepositoryGoldenVectorProducesExactCanonicalBytesAndDigest() throws {
        let golden = try readJSONObject("vectors/valid/homebrew-inventory-v1.json")
        let contentValue = try requiredObject(golden, "content")
        let metadataValue = try requiredObject(golden, "metadata")
        let snapshotValue = try requiredObject(golden, "snapshot")
        let expectedCanonical = try requiredString(golden, "canonicalContent")

        let content = try HomebrewInventoryConformance.decodeContent(
            from: try JSONSerialization.data(withJSONObject: contentValue)
        )
        let metadata = try HomebrewInventoryConformance.decodeMetadata(
            from: try JSONSerialization.data(withJSONObject: metadataValue)
        )
        let snapshot = try HomebrewInventoryConformance.decodeSnapshot(
            from: try JSONSerialization.data(withJSONObject: snapshotValue)
        )

        let canonical = try HomebrewInventoryConformance.canonicalBytes(for: content)
        XCTAssertEqual(canonical, Data(expectedCanonical.utf8))
        XCTAssertEqual(canonical.count, 1_268)
        XCTAssertEqual(try requiredInteger(golden, "canonicalContentUtf8Bytes"), 1_268)
        XCTAssertEqual(
            try HomebrewInventoryConformance.contentHash(for: content),
            "acacdP-g_uIuOGu0j7ClRp40gbLXIWyct3XfHnhPj0Y"
        )
        XCTAssertEqual(
            try requiredString(golden, "sha256Base64url"),
            "acacdP-g_uIuOGu0j7ClRp40gbLXIWyct3XfHnhPj0Y"
        )
        XCTAssertEqual(metadata.collectedAt, "2026-08-01T18:42:36.086Z")
        XCTAssertEqual(
            content.formulae[1].installed.map { Array($0.version.utf8) },
            [
                Array("e\u{0301}".utf8),
                Array("quote\"backslash\\slash/".utf8),
                Array("é".utf8),
                Array("".utf8),
                Array("𐀀".utf8),
            ]
        )
        try HomebrewInventoryConformance.verify(snapshot)
    }

    func testEveryRepositoryInvalidVectorReturnsItsIndependentExpectedError() throws {
        let manifest = try readJSONObject("vectors/invalid/manifest.json")
        let golden = try readJSONObject("vectors/valid/homebrew-inventory-v1.json")
        let cases = try XCTUnwrap(manifest["cases"] as? [[String: Any]])
        let expected: [String: HomebrewInventoryProtocolError.Code] = [
            "invalid-utf8": .invalidJSON,
            "duplicate-json-key": .duplicateKey,
            "content-ingress-byte-limit": .limitExceeded,
            "metadata-ingress-byte-limit": .limitExceeded,
            "snapshot-ingress-byte-limit": .limitExceeded,
            "nesting-depth-limit": .limitExceeded,
            "aggregate-json-node-limit": .limitExceeded,
            "unknown-content-field": .invalidContent,
            "unknown-nested-field": .invalidContent,
            "license-truncated-null": .invalidContent,
            "formula-order": .invalidContent,
            "formula-duplicate": .invalidContent,
            "cask-order": .invalidContent,
            "installed-order": .invalidContent,
            "installed-duplicate": .invalidContent,
            "c0-control": .invalidContent,
            "c1-control": .invalidContent,
            "unpaired-surrogate": .invalidContent,
            "string-utf8-byte-limit": .limitExceeded,
            "package-record-limit": .limitExceeded,
            "installed-per-formula-limit": .limitExceeded,
            "installed-total-limit": .limitExceeded,
            "canonical-content-byte-limit": .limitExceeded,
            "linked-version-mismatch": .invalidContent,
            "pinned-false-with-version": .invalidContent,
            "pinned-true-without-version": .invalidContent,
            "timestamp-grammar": .invalidContent,
            "timestamp-calendar": .invalidContent,
            "digest-grammar": .invalidContent,
            "content-tampering": .digestMismatch,
        ]

        XCTAssertEqual(Set(cases.compactMap { $0["id"] as? String }), Set(expected.keys))

        for vectorCase in cases {
            let id = try requiredString(vectorCase, "id")
            let manifestError = try requiredString(vectorCase, "expectedError")
            let expectedError = try XCTUnwrap(expected[id], "missing literal expectation for \(id)")
            XCTAssertEqual(manifestError, expectedError.rawValue, id)

            XCTAssertThrowsError(
                try exercise(vectorCase: vectorCase, golden: golden),
                id
            ) { error in
                guard let protocolError = error as? HomebrewInventoryProtocolError else {
                    return XCTFail("\(id): unexpected error \(error)")
                }
                XCTAssertEqual(protocolError.code, expectedError, id)
            }
        }
    }
}

private func exercise(vectorCase: [String: Any], golden: [String: Any]) throws {
    let document = try requiredString(vectorCase, "document")
    let source = try requiredObject(vectorCase, "source")
    let sourceKind = try requiredString(source, "kind")

    if sourceKind == "generated-value" {
        let value = try generatedValue(source: source, golden: golden)
        let data = try JSONSerialization.data(withJSONObject: value)
        let content = try JSONDecoder().decode(HomebrewInventoryContentV1.self, from: data)
        if try requiredString(source, "recipe") == "oversize-canonical-casks" {
            _ = try HomebrewInventoryConformance.canonicalBytes(for: content)
        } else {
            try HomebrewInventoryConformance.validate(content)
        }
        return
    }

    let data: Data
    switch sourceKind {
    case "hex-bytes":
        data = try decodeHex(requiredString(source, "hex"))
    case "raw-file":
        data = try Data(
            contentsOf: repositoryRootURL()
                .appendingPathComponent("vectors/invalid")
                .appendingPathComponent(requiredString(source, "file"))
        )
    case "generated-text":
        data = try generatedText(source: source, golden: golden)
    case "patched":
        let baseName = try requiredString(source, "base")
        var value: Any = try requiredValue(golden, baseName)
        let operations = try XCTUnwrap(source["operations"] as? [[String: Any]])
        for operation in operations {
            value = try applying(operation: operation, to: value)
        }
        data = try JSONSerialization.data(withJSONObject: value)
    default:
        throw VectorFixtureError("unknown source kind \(sourceKind)")
    }

    switch document {
    case "content":
        _ = try HomebrewInventoryConformance.decodeContent(from: data)
    case "metadata":
        _ = try HomebrewInventoryConformance.decodeMetadata(from: data)
    case "snapshot":
        let snapshot = try HomebrewInventoryConformance.decodeSnapshot(from: data)
        try HomebrewInventoryConformance.verify(snapshot)
    default:
        throw VectorFixtureError("unknown document \(document)")
    }
}

private func generatedText(source: [String: Any], golden: [String: Any]) throws -> Data {
    let recipe = try requiredString(source, "recipe")
    switch recipe {
    case "pad-json-to-encoded-bytes":
        let base = try requiredValue(golden, requiredString(source, "base"))
        var data = try JSONSerialization.data(withJSONObject: base)
        let encodedBytes = try requiredInteger(source, "encodedBytes")
        guard data.count <= encodedBytes else {
            throw VectorFixtureError("base exceeds pad-json recipe size")
        }
        data.append(Data(repeating: 0x20, count: encodedBytes - data.count))
        return data
    case "nested-arrays":
        let depth = try requiredInteger(source, "depth")
        return Data(
            (String(repeating: "[", count: depth) + "null"
                + String(repeating: "]", count: depth)).utf8)
    case "flat-null-array":
        let count = try requiredInteger(source, "scalarNodes")
        var data = Data()
        data.reserveCapacity(count * 5 + 1)
        data.append(0x5B)
        for index in 0..<count {
            if index > 0 { data.append(0x2C) }
            data.append(contentsOf: [0x6E, 0x75, 0x6C, 0x6C])
        }
        data.append(0x5D)
        return data
    default:
        throw VectorFixtureError("unknown generated-text recipe \(recipe)")
    }
}

private func generatedValue(source: [String: Any], golden: [String: Any]) throws -> Any {
    let recipe = try requiredString(source, "recipe")
    if recipe == "repeat-string-at-pointer" {
        let repeated = String(
            repeating: try requiredString(source, "text"),
            count: try requiredInteger(source, "count")
        )
        return try applying(
            operation: [
                "op": "replace",
                "path": try requiredString(source, "path"),
                "value": repeated,
            ],
            to: try requiredValue(golden, requiredString(source, "base"))
        )
    }

    var content = try requiredObject(golden, "content")
    switch recipe {
    case "indexed-casks":
        let count = try requiredInteger(source, "count")
        let template = try XCTUnwrap((content["casks"] as? [[String: Any]])?.first)
        content["formulae"] = []
        content["casks"] = try (0..<count).map { index in
            try cask(
                from: template,
                token: String(format: "cask-%05d", index)
            )
        }
    case "indexed-installed-versions":
        let formulaCount = try requiredInteger(source, "formulaCount")
        let versions = try requiredInteger(source, "versionsPerFormula")
        let template = try XCTUnwrap((content["formulae"] as? [[String: Any]])?.first)
        content["casks"] = []
        content["formulae"] = try (0..<formulaCount).map { formulaIndex in
            try formula(
                from: template,
                token: String(format: "formula-%05d", formulaIndex),
                versionCount: versions
            )
        }
    case "installed-version-total":
        let fullFormulae = try requiredInteger(source, "fullFormulae")
        let fullVersions = try requiredInteger(source, "versionsPerFullFormula")
        let finalVersions = try requiredInteger(source, "finalFormulaVersions")
        let template = try XCTUnwrap((content["formulae"] as? [[String: Any]])?.first)
        content["casks"] = []
        content["formulae"] = try (0...fullFormulae).map { formulaIndex in
            try formula(
                from: template,
                token: String(format: "formula-%05d", formulaIndex),
                versionCount: formulaIndex < fullFormulae ? fullVersions : finalVersions
            )
        }
    case "oversize-canonical-casks":
        let count = try requiredInteger(source, "caskCount")
        let installed = String(
            repeating: try requiredString(source, "installedVersionText"),
            count: try requiredInteger(source, "installedVersionBytes")
        )
        let template = try XCTUnwrap((content["casks"] as? [[String: Any]])?.first)
        content["formulae"] = []
        content["casks"] = try (0..<count).map { index in
            var result = try cask(
                from: template,
                token: String(format: "cask-%05d", index)
            )
            result["installedVersion"] = installed
            return result
        }
    default:
        throw VectorFixtureError("unknown generated-value recipe \(recipe)")
    }
    return content
}

private func cask(from template: [String: Any], token: String) throws -> [String: Any] {
    var result = template
    var identity = try requiredObject(result, "identity")
    identity["token"] = token
    result["identity"] = identity
    return result
}

private func formula(
    from template: [String: Any],
    token: String,
    versionCount: Int
) throws -> [String: Any] {
    var result = template
    var identity = try requiredObject(result, "identity")
    identity["token"] = token
    result["identity"] = identity
    result["linkedVersion"] = NSNull()
    result["installed"] = (0..<versionCount).map { index in
        [
            "version": String(format: "version-%05d", index),
            "installedOnRequest": false,
        ] as [String: Any]
    }
    return result
}

private func applying(operation: [String: Any], to value: Any) throws -> Any {
    let path = try requiredString(operation, "path")
    let tokens = path.split(separator: "/", omittingEmptySubsequences: false).dropFirst().map {
        $0.replacingOccurrences(of: "~1", with: "/")
            .replacingOccurrences(of: "~0", with: "~")
    }
    return try replacing(value, tokens: ArraySlice(tokens), with: requiredValue(operation, "value"))
}

private func replacing(_ value: Any, tokens: ArraySlice<String>, with replacement: Any) throws -> Any {
    guard let token = tokens.first else { return replacement }
    let remaining = tokens.dropFirst()
    if var object = value as? [String: Any] {
        let child: Any = object[token] ?? NSNull()
        object[token] = try replacing(child, tokens: remaining, with: replacement)
        return object
    }
    if var array = value as? [Any], let index = Int(token), array.indices.contains(index) {
        array[index] = try replacing(array[index], tokens: remaining, with: replacement)
        return array
    }
    throw VectorFixtureError("invalid JSON pointer component \(token)")
}

private func decodeHex(_ value: String) throws -> Data {
    guard value.count.isMultiple(of: 2) else { throw VectorFixtureError("odd hex length") }
    var data = Data()
    var index = value.startIndex
    while index < value.endIndex {
        let end = value.index(index, offsetBy: 2)
        guard let byte = UInt8(value[index..<end], radix: 16) else {
            throw VectorFixtureError("invalid hex")
        }
        data.append(byte)
        index = end
    }
    return data
}

private func readJSONObject(_ path: String) throws -> [String: Any] {
    let data = try Data(contentsOf: repositoryRootURL().appendingPathComponent(path))
    return try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
}

private func requiredObject(_ object: [String: Any], _ key: String) throws -> [String: Any] {
    try XCTUnwrap(object[key] as? [String: Any], "missing object \(key)")
}

private func requiredString(_ object: [String: Any], _ key: String) throws -> String {
    try XCTUnwrap(object[key] as? String, "missing string \(key)")
}

private func requiredInteger(_ object: [String: Any], _ key: String) throws -> Int {
    try XCTUnwrap(object[key] as? Int, "missing integer \(key)")
}

private func requiredValue(_ object: [String: Any], _ key: String) throws -> Any {
    try XCTUnwrap(object[key], "missing value \(key)")
}

private func repositoryRootURL() -> URL {
    var candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    while candidate.path != "/" {
        if FileManager.default.fileExists(
            atPath: candidate.appendingPathComponent("vectors/valid/homebrew-inventory-v1.json").path
        ) {
            return candidate
        }
        candidate.deleteLastPathComponent()
    }
    preconditionFailure("repository root not found from \(#filePath)")
}

private struct VectorFixtureError: Error, CustomStringConvertible {
    let description: String

    init(_ description: String) {
        self.description = description
    }
}
