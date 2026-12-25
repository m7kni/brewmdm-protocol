import Foundation
import XCTest

@testable import BrewMDMProtocol

final class HomebrewInventoryProtocolTests: XCTestCase {
    func testLicenseTruncationMarkerIsRequiredAndPreservesBoundedSemantics() throws {
        let raw =
            #"{"hashRevision":"brewmdm.homebrew-inventory-content/v1.2","sourceFormat":"homebrew-info-json-v2","formulae":[{"identity":{"kind":"formula","tap":"homebrew/core","token":"krb5"},"installed":[{"version":"1.0","installedOnRequest":false}],"linkedVersion":null,"kegOnly":false,"pinned":false,"outdated":false,"license":null,"licenseTruncated":true}],"casks":[]}"#
        let decoded = try HomebrewInventoryConformance.decodeContent(from: Data(raw.utf8))
        XCTAssertTrue(decoded.formulae[0].licenseTruncated)
        XCTAssertNil(decoded.formulae[0].license)
    }
    private let canonicalComplexContent =
        #"{"casks":[],"formulae":[{"identity":{"kind":"formula","tap":null,"token":"vector"},"installed":[{"installedOnRequest":true,"version":"é"},{"installedOnRequest":false,"version":"quote\"backslash\\slash/"},{"installedOnRequest":false,"version":"é"},{"installedOnRequest":true,"version":""},{"installedOnRequest":false,"version":"𐀀"}],"kegOnly":false,"license":null,"licenseTruncated":false,"linkedVersion":"é","outdated":false,"pinned":false}],"hashRevision":"brewmdm.homebrew-inventory-content/v1.2","sourceFormat":"homebrew-info-json-v2"}"#

    func testDecodesReorderedContentAndProducesIndependentCanonicalDigest() throws {
        let input = #"""
            {
              "sourceFormat": "homebrew-info-json-v2",
              "formulae": [{
                "pinned": false,
                "outdated": false,
                "linkedVersion": "é",
                "kegOnly": false,
                "license": null,
                "licenseTruncated": false,
                "installed": [
                  {"version":"é","installedOnRequest":true},
                  {"installedOnRequest":false,"version":"quote\"backslash\\slash/"},
                  {"installedOnRequest":false,"version":"é"},
                  {"installedOnRequest":true,"version":""},
                  {"installedOnRequest":false,"version":"𐀀"}
                ],
                "identity": {"token":"vector","tap":null,"kind":"formula"}
              }],
              "hashRevision": "brewmdm.homebrew-inventory-content/v1.2",
              "casks": []
            }
            """#

        let content = try HomebrewInventoryConformance.decodeContent(from: Data(input.utf8))

        XCTAssertEqual(
            content.formulae[0].installed.map(\.version),
            [
                "e\u{0301}",
                "quote\"backslash\\slash/",
                "é",
                "",
                "𐀀",
            ])
        XCTAssertEqual(
            try HomebrewInventoryConformance.canonicalBytes(for: content),
            Data(canonicalComplexContent.utf8)
        )
        XCTAssertEqual(
            try HomebrewInventoryConformance.contentHash(for: content),
            "CWM106DsahIhOJ0qKkFyxkKfRjvY4Q7cXfsa6rdjfw8"
        )
    }

    func testGeneratedValuesAreCodableAndSendable() throws {
        let content = minimalContent()
        requireSendable(content)
        requireSendable(minimalMetadata())
        let encoded = try JSONEncoder().encode(content)
        let decoded = try JSONDecoder().decode(HomebrewInventoryContentV1.self, from: encoded)

        XCTAssertEqual(decoded, content)
    }

    func testByteDecodersRejectInvalidUTF8AndDuplicateMemberNames() {
        var invalidUTF8 = Data(#"{"hashRevision":""#.utf8)
        invalidUTF8.append(0xFF)
        invalidUTF8.append(contentsOf: Data(#""}"#.utf8))
        assertError(.invalidJSON) {
            try HomebrewInventoryConformance.decodeContent(from: invalidUTF8)
        }

        let duplicateContent = Data(
            #"{"hashRevision":"brewmdm.homebrew-inventory-content/v1.1","hash\u0052evision":"brewmdm.homebrew-inventory-content/v1.1","sourceFormat":"homebrew-info-json-v2","formulae":[],"casks":[]}"#
                .utf8
        )
        assertError(.duplicateKey) {
            try HomebrewInventoryConformance.decodeContent(from: duplicateContent)
        }

        let duplicateMetadata = Data(
            #"{"collectedAt":"2026-08-01T18:42:36.086Z","agentVersion":"1.0.0","agentVersion":"2.0.0","sourceVersions":{"homebrewVersion":"6.0.14","workbrewVersion":null}}"#.utf8
        )
        assertError(.duplicateKey) {
            try HomebrewInventoryConformance.decodeMetadata(from: duplicateMetadata)
        }

        let duplicateSnapshot = Data(
            #"{"collectedAt":"2026-08-01T18:42:36.086Z","agentVersion":"1.0.0","sourceVersions":{"homebrewVersion":"6.0.14","workbrewVersion":null},"contentHash":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA","content":{"hashRevision":"brewmdm.homebrew-inventory-content/v1.1","sourceFormat":"homebrew-info-json-v2","formulae":[],"casks":[],"casks":[]}}"#
                .utf8
        )
        assertError(.duplicateKey) {
            try HomebrewInventoryConformance.decodeSnapshot(from: duplicateSnapshot)
        }
    }

    func testByteDecodersEnforceTheirNamedEncodedByteLimitsBeforeDecode() {
        let cases: [(Int, (Data) throws -> Any)] = [
            (32 * 1024 * 1024, { try HomebrewInventoryConformance.decodeContent(from: $0) }),
            (64 * 1024, { try HomebrewInventoryConformance.decodeMetadata(from: $0) }),
            (34 * 1024 * 1024, { try HomebrewInventoryConformance.decodeSnapshot(from: $0) }),
        ]

        for (limit, decode) in cases {
            let input = Data(repeating: 0x20, count: limit + 1)
            assertError(.limitExceeded) {
                _ = try decode(input)
            }
        }
    }

    func testByteDecoderEnforcesDepthBeforeTypedDecode() {
        let input = Data("[[[[[[[[[null]]]]]]]]]".utf8)

        assertError(.limitExceeded) {
            try HomebrewInventoryConformance.decodeMetadata(from: input)
        }
    }

    func testByteDecoderEnforcesAggregateNodeLimitBeforeTypedDecode() {
        var input = Data()
        input.reserveCapacity(5_000_002)
        input.append(0x5B)
        for index in 0..<1_000_000 {
            if index > 0 { input.append(0x2C) }
            input.append(contentsOf: [0x6E, 0x75, 0x6C, 0x6C])
        }
        input.append(0x5D)

        assertError(.limitExceeded) {
            try HomebrewInventoryConformance.decodeMetadata(from: input)
        }
    }

    func testStrictDecodingRejectsUnknownMembersRecursively() throws {
        let content = minimalContent()
        let encoded = try JSONEncoder().encode(content)
        let object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: encoded) as? [String: Any]
        )
        var candidates: [[String: Any]] = []

        var root = object
        root["extra"] = true
        candidates.append(root)

        var formulaRoot = object
        var formulae = try XCTUnwrap(formulaRoot["formulae"] as? [[String: Any]])
        formulae[0]["extra"] = true
        formulaRoot["formulae"] = formulae
        candidates.append(formulaRoot)

        var identityRoot = object
        var identityFormulae = try XCTUnwrap(identityRoot["formulae"] as? [[String: Any]])
        var identity = try XCTUnwrap(identityFormulae[0]["identity"] as? [String: Any])
        identity["extra"] = true
        identityFormulae[0]["identity"] = identity
        identityRoot["formulae"] = identityFormulae
        candidates.append(identityRoot)

        for candidate in candidates {
            let data = try JSONSerialization.data(withJSONObject: candidate)
            assertError(.invalidContent) {
                try HomebrewInventoryConformance.decodeContent(from: data)
            }
        }
    }

    func testGeneratedBindingsMatchTheSchemaGenerator() throws {
        let root = repositoryRoot()
        let process = Process()
        process.executableURL = URL(fileURLWithPath: "/usr/bin/env")
        process.arguments = [
            "swift",
            root.appendingPathComponent("swift/Scripts/generate-bindings.swift").path,
            "--check",
            "--repository-root",
            root.path,
        ]
        let output = Pipe()
        process.standardOutput = output
        process.standardError = output

        try process.run()
        process.waitUntilExit()
        let details = String(
            decoding: output.fileHandleForReading.readDataToEndOfFile(),
            as: UTF8.self
        )

        XCTAssertEqual(process.terminationStatus, 0, details)
    }

    func testValidationRejectsWrongRevisionsAndInvalidScalarText() {
        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                minimalContent(hashRevision: "wrong")
            )
        }
        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                minimalContent(sourceFormat: "wrong")
            )
        }
        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                minimalContent(formulaToken: "bad/token")
            )
        }
        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                minimalContent(formulaToken: "sentinel\u{007F}value")
            )
        }
        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                minimalContent(formulaToken: "")
            )
        }
    }

    func testValidationUsesUTF8StringLimitWithoutUnicodeNormalization() throws {
        let atLimit = String(repeating: "é", count: 4_096)
        try HomebrewInventoryConformance.validate(minimalContent(formulaToken: atLimit))

        assertError(.limitExceeded) {
            try HomebrewInventoryConformance.validate(
                minimalContent(formulaToken: atLimit + "a")
            )
        }
        XCTAssertNotEqual(Array("e\u{0301}".utf8), Array("é".utf8))
    }

    func testPublishedLicenseVectorsAcceptValidValuesAndRefuseInvalidValues() throws {
        let fixtureData = try Data(
            contentsOf: repositoryRoot().appendingPathComponent(
                "vectors/homebrew-inventory-license.v1.json"
            )
        )
        let fixture = try XCTUnwrap(
            JSONSerialization.jsonObject(with: fixtureData) as? [String: Any]
        )
        let valid = try XCTUnwrap(fixture["valid"] as? [String: Any])
        let invalid = try XCTUnwrap(fixture["invalid"] as? [String: Any])

        for name in ["simple", "compound", "null"] {
            var candidate = minimalContent()
            candidate.formulae[0].license = valid[name] as? String
            let encoded = try JSONEncoder().encode(candidate)
            let decoded = try HomebrewInventoryConformance.decodeContent(from: encoded)
            XCTAssertEqual(decoded.formulae[0].license, valid[name] as? String, name)
        }

        var overBound = minimalContent()
        overBound.formulae[0].license = try XCTUnwrap(invalid["overBound"] as? String)
        assertError(.limitExceeded) {
            try HomebrewInventoryConformance.validate(overBound)
        }

        let encoded = try JSONEncoder().encode(minimalContent())
        var caskLicense = try XCTUnwrap(
            JSONSerialization.jsonObject(with: encoded) as? [String: Any]
        )
        var casks = try XCTUnwrap(caskLicense["casks"] as? [[String: Any]])
        casks[0]["license"] = try XCTUnwrap(invalid["caskLicense"] as? String)
        caskLicense["casks"] = casks
        let invalidCask = try JSONSerialization.data(withJSONObject: caskLicense)
        assertError(.invalidContent) {
            try HomebrewInventoryConformance.decodeContent(from: invalidCask)
        }

        var missingLicense = try XCTUnwrap(
            JSONSerialization.jsonObject(with: encoded) as? [String: Any]
        )
        var formulae = try XCTUnwrap(missingLicense["formulae"] as? [[String: Any]])
        formulae[0].removeValue(forKey: "license")
        missingLicense["formulae"] = formulae
        let invalidFormula = try JSONSerialization.data(withJSONObject: missingLicense)
        assertError(.invalidContent) {
            try HomebrewInventoryConformance.decodeContent(from: invalidFormula)
        }
    }

    func testValidationRejectsCallerArrayReorderingWithoutSorting() {
        let first = minimalFormula(token: "a")
        let second = minimalFormula(token: "b")
        let content = HomebrewInventoryContentV1(
            hashRevision: "brewmdm.homebrew-inventory-content/v1.2",
            sourceFormat: "homebrew-info-json-v2",
            formulae: [second, first],
            casks: []
        )

        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(content)
        }
        XCTAssertEqual(content.formulae.map(\.identity.token), ["b", "a"])
    }

    func testValidationUsesUnsignedUTF8OrderAndNullTapFirst() throws {
        let content = HomebrewInventoryContentV1(
            hashRevision: "brewmdm.homebrew-inventory-content/v1.2",
            sourceFormat: "homebrew-info-json-v2",
            formulae: [
                minimalFormula(token: "local", tap: nil),
                minimalFormula(token: "e\u{0301}", tap: "z/tap"),
                minimalFormula(token: "é", tap: "z/tap"),
            ],
            casks: []
        )

        try HomebrewInventoryConformance.validate(content)
    }

    func testValidationRejectsInstalledOrderingLinkAndPinnedContradictions() {
        let reversed = minimalFormula(
            installed: [
                .init(version: "é", installedOnRequest: false),
                .init(version: "e\u{0301}", installedOnRequest: true),
            ],
            linkedVersion: "e\u{0301}"
        )
        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(content(formulae: [reversed]))
        }

        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                content(formulae: [minimalFormula(linkedVersion: "not-installed")])
            )
        }

        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                content(formulae: [
                    minimalFormula(
                        installed: [
                            .init(version: "e\u{0301}", installedOnRequest: true)
                        ],
                        linkedVersion: "é"
                    )
                ])
            )
        }

        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                content(formulae: [], casks: [minimalCask(pinned: false, pinnedVersion: "2.0")])
            )
        }
        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                content(formulae: [], casks: [minimalCask(pinned: true, pinnedVersion: nil)])
            )
        }
    }

    func testValidationEnforcesPackageAndInstalledRecordLimits() {
        let casks = (0...20_000).map {
            minimalCask(token: String(format: "package-%05d", $0))
        }
        assertError(.limitExceeded) {
            try HomebrewInventoryConformance.validate(content(formulae: [], casks: casks))
        }

        let tooManyPerFormula = (0...128).map {
            HomebrewInventoryInstalledVersionV1(
                version: String(format: "version-%03d", $0),
                installedOnRequest: false
            )
        }
        assertError(.limitExceeded) {
            try HomebrewInventoryConformance.validate(
                content(formulae: [minimalFormula(installed: tooManyPerFormula)])
            )
        }

        let installed = (0..<128).map {
            HomebrewInventoryInstalledVersionV1(
                version: String(format: "version-%03d", $0),
                installedOnRequest: false
            )
        }
        let formulae = (0..<157).map {
            minimalFormula(
                token: String(format: "formula-%03d", $0),
                installed: installed,
                linkedVersion: "version-000"
            )
        }
        assertError(.limitExceeded) {
            try HomebrewInventoryConformance.validate(content(formulae: formulae))
        }
    }

    func testCanonicalizationEnforcesItsIndependentByteLimit() {
        let installedVersion = String(repeating: "x", count: 8_192)
        let casks = (0..<4_100).map {
            minimalCask(
                token: String(format: "package-%05d", $0),
                installedVersion: installedVersion
            )
        }

        assertError(.limitExceeded) {
            _ = try HomebrewInventoryConformance.canonicalBytes(
                for: content(formulae: [], casks: casks)
            )
        }
    }

    func testMetadataValidationRequiresCanonicalTimestampAndVersionTokens() throws {
        try HomebrewInventoryConformance.validate(minimalMetadata())
        try HomebrewInventoryConformance.validate(
            minimalMetadata(collectedAt: "2024-02-29T00:00:00.000Z")
        )

        for timestamp in [
            "2026-08-01T18:42:36Z",
            "2026-08-01T18:42:36.0860Z",
            "2026-08-01T18:42:36.086+00:00",
            "2026-08-01t18:42:36.086z",
            "2026-08-01T18:42:60.000Z",
            "2023-02-29T00:00:00.000Z",
        ] {
            assertError(.invalidContent) {
                try HomebrewInventoryConformance.validate(
                    minimalMetadata(collectedAt: timestamp)
                )
            }
        }

        assertError(.invalidContent) {
            try HomebrewInventoryConformance.validate(
                minimalMetadata(homebrewVersion: "6.0 beta")
            )
        }
    }

    func testSnapshotVerificationBindsHashOnlyToContent() throws {
        let content = minimalContent()
        let contentHash = try HomebrewInventoryConformance.contentHash(for: content)
        let first = snapshot(
            metadata: minimalMetadata(),
            content: content,
            contentHash: contentHash
        )
        let second = snapshot(
            metadata: minimalMetadata(
                collectedAt: "2024-02-29T00:00:00.000Z",
                agentVersion: "2.0.0"
            ),
            content: content,
            contentHash: contentHash
        )

        try HomebrewInventoryConformance.verify(first)
        try HomebrewInventoryConformance.verify(second)

        var tampered = first
        tampered.contentHash = String(repeating: "A", count: 43)
        assertError(.digestMismatch, path: ["contentHash"]) {
            try HomebrewInventoryConformance.verify(tampered)
        }
    }

    func testSnapshotByteDecoderRejectsDigestMismatch() throws {
        let input = snapshot(
            metadata: minimalMetadata(),
            content: minimalContent(),
            contentHash: String(repeating: "A", count: 43)
        )

        assertError(.digestMismatch, path: ["contentHash"]) {
            try HomebrewInventoryConformance.decodeSnapshot(
                from: JSONEncoder().encode(input)
            )
        }
    }

    func testSnapshotValidationRejectsNonCanonicalBase64URLDigest() {
        for digest in [
            String(repeating: "A", count: 42),
            String(repeating: "A", count: 43) + "=",
            String(repeating: "A", count: 42) + "+",
            String(repeating: "A", count: 42) + "B",
        ] {
            assertError(.invalidContent) {
                try HomebrewInventoryConformance.validate(
                    snapshot(
                        metadata: minimalMetadata(),
                        content: minimalContent(),
                        contentHash: digest
                    )
                )
            }
        }
    }
}

private func requireSendable<T: Sendable>(_: T) {}

private func repositoryRoot() -> URL {
    var candidate = URL(fileURLWithPath: #filePath).deletingLastPathComponent()
    while candidate.path != "/" {
        if FileManager.default.fileExists(
            atPath: candidate.appendingPathComponent("schema/protocol-limits.v1.json").path
        ) {
            return candidate
        }
        candidate.deleteLastPathComponent()
    }
    preconditionFailure("repository root not found from \(#filePath)")
}

private func minimalContent(
    hashRevision: String = "brewmdm.homebrew-inventory-content/v1.2",
    sourceFormat: String = "homebrew-info-json-v2",
    formulaToken: String = "formula"
) -> HomebrewInventoryContentV1 {
    content(
        hashRevision: hashRevision,
        sourceFormat: sourceFormat,
        formulae: [minimalFormula(token: formulaToken)],
        casks: [minimalCask()]
    )
}

private func content(
    hashRevision: String = "brewmdm.homebrew-inventory-content/v1.2",
    sourceFormat: String = "homebrew-info-json-v2",
    formulae: [HomebrewInventoryFormulaV1],
    casks: [HomebrewInventoryCaskV1] = []
) -> HomebrewInventoryContentV1 {
    HomebrewInventoryContentV1(
        hashRevision: hashRevision,
        sourceFormat: sourceFormat,
        formulae: formulae,
        casks: casks
    )
}

private func minimalFormula(
    token: String = "formula",
    tap: String? = "homebrew/core",
    installed: [HomebrewInventoryInstalledVersionV1] = [
        .init(version: "1.0", installedOnRequest: true)
    ],
    linkedVersion: String? = "1.0"
) -> HomebrewInventoryFormulaV1 {
    HomebrewInventoryFormulaV1(
        identity: .init(kind: .formula, tap: tap, token: token),
        installed: installed,
        linkedVersion: linkedVersion,
        kegOnly: false,
        pinned: false,
        outdated: false,
        licenseTruncated: false
    )
}

private func minimalCask(
    token: String = "cask",
    tap: String? = nil,
    installedVersion: String = "2.0",
    pinned: Bool = true,
    pinnedVersion: String? = "2.0"
) -> HomebrewInventoryCaskV1 {
    HomebrewInventoryCaskV1(
        identity: .init(kind: .cask, tap: tap, token: token),
        installedVersion: installedVersion,
        pinned: pinned,
        pinnedVersion: pinnedVersion,
        autoUpdates: nil,
        outdated: false
    )
}

private func minimalMetadata(
    collectedAt: String = "2026-08-01T18:42:36.086Z",
    agentVersion: String = "1.0.0",
    homebrewVersion: String = "6.0.14"
) -> HomebrewInventoryMetadataV1 {
    HomebrewInventoryMetadataV1(
        collectedAt: collectedAt,
        agentVersion: agentVersion,
        sourceVersions: .init(
            homebrewVersion: homebrewVersion,
            workbrewVersion: nil
        )
    )
}

private func snapshot(
    metadata: HomebrewInventoryMetadataV1,
    content: HomebrewInventoryContentV1,
    contentHash: String
) -> HomebrewInventorySnapshotV1 {
    HomebrewInventorySnapshotV1(
        collectedAt: metadata.collectedAt,
        agentVersion: metadata.agentVersion,
        sourceVersions: metadata.sourceVersions,
        content: content,
        contentHash: contentHash
    )
}

private func assertError<T>(
    _ code: HomebrewInventoryProtocolError.Code,
    path: [String]? = nil,
    file: StaticString = #filePath,
    line: UInt = #line,
    _ operation: () throws -> T
) {
    XCTAssertThrowsError(try operation(), file: file, line: line) { error in
        guard let protocolError = error as? HomebrewInventoryProtocolError else {
            return XCTFail("unexpected error: \(error)", file: file, line: line)
        }
        XCTAssertEqual(protocolError.code, code, file: file, line: line)
        if let path {
            XCTAssertEqual(protocolError.path, path, file: file, line: line)
        }
    }
}
