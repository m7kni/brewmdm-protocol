import Foundation

enum HomebrewInventoryValidator {
    static func validate(
        _ content: HomebrewInventoryContentV2,
        checkCanonicalSize: Bool = true
    ) throws {
        guard content.hashRevision == HomebrewInventoryProtocolV2.contentHashRevision,
            content.outdated.sourceFormat == HomebrewInventoryProtocolV2.outdatedSourceFormat
        else {
            throw invalid()
        }
        try validate(content.installed)
        try validateOutdated(content.outdated.formulae, expectedKind: .formula, path: ["outdated", "formulae"])
        try validateOutdated(content.outdated.casks, expectedKind: .cask, path: ["outdated", "casks"])
        try validateCatalogueMetadata(content.catalogueMetadata)

        try reconcile(
            content.installed.formulae, content.outdated.formulae, kind: "formulae",
            identity: \.identity, outdatedFlag: \.outdated
        ) { formula, record in
            let installedVersions = formula.installed.map(\.version)
            return record.installedVersions == installedVersions
                && record.pinned == formula.pinned
                && (!record.pinned || record.pinnedVersion.map(installedVersions.contains) == true)
        }
        try reconcile(
            content.installed.casks, content.outdated.casks, kind: "casks",
            identity: \.identity, outdatedFlag: \.outdated
        ) { cask, record in
            record.installedVersions == [cask.installedVersion]
                && record.pinned == cask.pinned
                && record.pinnedVersion == cask.pinnedVersion
        }
        if checkCanonicalSize {
            _ = try HomebrewInventoryCanonicalWriter.write(content, collect: false)
        }
    }

    private static func reconcile<Package>(
        _ installed: [Package],
        _ outdated: [HomebrewInventoryOutdatedRecordV2],
        kind: String,
        identity: KeyPath<Package, HomebrewInventoryIdentityV1>,
        outdatedFlag: KeyPath<Package, Bool>,
        matches: (Package, HomebrewInventoryOutdatedRecordV2) -> Bool
    ) throws {
        var next = 0
        var hasOrphan = false
        // Advance through both sorted lists. Report unmatched records after installed checks.
        for (index, item) in installed.enumerated() {
            var match: HomebrewInventoryOutdatedRecordV2?
            while next < outdated.count {
                let record = outdated[next]
                let order = compareIdentity(item[keyPath: identity], record.identity)
                if order < 0 { break }
                next += 1
                if order == 0 {
                    match = record
                    break
                }
                hasOrphan = true
            }
            guard item[keyPath: outdatedFlag] == (match != nil) else {
                throw invalid(path: ["installed", kind, String(index), "outdated"])
            }
            if let match, !matches(item, match) {
                throw invalid(path: ["outdated", kind])
            }
        }
        guard !hasOrphan, next == outdated.count else {
            throw invalid(path: ["outdated", kind])
        }
    }

    static func validate(
        _ content: HomebrewInventoryContentV1,
        checkCanonicalSize: Bool = true
    ) throws {
        guard content.hashRevision == HomebrewInventoryProtocolV1.contentHashRevision,
            content.sourceFormat == HomebrewInventoryProtocolV1.sourceFormat
        else {
            throw invalid()
        }
        guard content.formulae.count + content.casks.count <= HomebrewInventoryLimits.maximumPackageRecords
        else {
            throw limit()
        }

        var installedCount = 0
        for index in content.formulae.indices {
            let formula = content.formulae[index]
            try validateIdentity(formula.identity, expectedKind: .formula)
            if index > content.formulae.startIndex {
                guard compareIdentity(content.formulae[index - 1].identity, formula.identity) < 0 else {
                    throw invalid(path: ["formulae", String(index), "identity"])
                }
            }

            guard !formula.installed.isEmpty else {
                throw invalid(path: ["formulae", String(index), "installed"])
            }
            guard formula.installed.count <= HomebrewInventoryLimits.maximumInstalledVersionsPerFormula
            else {
                throw limit(path: ["formulae", String(index), "installed"])
            }
            installedCount += formula.installed.count
            guard installedCount <= HomebrewInventoryLimits.maximumInstalledVersionRecords else {
                throw limit(path: ["formulae", String(index), "installed"])
            }

            for versionIndex in formula.installed.indices {
                let installed = formula.installed[versionIndex]
                try validateVersion(
                    installed.version,
                    path: ["formulae", String(index), "installed", String(versionIndex), "version"]
                )
                if versionIndex > formula.installed.startIndex {
                    guard
                        compareUTF8(
                            formula.installed[versionIndex - 1].version,
                            installed.version
                        ) < 0
                    else {
                        throw invalid(
                            path: [
                                "formulae", String(index), "installed", String(versionIndex), "version",
                            ]
                        )
                    }
                }
            }

            if let linkedVersion = formula.linkedVersion {
                try validateVersion(linkedVersion, path: ["formulae", String(index), "linkedVersion"])
                guard
                    formula.installed.contains(where: {
                        compareUTF8($0.version, linkedVersion) == 0
                    })
                else {
                    throw invalid(path: ["formulae", String(index), "linkedVersion"])
                }
            }
            if formula.licenseTruncated && formula.license != nil {
                throw invalid(path: ["formulae", String(index), "licenseTruncated"])
            }
            if let license = formula.license {
                try validateLicense(license, path: ["formulae", String(index), "license"])
            }
        }

        for index in content.casks.indices {
            let cask = content.casks[index]
            try validateIdentity(cask.identity, expectedKind: .cask)
            if index > content.casks.startIndex {
                guard compareIdentity(content.casks[index - 1].identity, cask.identity) < 0 else {
                    throw invalid(path: ["casks", String(index), "identity"])
                }
            }
            try validateVersion(cask.installedVersion, path: ["casks", String(index), "installedVersion"])
            if let pinnedVersion = cask.pinnedVersion {
                try validateVersion(pinnedVersion, path: ["casks", String(index), "pinnedVersion"])
            }
            guard cask.pinned == (cask.pinnedVersion != nil) else {
                throw invalid(path: ["casks", String(index), "pinnedVersion"])
            }
        }

        if checkCanonicalSize {
            _ = try HomebrewInventoryCanonicalWriter.write(content, collect: false)
        }
    }

    static func validate(_ metadata: HomebrewInventoryMetadataV1) throws {
        guard isCanonicalTimestamp(metadata.collectedAt) else {
            throw invalid(path: ["collectedAt"])
        }
        try validateNonemptyText(metadata.agentVersion, path: ["agentVersion"])
        try validateVersionToken(
            metadata.sourceVersions.homebrewVersion,
            path: ["sourceVersions", "homebrewVersion"]
        )
        if let workbrewVersion = metadata.sourceVersions.workbrewVersion {
            try validateVersionToken(
                workbrewVersion,
                path: ["sourceVersions", "workbrewVersion"]
            )
        }
    }

    static func validate(_ snapshot: HomebrewInventorySnapshotV1) throws {
        try validate(
            .init(
                collectedAt: snapshot.collectedAt,
                agentVersion: snapshot.agentVersion,
                sourceVersions: snapshot.sourceVersions
            )
        )
        try validate(snapshot.content)
        guard isCanonicalDigest(snapshot.contentHash) else {
            throw invalid(path: ["contentHash"])
        }
    }

    static func validate(_ snapshot: HomebrewInventorySnapshotV2) throws {
        try validate(
            .init(
                collectedAt: snapshot.collectedAt,
                agentVersion: snapshot.agentVersion,
                sourceVersions: snapshot.sourceVersions
            )
        )
        try validate(snapshot.content)
        guard isCanonicalDigest(snapshot.contentHash) else {
            throw invalid(path: ["contentHash"])
        }
    }

    private static func validateOutdated(
        _ records: [HomebrewInventoryOutdatedRecordV2],
        expectedKind: HomebrewInventoryPackageKindV1,
        path: [String]
    ) throws {
        for (index, record) in records.enumerated() {
            try validateIdentity(record.identity, expectedKind: expectedKind)
            if index > records.startIndex {
                guard compareIdentity(records[index - 1].identity, record.identity) < 0 else {
                    throw invalid(path: path + [String(index), "identity"])
                }
            }
            guard !record.installedVersions.isEmpty else {
                throw invalid(path: path + [String(index), "installedVersions"])
            }
            for (versionIndex, version) in record.installedVersions.enumerated() {
                try validateVersion(
                    version,
                    path: path + [String(index), "installedVersions", String(versionIndex)]
                )
                if versionIndex > record.installedVersions.startIndex {
                    guard compareUTF8(record.installedVersions[versionIndex - 1], version) < 0 else {
                        throw invalid(
                            path: path + [String(index), "installedVersions", String(versionIndex)]
                        )
                    }
                }
            }
            try validateVersion(record.currentVersion, path: path + [String(index), "currentVersion"])
            if let pinnedVersion = record.pinnedVersion {
                try validateVersion(pinnedVersion, path: path + [String(index), "pinnedVersion"])
            }
            guard record.pinned == (record.pinnedVersion != nil) else {
                throw invalid(path: path + [String(index), "pinnedVersion"])
            }
        }
    }

    private static func validateCatalogueMetadata(
        _ records: [HomebrewInventoryCatalogueMetadataEntryV2]
    ) throws {
        guard records.count <= HomebrewInventoryLimits.maximumPackageRecords else { throw limit() }
        var previous = ""
        for (index, record) in records.enumerated() {
            guard record.identity.utf8.count <= 229,
                fullyMatches(record.identity, "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$"),
                !record.displayName.isEmpty,
                record.displayName.utf8.count <= CatalogueLimitsV1.displayNameUtf8BytesMaximum,
                record.description.map({ !$0.isEmpty && $0.utf8.count <= CatalogueLimitsV1.descriptionUtf8BytesMaximum }) ?? true,
                record.homepage.map({ !$0.isEmpty && $0.utf8.count <= CatalogueLimitsV1.homepageUtf8BytesMaximum }) ?? true,
                record.availableVersion.map({ !$0.isEmpty && $0.utf8.count <= CatalogueLimitsV1.availableVersionUtf8BytesMaximum }) ?? true,
                ["macos", "linux"].contains(record.availability.platform),
                ["arm64", "x86_64"].contains(record.availability.architecture),
                ["bottle", "no-bottle", "hard-refused"].contains(record.availability.status),
                record.availability.bottleTag == nil
                    || (record.availability.bottleTag!.utf8.count <= HomebrewInventoryLimits.maximumBottleTagAsciiBytes
                        && fullyMatches(record.availability.bottleTag!, "^[a-z0-9]+(?:_[a-z0-9]+)*$")),
                record.availability.bottleTag == nil || availabilityTagMatches(record.availability),
                (record.availability.status == "bottle") == (record.availability.bottleTag != nil),
                record.availability.status != "hard-refused" || (record.kind == .cask && record.availability.platform == "linux" && record.availability.bottleTag == nil),
                !(record.kind == .formula && record.availability.status == "hard-refused"),
                !(record.kind == .cask && record.availability.platform == "linux" && record.availability.status != "hard-refused")
            else { throw invalid(path: ["catalogueMetadata", String(index)]) }
            let order = record.kind.rawValue + "\u{0}" + record.identity
            guard order > previous else { throw invalid(path: ["catalogueMetadata", String(index)]) }
            previous = order
        }
    }

    /// Whether a well-formed tag names a bottle that the platform and architecture can pour. A macOS
    /// release name is not checked against a list, so a new release needs no protocol change.
    private static func availabilityTagMatches(_ availability: HomebrewInventoryCatalogueAvailabilityV2) -> Bool {
        guard let tag = availability.bottleTag, tag != "all" else { return true }
        if availability.platform == "linux" { return tag == availability.architecture + "_linux" }
        return availability.architecture == "arm64" && tag.hasPrefix("arm64_") && tag != "arm64_linux"
    }

    private static func validateIdentity(
        _ identity: HomebrewInventoryIdentityV1,
        expectedKind: HomebrewInventoryPackageKindV1
    ) throws {
        guard identity.kind == expectedKind else { throw invalid(path: ["identity", "kind"]) }
        try validateToken(identity.token, path: ["identity", "token"])
        if let tap = identity.tap {
            try validateNonemptyText(tap, path: ["identity", "tap"])
            let components = tap.split(separator: "/", omittingEmptySubsequences: false)
            guard components.count == 2, components.allSatisfy({ !$0.isEmpty }) else {
                throw invalid(path: ["identity", "tap"])
            }
        }
    }

    private static func validateToken(_ value: String, path: [String]) throws {
        try validateNonemptyText(value, path: path)
        guard !value.contains("/") else { throw invalid(path: path) }
    }

    private static func validateVersion(_ value: String, path: [String]) throws {
        try validateNonemptyText(value, path: path)
    }

    private static func validateVersionToken(_ value: String, path: [String]) throws {
        try validateNonemptyText(value, path: path)
        guard !value.unicodeScalars.contains(where: isUnicodeWhitespace) else {
            throw invalid(path: path)
        }
    }

    private static func validateNonemptyText(_ value: String, path: [String]) throws {
        guard !value.isEmpty else { throw invalid(path: path) }
        guard value.utf8.count <= HomebrewInventoryLimits.maximumStringUTF8Bytes else {
            throw limit(path: path)
        }
        guard
            !value.unicodeScalars.contains(where: { scalar in
                (0x00...0x1F).contains(scalar.value) || (0x7F...0x9F).contains(scalar.value)
            })
        else {
            throw invalid(path: path)
        }
    }

    private static func validateLicense(_ value: String, path: [String]) throws {
        guard value.utf8.count <= HomebrewInventoryLimits.maximumLicenseExpressionUTF8Bytes else {
            throw limit(path: path)
        }
        guard
            !value.unicodeScalars.contains(where: { scalar in
                (0x00...0x1F).contains(scalar.value) || (0x7F...0x9F).contains(scalar.value)
            })
        else {
            throw invalid(path: path)
        }
    }

    private static func compareIdentity(
        _ left: HomebrewInventoryIdentityV1,
        _ right: HomebrewInventoryIdentityV1
    ) -> Int {
        switch (left.tap, right.tap) {
        case (nil, .some):
            return -1
        case (.some, nil):
            return 1
        case (.some(let leftTap), .some(let rightTap)):
            let tapComparison = compareUTF8(leftTap, rightTap)
            if tapComparison != 0 { return tapComparison }
        case (nil, nil):
            break
        }
        return compareUTF8(left.token, right.token)
    }

    private static func compareUTF8(_ left: String, _ right: String) -> Int {
        left.utf8.lexicographicallyPrecedes(right.utf8)
            ? -1
            : right.utf8.lexicographicallyPrecedes(left.utf8) ? 1 : 0
    }

    private static func isCanonicalTimestamp(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 24,
            bytes[4] == 0x2D,
            bytes[7] == 0x2D,
            bytes[10] == 0x54,
            bytes[13] == 0x3A,
            bytes[16] == 0x3A,
            bytes[19] == 0x2E,
            bytes[23] == 0x5A,
            let year = decimal(bytes, 0, 4),
            let month = decimal(bytes, 5, 2),
            let day = decimal(bytes, 8, 2),
            let hour = decimal(bytes, 11, 2),
            let minute = decimal(bytes, 14, 2),
            let second = decimal(bytes, 17, 2),
            decimal(bytes, 20, 3) != nil,
            (1...12).contains(month),
            (0...23).contains(hour),
            (0...59).contains(minute),
            (0...59).contains(second)
        else {
            return false
        }
        let leap = year.isMultiple(of: 4) && (!year.isMultiple(of: 100) || year.isMultiple(of: 400))
        let monthLengths = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
        return day >= 1 && day <= monthLengths[month - 1]
    }

    private static func decimal(_ bytes: [UInt8], _ start: Int, _ count: Int) -> Int? {
        var result = 0
        for index in start..<(start + count) {
            guard (0x30...0x39).contains(bytes[index]) else { return nil }
            result = result * 10 + Int(bytes[index] - 0x30)
        }
        return result
    }

    private static func isUnicodeWhitespace(_ scalar: UnicodeScalar) -> Bool {
        switch scalar.value {
        case 0x0009...0x000D, 0x0020, 0x0085, 0x00A0, 0x1680,
            0x2000...0x200A, 0x2028...0x2029, 0x202F, 0x205F, 0x3000:
            true
        default:
            false
        }
    }

    private static func isCanonicalDigest(_ value: String) -> Bool {
        let bytes = Array(value.utf8)
        guard bytes.count == 43 else { return false }
        guard bytes.dropLast().allSatisfy(isBase64URLByte) else { return false }
        return [UInt8]("AEIMQUYcgkosw048".utf8).contains(bytes[42])
    }

    private static func isBase64URLByte(_ byte: UInt8) -> Bool {
        (0x41...0x5A).contains(byte)
            || (0x61...0x7A).contains(byte)
            || (0x30...0x39).contains(byte)
            || byte == 0x2D
            || byte == 0x5F
    }

    private static func invalid(path: [String] = []) -> HomebrewInventoryProtocolError {
        HomebrewInventoryProtocolError(.invalidContent, path: path)
    }

    private static func limit(path: [String] = []) -> HomebrewInventoryProtocolError {
        HomebrewInventoryProtocolError(.limitExceeded, path: path)
    }
}
