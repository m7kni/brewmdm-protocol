import Foundation

enum HomebrewInventoryCanonicalWriter {
    static func write(
        _ content: HomebrewInventoryContentV2,
        collect: Bool = true
    ) throws -> Data {
        var writer = CanonicalJSONWriter(collect: collect)
        try writer.write(content)
        return writer.data
    }

    static func write(
        _ content: HomebrewInventoryContentV1,
        collect: Bool = true
    ) throws -> Data {
        var writer = CanonicalJSONWriter(collect: collect)
        try writer.write(content)
        return writer.data
    }
}

private struct CanonicalJSONWriter {
    private(set) var data = Data()
    private var byteCount = 0
    private let collect: Bool

    init(collect: Bool) {
        self.collect = collect
    }

    mutating func write(_ content: HomebrewInventoryContentV1) throws {
        try append(#"{"casks":"#)
        try write(content.casks)
        try append(",\"formulae\":")
        try write(content.formulae)
        try append(",\"hashRevision\":")
        try write(content.hashRevision)
        try append(",\"sourceFormat\":")
        try write(content.sourceFormat)
        try append("}")
    }

    mutating func write(_ content: HomebrewInventoryContentV2) throws {
        try append(#"{"catalogueMetadata":"#)
        try write(content.catalogueMetadata)
        try append(#","hashRevision":"#)
        try write(content.hashRevision)
        try append(",\"installed\":")
        try write(content.installed)
        try append(",\"outdated\":{\"casks\":")
        try write(content.outdated.casks)
        try append(",\"formulae\":")
        try write(content.outdated.formulae)
        try append(",\"sourceFormat\":")
        try write(content.outdated.sourceFormat)
        try append("}}")
    }

    private mutating func write(_ records: [HomebrewInventoryCatalogueMetadataEntryV2]) throws {
        try append("[")
        for (index, record) in records.enumerated() {
            if index > 0 { try append(",") }
            try append(#"{"availableVersion":"#)
            try write(record.availableVersion)
            try append(#","description":"#)
            try write(record.description)
            try append(#","displayName":"#)
            try write(record.displayName)
            try append(#","homepage":"#)
            try write(record.homepage)
            try append(#","identity":"#)
            try write(record.identity)
            try append(#","kind":"#)
            try write(record.kind.rawValue)
            try append("}")
        }
        try append("]")
    }

    private mutating func write(_ records: [HomebrewInventoryOutdatedRecordV2]) throws {
        try append("[")
        for (index, record) in records.enumerated() {
            if index > 0 { try append(",") }
            try append(#"{"currentVersion":"#)
            try write(record.currentVersion)
            try append(",\"identity\":")
            try write(record.identity)
            try append(",\"installedVersions\":")
            try write(record.installedVersions)
            try append(",\"pinned\":")
            try write(record.pinned)
            try append(",\"pinnedVersion\":")
            try write(record.pinnedVersion)
            try append("}")
        }
        try append("]")
    }

    private mutating func write(_ values: [String]) throws {
        try append("[")
        for (index, value) in values.enumerated() {
            if index > 0 { try append(",") }
            try write(value)
        }
        try append("]")
    }

    private mutating func write(_ formulae: [HomebrewInventoryFormulaV1]) throws {
        try append("[")
        for (index, formula) in formulae.enumerated() {
            if index > 0 { try append(",") }
            try append(#"{"identity":"#)
            try write(formula.identity)
            try append(",\"installed\":")
            try write(formula.installed)
            try append(",\"kegOnly\":")
            try write(formula.kegOnly)
            try append(",\"linkedVersion\":")
            try write(formula.linkedVersion)
            try append(",\"outdated\":")
            try write(formula.outdated)
            try append(",\"pinned\":")
            try write(formula.pinned)
            try append("}")
        }
        try append("]")
    }

    private mutating func write(_ casks: [HomebrewInventoryCaskV1]) throws {
        try append("[")
        for (index, cask) in casks.enumerated() {
            if index > 0 { try append(",") }
            try append(#"{"autoUpdates":"#)
            try write(cask.autoUpdates)
            try append(",\"identity\":")
            try write(cask.identity)
            try append(",\"installedVersion\":")
            try write(cask.installedVersion)
            try append(",\"outdated\":")
            try write(cask.outdated)
            try append(",\"pinned\":")
            try write(cask.pinned)
            try append(",\"pinnedVersion\":")
            try write(cask.pinnedVersion)
            try append("}")
        }
        try append("]")
    }

    private mutating func write(_ identity: HomebrewInventoryIdentityV1) throws {
        try append(#"{"kind":"#)
        try write(identity.kind.rawValue)
        try append(",\"tap\":")
        try write(identity.tap)
        try append(",\"token\":")
        try write(identity.token)
        try append("}")
    }

    private mutating func write(_ installed: [HomebrewInventoryInstalledVersionV1]) throws {
        try append("[")
        for (index, version) in installed.enumerated() {
            if index > 0 { try append(",") }
            try append(#"{"installedOnRequest":"#)
            try write(version.installedOnRequest)
            try append(",\"version\":")
            try write(version.version)
            try append("}")
        }
        try append("]")
    }

    private mutating func write(_ value: Bool) throws {
        try append(value ? "true" : "false")
    }

    private mutating func write(_ value: Bool?) throws {
        if let value { try write(value) } else { try append("null") }
    }

    private mutating func write(_ value: String?) throws {
        if let value { try write(value) } else { try append("null") }
    }

    private mutating func write(_ value: String) throws {
        try append("\"")
        var unescaped = Data()
        for byte in value.utf8 {
            switch byte {
            case 0x22:
                if !unescaped.isEmpty {
                    try append(unescaped)
                    unescaped.removeAll(keepingCapacity: true)
                }
                try append("\\\"")
            case 0x5C:
                if !unescaped.isEmpty {
                    try append(unescaped)
                    unescaped.removeAll(keepingCapacity: true)
                }
                try append("\\\\")
            default:
                unescaped.append(byte)
            }
        }
        if !unescaped.isEmpty { try append(unescaped) }
        try append("\"")
    }

    private mutating func append(_ value: String) throws {
        try append(Data(value.utf8))
    }

    private mutating func append(_ value: Data) throws {
        byteCount += value.count
        guard byteCount <= HomebrewInventoryLimits.maximumCanonicalContentBytes else {
            throw HomebrewInventoryProtocolError(.limitExceeded)
        }
        if collect { data.append(value) }
    }
}
