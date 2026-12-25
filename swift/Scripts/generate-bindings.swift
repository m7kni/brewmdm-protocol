#!/usr/bin/env swift
import Foundation

struct Property {
    let name: String
    let type: String
    let decodedType: String
    let isNullable: Bool
    let defaultValue: String?

    init(_ name: String, _ type: String, decodedType: String? = nil, nullable: Bool = false, defaultValue: String? = nil) {
        self.name = name
        self.type = type
        self.decodedType = decodedType ?? type
        isNullable = nullable
        self.defaultValue = defaultValue
    }
}

struct Model {
    let name: String
    let properties: [Property]
}

let models = [
    Model(
        name: "HomebrewInventoryIdentityV1",
        properties: [
            .init("kind", "HomebrewInventoryPackageKindV1"),
            .init("tap", "String?", decodedType: "String", nullable: true),
            .init("token", "String"),
        ]),
    Model(
        name: "HomebrewInventoryInstalledVersionV1",
        properties: [
            .init("version", "String"),
            .init("installedOnRequest", "Bool"),
        ]),
    Model(
        name: "HomebrewInventoryFormulaV1",
        properties: [
            .init("identity", "HomebrewInventoryIdentityV1"),
            .init("installed", "[HomebrewInventoryInstalledVersionV1]"),
            .init("linkedVersion", "String?", decodedType: "String", nullable: true),
            .init("kegOnly", "Bool"),
            .init("pinned", "Bool"),
            .init("outdated", "Bool"),
            .init("license", "String?", decodedType: "String", nullable: true, defaultValue: "nil"),
            .init("licenseTruncated", "Bool", defaultValue: "false"),
        ]),
    Model(
        name: "HomebrewInventoryCaskV1",
        properties: [
            .init("identity", "HomebrewInventoryIdentityV1"),
            .init("installedVersion", "String"),
            .init("pinned", "Bool"),
            .init("pinnedVersion", "String?", decodedType: "String", nullable: true),
            .init("autoUpdates", "Bool?", decodedType: "Bool", nullable: true),
            .init("outdated", "Bool"),
        ]),
    Model(
        name: "HomebrewInventoryContentV1",
        properties: [
            .init("hashRevision", "String"),
            .init("sourceFormat", "String"),
            .init("formulae", "[HomebrewInventoryFormulaV1]"),
            .init("casks", "[HomebrewInventoryCaskV1]"),
        ]),
    Model(
        name: "HomebrewInventorySourceVersionsV1",
        properties: [
            .init("homebrewVersion", "String"),
            .init("workbrewVersion", "String?", decodedType: "String", nullable: true),
        ]),
    Model(
        name: "HomebrewInventoryMetadataV1",
        properties: [
            .init("collectedAt", "String"),
            .init("agentVersion", "String"),
            .init("sourceVersions", "HomebrewInventorySourceVersionsV1"),
        ]),
    Model(
        name: "HomebrewInventorySnapshotV1",
        properties: [
            .init("collectedAt", "String"),
            .init("agentVersion", "String"),
            .init("sourceVersions", "HomebrewInventorySourceVersionsV1"),
            .init("content", "HomebrewInventoryContentV1"),
            .init("contentHash", "String"),
        ]),
    Model(
        name: "HomebrewInventoryOutdatedRecordV2",
        properties: [
            .init("identity", "HomebrewInventoryIdentityV1"),
            .init("installedVersions", "[String]"),
            .init("currentVersion", "String"),
            .init("pinned", "Bool"),
            .init("pinnedVersion", "String?", decodedType: "String", nullable: true),
        ]),
    Model(
        name: "HomebrewInventoryOutdatedProjectionV2",
        properties: [
            .init("sourceFormat", "String"),
            .init("formulae", "[HomebrewInventoryOutdatedRecordV2]"),
            .init("casks", "[HomebrewInventoryOutdatedRecordV2]"),
        ]),
    Model(
        name: "HomebrewInventoryCatalogueMetadataEntryV2",
        properties: [
            .init("kind", "HomebrewInventoryPackageKindV1"),
            .init("identity", "String"),
            .init("displayName", "String"),
            .init("description", "String?", decodedType: "String", nullable: true),
            .init("homepage", "String?", decodedType: "String", nullable: true),
            .init("availableVersion", "String?", decodedType: "String", nullable: true),
            .init("availability", "HomebrewInventoryCatalogueAvailabilityV2"),
        ]),
    Model(
        name: "HomebrewInventoryCatalogueAvailabilityV2",
        properties: [
            .init("platform", "String"),
            .init("architecture", "String"),
            .init("status", "String"),
            .init("bottleTag", "String?", decodedType: "String", nullable: true),
        ]),
    Model(
        name: "HomebrewInventoryContentV2",
        properties: [
            .init("hashRevision", "String"),
            .init("installed", "HomebrewInventoryContentV1"),
            .init("outdated", "HomebrewInventoryOutdatedProjectionV2"),
            .init("catalogueMetadata", "[HomebrewInventoryCatalogueMetadataEntryV2]"),
        ]),
    Model(
        name: "HomebrewInventorySnapshotV2",
        properties: [
            .init("collectedAt", "String"),
            .init("agentVersion", "String"),
            .init("endpointUpdateVariant", "EndpointUpdateVariantV1"),
            .init("sourceVersions", "HomebrewInventorySourceVersionsV1"),
            .init("content", "HomebrewInventoryContentV2"),
            .init("contentHash", "String"),
        ]),
]

let arguments = Array(CommandLine.arguments.dropFirst())
guard arguments.first == "--check" || arguments.first == "--write" else {
    fatalError("usage: generate-bindings.swift (--check|--write) --repository-root PATH")
}
guard let rootFlag = arguments.firstIndex(of: "--repository-root"),
    arguments.indices.contains(rootFlag + 1)
else {
    fatalError("--repository-root PATH is required")
}

let mode = arguments[0]
let root = URL(fileURLWithPath: arguments[rootFlag + 1], isDirectory: true)
let schemaPaths = [
    "schema/homebrew-inventory-content.v1.schema.json",
    "schema/homebrew-inventory-metadata.v1.schema.json",
    "schema/homebrew-inventory-snapshot.v1.schema.json",
    "schema/homebrew-inventory-content.v2.schema.json",
    "schema/homebrew-inventory-snapshot.v2.schema.json",
]
let schemaData = try schemaPaths.map { path in
    try Data(contentsOf: root.appendingPathComponent(path))
}
let schemas = try zip(schemaPaths, schemaData).map { path, data -> [String: Any] in
    guard let schema = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
        fatalError("\(path) is not a JSON object")
    }
    return schema
}

try validateSchemaSurface(schemas)
let schemaFingerprint = fingerprint(schemaData)
let bindings = renderBindings(schemaFingerprint: schemaFingerprint, models: models)

let limitsData = try Data(
    contentsOf: root.appendingPathComponent("schema/protocol-limits.v1.json")
)
guard let limits = try JSONSerialization.jsonObject(with: limitsData) as? [String: Any] else {
    fatalError("schema/protocol-limits.v1.json is not a JSON object")
}
let generatedConstants = try renderConstants(
    schemaFingerprint: schemaFingerprint,
    limitsFingerprint: fingerprint([limitsData]),
    schemas: schemas,
    limits: limits
)

let outputs = [
    (
        root.appendingPathComponent(
            "swift/Sources/BrewMDMProtocol/Generated/HomebrewInventoryV1.swift"
        ),
        bindings
    ),
    (
        root.appendingPathComponent(
            "swift/Sources/BrewMDMProtocol/Generated/ProtocolConstants.swift"
        ),
        generatedConstants
    ),
]

for (path, expected) in outputs {
    if mode == "--write" {
        try Data(expected.utf8).write(to: path, options: .atomic)
    } else {
        let current = try? String(contentsOf: path, encoding: .utf8)
        guard current == expected else {
            FileHandle.standardError.write(
                Data("generated Swift binding is stale: \(path.path)\n".utf8)
            )
            exit(1)
        }
    }
}

func validateSchemaSurface(_ schemas: [[String: Any]]) throws {
    let expectedIDs = [
        "urn:brewmdm:protocol:homebrew-inventory-content:v1",
        "urn:brewmdm:protocol:homebrew-inventory-metadata:v1",
        "urn:brewmdm:protocol:homebrew-inventory-snapshot:v1",
        "urn:brewmdm:protocol:homebrew-inventory-content:v2",
        "urn:brewmdm:protocol:homebrew-inventory-snapshot:v2",
    ]
    guard schemas.compactMap({ $0["$id"] as? String }) == expectedIDs else {
        fatalError("unexpected protocol schema identifiers")
    }

    let expectedRootProperties: [Set<String>] = [
        ["hashRevision", "sourceFormat", "formulae", "casks"],
        ["collectedAt", "agentVersion", "sourceVersions"],
        ["collectedAt", "agentVersion", "sourceVersions", "content", "contentHash"],
        ["hashRevision", "installed", "outdated", "catalogueMetadata"],
        ["collectedAt", "agentVersion", "endpointUpdateVariant", "sourceVersions", "content", "contentHash"],
    ]
    for (schema, expected) in zip(schemas, expectedRootProperties) {
        guard let properties = schema["properties"] as? [String: Any],
            Set(properties.keys) == expected,
            Set(schema["required"] as? [String] ?? []) == expected,
            schema["additionalProperties"] as? Bool == false
        else {
            fatalError("unsupported root schema shape")
        }
    }

    guard let snapshotV2Definitions = schemas[4]["$defs"] as? [String: Any],
        let endpointUpdateVariant = snapshotV2Definitions["endpointUpdateVariant"] as? [String: Any],
        endpointUpdateVariant["type"] as? String == "string",
        endpointUpdateVariant["enum"] as? [String] == ["test", "production"]
    else {
        fatalError("unsupported endpoint update variant vocabulary")
    }

    guard let contentProperties = schemas[0]["properties"] as? [String: Any],
        let hashRevision = contentProperties["hashRevision"] as? [String: Any],
        hashRevision["const"] as? String == "brewmdm.homebrew-inventory-content/v1.2",
        let sourceFormat = contentProperties["sourceFormat"] as? [String: Any],
        sourceFormat["const"] as? String == "homebrew-info-json-v2"
    else {
        fatalError("unsupported content revision or source format")
    }

    guard let definitions = schemas[0]["$defs"] as? [String: Any] else {
        fatalError("content definitions are missing")
    }
    let expectedDefinitions: [String: Set<String>] = [
        "formulaIdentity": ["kind", "tap", "token"],
        "caskIdentity": ["kind", "tap", "token"],
        "installedVersion": ["version", "installedOnRequest"],
        "formula": ["identity", "installed", "linkedVersion", "kegOnly", "pinned", "outdated", "license", "licenseTruncated"],
        "cask": ["identity", "installedVersion", "pinned", "pinnedVersion", "autoUpdates", "outdated"],
    ]
    for (name, expected) in expectedDefinitions {
        guard let definition = definitions[name] as? [String: Any],
            let properties = definition["properties"] as? [String: Any],
            Set(properties.keys) == expected,
            Set(definition["required"] as? [String] ?? []) == expected,
            definition["additionalProperties"] as? Bool == false
        else {
            fatalError("unsupported schema definition: \(name)")
        }
    }

    guard let contentV2Definitions = schemas[3]["$defs"] as? [String: Any],
        let catalogueMetadata = contentV2Definitions["catalogueMetadataEntry"] as? [String: Any],
        let catalogueProperties = catalogueMetadata["properties"] as? [String: Any],
        Set(catalogueProperties.keys) == ["kind", "identity", "displayName", "description", "homepage", "availableVersion", "availability"],
        Set(catalogueMetadata["required"] as? [String] ?? []) == Set(catalogueProperties.keys),
        catalogueMetadata["additionalProperties"] as? Bool == false,
        let availability = catalogueProperties["availability"] as? [String: Any],
        let availabilityProperties = availability["properties"] as? [String: Any],
        Set(availabilityProperties.keys) == ["platform", "architecture", "status", "bottleTag"],
        Set(availability["required"] as? [String] ?? []) == Set(availabilityProperties.keys),
        availability["additionalProperties"] as? Bool == false,
        (availabilityProperties["platform"] as? [String: Any])?["enum"] as? [String] == ["macos", "linux"],
        (availabilityProperties["architecture"] as? [String: Any])?["enum"] as? [String] == ["arm64", "x86_64"],
        (availabilityProperties["status"] as? [String: Any])?["enum"] as? [String] == ["bottle", "no-bottle", "hard-refused"],
        (availabilityProperties["bottleTag"] as? [String: Any])?["type"] as? [String] == ["string", "null"],
        (availabilityProperties["bottleTag"] as? [String: Any])?["pattern"] as? String == "^(?:all|arm64_[a-z0-9]+(?:_[a-z0-9]+)*|x86_64_linux)$"
    else {
        fatalError("unsupported catalogue availability schema")
    }
}

func renderBindings(schemaFingerprint: String, models: [Model]) -> String {
    var output = """
        // Generated by Scripts/generate-bindings.swift. Do not edit by hand.
        // schema-fingerprint: \(schemaFingerprint)

        import Foundation

        public enum HomebrewInventoryPackageKindV1: String, Codable, Sendable {
            case formula
            case cask
        }

        """
    for (index, model) in models.enumerated() {
        output += render(model)
        if index != models.indices.last { output += "\n" }
    }
    output += """

        private struct AnyCodingKey: CodingKey {
            let stringValue: String
            let intValue: Int?

            init?(stringValue: String) {
                self.stringValue = stringValue
                intValue = nil
            }

            init?(intValue: Int) {
                stringValue = String(intValue)
                self.intValue = intValue
            }
        }

        private extension Decoder {
            func strictContainer<Key>(keyedBy type: Key.Type) throws -> KeyedDecodingContainer<Key>
            where Key: CodingKey & CaseIterable, Key.AllCases: Collection {
                let allValues = try container(keyedBy: AnyCodingKey.self)
                let expected = Set(Key.allCases.map(\\.stringValue))
                let actual = Set(allValues.allKeys.map(\\.stringValue))
                if let unknown = allValues.allKeys.first(where: { !expected.contains($0.stringValue) }) {
                    throw DecodingError.dataCorrupted(
                        .init(
                            codingPath: codingPath + [unknown],
                            debugDescription: "Unknown object member \\(unknown.stringValue)"
                        )
                    )
                }
                if actual != expected {
                    throw DecodingError.dataCorrupted(
                        .init(codingPath: codingPath, debugDescription: "Missing required object member")
                    )
                }
                return try container(keyedBy: type)
            }
        }
        """
    return output + "\n"
}

func render(_ model: Model) -> String {
    var output = "public struct \(model.name): Codable, Equatable, Sendable {\n"
    for property in model.properties {
        output += "    public var \(property.name): \(property.type)\n"
    }
    output += "\n    public init(\n"
    for (index, property) in model.properties.enumerated() {
        let comma = index == model.properties.indices.last ? "" : ","
        let defaultValue = property.defaultValue.map { " = \($0)" } ?? ""
        output += "        \(property.name): \(property.type)\(defaultValue)\(comma)\n"
    }
    output += "    ) {\n"
    for property in model.properties {
        output += "        self.\(property.name) = \(property.name)\n"
    }
    output += "    }\n\n"
    output += "    private enum CodingKeys: String, CodingKey, CaseIterable {\n"
    for property in model.properties { output += "        case \(property.name)\n" }
    output += "    }\n\n"
    output += "    public init(from decoder: any Decoder) throws {\n"
    output += "        let values = try decoder.strictContainer(keyedBy: CodingKeys.self)\n"
    for property in model.properties {
        let method = property.isNullable ? "decodeIfPresent" : "decode"
        output += "        \(property.name) = try values.\(method)(\(property.decodedType).self, forKey: .\(property.name))\n"
    }
    output += "    }\n"
    if model.properties.contains(where: \.isNullable) {
        output += "\n    public func encode(to encoder: any Encoder) throws {\n"
        output += "        var values = encoder.container(keyedBy: CodingKeys.self)\n"
        for property in model.properties {
            output += "        try values.encode(\(property.name), forKey: .\(property.name))\n"
        }
        output += "    }\n"
    }
    return output + "}\n"
}

func renderConstants(
    schemaFingerprint: String,
    limitsFingerprint: String,
    schemas: [[String: Any]],
    limits: [String: Any]
) throws -> String {
    guard let stringBytes = limits["stringUtf8Bytes"] as? Int,
        let licenseExpressionBytes = limits["licenseExpressionUtf8Bytes"] as? Int,
        let bottleTagBytes = limits["bottleTagAsciiBytes"] as? Int,
        let packages = limits["packageRecords"] as? Int,
        let perFormula = limits["installedVersionsPerFormula"] as? Int,
        let installed = limits["installedVersionRecords"] as? Int,
        let canonical = limits["canonicalContentBytes"] as? Int,
        let futureSkew = limits["futureSkewSeconds"] as? Int,
        let depth = limits["nestingDepth"] as? Int,
        let nodes = limits["aggregateJsonNodes"] as? Int,
        let ingress = limits["ingressBytes"] as? [String: Any],
        let content = ingress["content"] as? Int,
        let metadata = ingress["metadata"] as? Int,
        let snapshot = ingress["snapshot"] as? Int,
        let snapshotV2 = ingress["snapshotV2"] as? Int
    else {
        fatalError("unsupported protocol limits document")
    }
    guard let contentID = schemas[0]["$id"] as? String,
        let metadataID = schemas[1]["$id"] as? String,
        let snapshotID = schemas[2]["$id"] as? String,
        let contentProperties = schemas[0]["properties"] as? [String: Any],
        let hashProperty = contentProperties["hashRevision"] as? [String: Any],
        let hashRevision = hashProperty["const"] as? String,
        let sourceProperty = contentProperties["sourceFormat"] as? [String: Any],
        let sourceFormat = sourceProperty["const"] as? String,
        let contentV2ID = schemas[3]["$id"] as? String,
        let snapshotV2ID = schemas[4]["$id"] as? String,
        let contentV2Properties = schemas[3]["properties"] as? [String: Any],
        let hashV2Property = contentV2Properties["hashRevision"] as? [String: Any],
        let hashRevisionV2 = hashV2Property["const"] as? String,
        let contentV2Definitions = schemas[3]["$defs"] as? [String: Any],
        let outdatedProjection = contentV2Definitions["outdatedProjection"] as? [String: Any],
        let outdatedProperties = outdatedProjection["properties"] as? [String: Any],
        let outdatedSourceProperty = outdatedProperties["sourceFormat"] as? [String: Any],
        let outdatedSourceFormat = outdatedSourceProperty["const"] as? String
    else {
        fatalError("unsupported protocol constants")
    }
    return """
        // Generated by Scripts/generate-bindings.swift. Do not edit by hand.
        // schema-fingerprint: \(schemaFingerprint)
        // limits-fingerprint: \(limitsFingerprint)

        public enum HomebrewInventoryProtocolV1 {
            public static let contentSchemaID = "\(contentID)"
            public static let metadataSchemaID = "\(metadataID)"
            public static let snapshotSchemaID = "\(snapshotID)"
            public static let contentHashRevision = "\(hashRevision)"
            public static let sourceFormat = "\(sourceFormat)"
        }

        public enum HomebrewInventoryProtocolV2 {
            public static let contentSchemaID = "\(contentV2ID)"
            public static let snapshotSchemaID = "\(snapshotV2ID)"
            public static let contentHashRevision = "\(hashRevisionV2)"
            public static let outdatedSourceFormat = "\(outdatedSourceFormat)"
        }

        public enum HomebrewInventoryLimits {
            public static let maximumContentEncodedBytes = \(content)
            public static let maximumMetadataEncodedBytes = \(metadata)
            public static let maximumSnapshotEncodedBytes = \(snapshot)
            public static let maximumSnapshotV2EncodedBytes = \(snapshotV2)
            public static let futureSkewSeconds = \(futureSkew)
            public static let maximumJSONNestingDepth = \(depth)
            public static let maximumJSONNodes = \(nodes)
            public static let maximumStringUTF8Bytes = \(stringBytes)
            public static let maximumLicenseExpressionUTF8Bytes = \(licenseExpressionBytes)
            public static let maximumBottleTagAsciiBytes = \(bottleTagBytes)
            public static let maximumPackageRecords = \(packages)
            public static let maximumInstalledVersionsPerFormula = \(perFormula)
            public static let maximumInstalledVersionRecords = \(installed)
            public static let maximumCanonicalContentBytes = \(canonical)
        }

        """
}

func fingerprint(_ documents: [Data]) -> String {
    var hash: UInt64 = 0xCBF2_9CE4_8422_2325
    for document in documents {
        for byte in document {
            hash ^= UInt64(byte)
            hash &*= 0x100_0000_01B3
        }
        hash ^= 0xFF
        hash &*= 0x100_0000_01B3
    }
    return String(format: "%016llx", hash)
}
