import Foundation

/// Strict readers for definition file scopes and readings. A scope is not a command,
/// and a reading does not show that a title is installed or that an update may run.
public enum DefinitionFilesProtocolV1 {
    /// Decode one page of scopes. The caller must still check each root and path
    /// against its own fixed locations before it reads anything.
    public static func decodeScopePage(_ data: Data) throws -> DefinitionFileScopePageV1 {
        let object = try parse(
            data, maximumBytes: Int(Limits.scopePageBytes),
            members: ["schemaId", "protocolVersion", "scopes", "nextAfter"]
        )
        try checkHeader(object, schemaId: definitionFileScopePageSchemaIdV1)
        guard let entries = object["scopes"] as? [Any], entries.count <= Int(Limits.scopesPerPage)
        else { throw invalidRecord }
        let scopes = try entries.map { try decodeScope($0) }
        guard strictlyAscending(scopes.map { $0.itemId }), Set(scopes.map { $0.scopeId }).count == scopes.count
        else { throw invalidRecord }
        var nextAfter: String?
        if !(object["nextAfter"] is NSNull) {
            let cursor = try identifier(object["nextAfter"])
            if let last = scopes.last, cursor.utf8.lexicographicallyPrecedes(last.itemId.utf8) {
                throw invalidRecord
            }
            nextAfter = cursor
        }
        return DefinitionFileScopePageV1(
            schemaId: definitionFileScopePageSchemaIdV1, protocolVersion: Limits.formatVersion,
            scopes: scopes, nextAfter: nextAfter
        )
    }

    /// Decode one reading. A location that is left out had no regular file within the size bound.
    public static func decodeReceipt(_ data: Data) throws -> DefinitionFileReceiptV1 {
        let object = try parse(
            data, maximumBytes: Int(AuthLimits.authenticationIngressBytes),
            members: ["schemaId", "protocolVersion", "scopeId", "attemptId", "observedAt", "files"]
        )
        try checkHeader(object, schemaId: definitionFileReceiptSchemaIdV1)
        let scopeId = try identifier(object["scopeId"])
        let attemptId = try identifier(object["attemptId"])
        let observedAt = try unsigned(object["observedAt"], maximum: UInt64(AuthLimits.maximumUnixSeconds))
        guard let entries = object["files"] as? [Any], entries.count <= Int(Limits.filesPerScope)
        else { throw invalidRecord }
        let files = try entries.map { try decodeFile($0) }
        guard strictlyAscending(files.map { $0.path }) else { throw invalidRecord }
        return DefinitionFileReceiptV1(
            schemaId: definitionFileReceiptSchemaIdV1, protocolVersion: Limits.formatVersion,
            scopeId: scopeId, attemptId: attemptId, observedAt: observedAt, files: files
        )
    }

    private typealias Limits = DefinitionFilesLimitsV1
    private typealias AuthLimits = DeviceAuthenticationV2Limits
    private typealias Object = [String: Any]
    private enum DecodeError: Error { case invalidRecord }
    private static let invalidRecord = DecodeError.invalidRecord
    private static let rootPattern = "/(?:[A-Za-z0-9._ +-]+/)+"
    private static let pathPattern = "[A-Za-z0-9._ +-]+(?:/[A-Za-z0-9._ +-]+)*"

    private static func parse(_ data: Data, maximumBytes: Int, members: Set<String>) throws -> Object {
        do {
            // Check the original bytes before Foundation can merge member names or coerce numbers.
            try V4JSON.preflight(
                data, bytes: maximumBytes, depth: Int(AuthLimits.nestingDepth),
                nodes: Int(AuthLimits.aggregateJsonNodes),
                unsigned: ["protocolVersion", "observedAt", "issuedAt", "size"]
            )
            let value = try JSONSerialization.jsonObject(with: data)
            return try exact(value, members)
        } catch { throw invalidRecord }
    }

    private static func exact(_ value: Any, _ members: Set<String>) throws -> Object {
        guard let object = value as? Object, Set(object.keys) == members else { throw invalidRecord }
        return object
    }

    private static func checkHeader(_ object: Object, schemaId: String) throws {
        guard let schema = object["schemaId"] as? String, schema.utf8.elementsEqual(schemaId.utf8),
              object["protocolVersion"] as? UInt64 == Limits.formatVersion
        else { throw invalidRecord }
    }

    private static func decodeScope(_ value: Any) throws -> DefinitionFileScopeV1 {
        let object = try exact(
            value, ["scopeId", "itemId", "attemptId", "kind", "root", "paths", "issuedAt"]
        )
        guard let kind = object["kind"] as? String, kind.utf8.elementsEqual(definitionFilesScopeKindV1.utf8),
              let entries = object["paths"] as? [Any], !entries.isEmpty, entries.count <= Int(Limits.filesPerScope)
        else { throw invalidRecord }
        let paths = try entries.map { try relativePath($0) }
        guard strictlyAscending(paths) else { throw invalidRecord }
        let scopeId = try identifier(object["scopeId"])
        let itemId = try identifier(object["itemId"])
        let attemptId = try identifier(object["attemptId"])
        let root = try location(object["root"], maximum: Int(Limits.rootAsciiBytes), pattern: rootPattern)
        let issuedAt = try unsigned(object["issuedAt"], maximum: UInt64(AuthLimits.maximumUnixSeconds))
        return DefinitionFileScopeV1(
            scopeId: scopeId, itemId: itemId, attemptId: attemptId, kind: definitionFilesScopeKindV1,
            root: root, paths: paths, issuedAt: issuedAt
        )
    }

    private static func decodeFile(_ value: Any) throws -> DefinitionFileV1 {
        let object = try exact(value, ["path", "size", "sha256"])
        guard let digest = object["sha256"] as? String, fullyMatches(digest, "[0-9a-f]{64}")
        else { throw invalidRecord }
        let path = try relativePath(object["path"])
        let size = try unsigned(object["size"], maximum: Limits.fileSizeBytes)
        return DefinitionFileV1(path: path, size: size, sha256: digest)
    }

    private static func relativePath(_ value: Any?) throws -> String {
        try location(value, maximum: Int(Limits.pathAsciiBytes), pattern: pathPattern)
    }

    private static func location(_ value: Any?, maximum: Int, pattern: String) throws -> String {
        guard let text = value as? String, text.utf8.count <= maximum, fullyMatches(text, pattern),
              !text.split(separator: "/").contains(where: { $0 == "." || $0 == ".." })
        else { throw invalidRecord }
        return text
    }

    private static func identifier(_ value: Any?) throws -> String {
        guard let text = value as? String,
              fullyMatches(text, "[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}"),
              text != "00000000-0000-0000-0000-000000000000"
        else { throw invalidRecord }
        return text
    }

    private static func unsigned(_ value: Any?, maximum: UInt64) throws -> UInt64 {
        guard let number = value as? UInt64, number <= maximum else { throw invalidRecord }
        return number
    }

    private static func strictlyAscending(_ values: [String]) -> Bool {
        zip(values, values.dropFirst()).allSatisfy { $0.utf8.lexicographicallyPrecedes($1.utf8) }
    }
}
