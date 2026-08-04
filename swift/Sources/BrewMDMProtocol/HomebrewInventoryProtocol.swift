import Foundation

public struct HomebrewInventoryProtocolError: Error, Equatable, Sendable {
    public enum Code: String, Codable, Sendable {
        case invalidJSON = "invalid-json"
        case duplicateKey = "duplicate-key"
        case limitExceeded = "limit-exceeded"
        case invalidContent = "invalid-content"
        case digestMismatch = "digest-mismatch"
    }

    public let code: Code
    public let path: [String]

    public init(_ code: Code, path: [String] = []) {
        self.code = code
        self.path = path
    }
}

extension HomebrewInventoryProtocolError: CustomStringConvertible {
    public var description: String {
        let suffix = path.isEmpty ? "" : " at \(path.joined(separator: "."))"
        return "Homebrew inventory \(code.rawValue)\(suffix)"
    }
}

public enum HomebrewInventoryConformance {
    public static func decodeContent(from data: Data) throws -> HomebrewInventoryContentV1 {
        try decode(
            HomebrewInventoryContentV1.self,
            from: data,
            maximumBytes: HomebrewInventoryLimits.maximumContentEncodedBytes,
            validate: validate
        )
    }

    public static func decodeMetadata(from data: Data) throws -> HomebrewInventoryMetadataV1 {
        try decode(
            HomebrewInventoryMetadataV1.self,
            from: data,
            maximumBytes: HomebrewInventoryLimits.maximumMetadataEncodedBytes,
            validate: validate
        )
    }

    public static func decodeSnapshot(from data: Data) throws -> HomebrewInventorySnapshotV1 {
        try decode(
            HomebrewInventorySnapshotV1.self,
            from: data,
            maximumBytes: HomebrewInventoryLimits.maximumSnapshotEncodedBytes,
            validate: verify
        )
    }

    public static func decodeSnapshotV2(from data: Data) throws -> HomebrewInventorySnapshotV2 {
        try decode(
            HomebrewInventorySnapshotV2.self,
            from: data,
            maximumBytes: HomebrewInventoryLimits.maximumSnapshotV2EncodedBytes,
            validate: verify
        )
    }

    /// Validates an already-decoded value. This is not a wire-ingress API and does not
    /// apply the encoded-byte, duplicate-member, nesting-depth, or aggregate-node limits.
    public static func validate(_ content: HomebrewInventoryContentV1) throws {
        try HomebrewInventoryValidator.validate(content)
    }

    public static func validate(_ content: HomebrewInventoryContentV2) throws {
        try HomebrewInventoryValidator.validate(content)
    }

    /// Validates an already-decoded value. This is not a wire-ingress API and does not
    /// apply the encoded-byte, duplicate-member, nesting-depth, or aggregate-node limits.
    public static func validate(_ metadata: HomebrewInventoryMetadataV1) throws {
        try HomebrewInventoryValidator.validate(metadata)
    }

    /// Validates an already-decoded value. This is not a wire-ingress API and does not
    /// apply the encoded-byte, duplicate-member, nesting-depth, or aggregate-node limits.
    public static func validate(_ snapshot: HomebrewInventorySnapshotV1) throws {
        try HomebrewInventoryValidator.validate(snapshot)
    }

    public static func validate(_ snapshot: HomebrewInventorySnapshotV2) throws {
        try HomebrewInventoryValidator.validate(snapshot)
    }

    public static func canonicalBytes(for content: HomebrewInventoryContentV1) throws -> Data {
        try HomebrewInventoryValidator.validate(content, checkCanonicalSize: false)
        return try HomebrewInventoryCanonicalWriter.write(content)
    }

    public static func canonicalBytes(for content: HomebrewInventoryContentV2) throws -> Data {
        try HomebrewInventoryValidator.validate(content, checkCanonicalSize: false)
        return try HomebrewInventoryCanonicalWriter.write(content)
    }

    public static func contentHash(for content: HomebrewInventoryContentV1) throws -> String {
        let digest = SHA256.hash(try canonicalBytes(for: content))
        return Base64URL.encode(digest)
    }

    public static func contentHash(for content: HomebrewInventoryContentV2) throws -> String {
        let digest = SHA256.hash(try canonicalBytes(for: content))
        return Base64URL.encode(digest)
    }

    public static func verify(_ snapshot: HomebrewInventorySnapshotV1) throws {
        try validate(snapshot)
        guard try contentHash(for: snapshot.content) == snapshot.contentHash else {
            throw HomebrewInventoryProtocolError(.digestMismatch, path: ["contentHash"])
        }
    }

    public static func verify(_ snapshot: HomebrewInventorySnapshotV2) throws {
        try validate(snapshot)
        guard try contentHash(for: snapshot.content) == snapshot.contentHash else {
            throw HomebrewInventoryProtocolError(.digestMismatch, path: ["contentHash"])
        }
    }

    private static func decode<Value: Decodable>(
        _ type: Value.Type,
        from data: Data,
        maximumBytes: Int,
        validate: (Value) throws -> Void
    ) throws -> Value {
        try StrictJSONPreflight.validate(data, maximumBytes: maximumBytes)
        do {
            let value = try JSONDecoder().decode(type, from: data)
            try validate(value)
            return value
        } catch let error as HomebrewInventoryProtocolError {
            throw error
        } catch {
            throw HomebrewInventoryProtocolError(.invalidContent)
        }
    }
}
