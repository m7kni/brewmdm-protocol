import Foundation

public enum RuntimeSurfaceStatusProtocolError: Error, Equatable, Sendable {
    case invalidEnvelope
}

extension RuntimeSurfaceStatusProtocolV1 {
    /// Decodes the original JSON bytes after strict structural and numeric preflight.
    /// JSONDecoder alone is not enough: it does not reject duplicate members before
    /// a later member overwrites an earlier one.
    public static func decode(_ data: Data) throws -> RuntimeSurfaceStatusV1 {
        do {
            try StrictJSONPreflight.validate(
                data,
                maximumBytes: maximumDocumentBytes,
                canonicalUnsignedIntegerMemberNames: [
                    Data("protocolVersion".utf8),
                    Data("reportedAtUnixMilliseconds".utf8),
                ]
            )
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                exactKeys(
                    object,
                    [
                        "schemaId", "protocolVersion", "state", "reportedAtUnixMilliseconds",
                    ])
            else { throw RuntimeSurfaceStatusProtocolError.invalidEnvelope }
            let value = try JSONDecoder().decode(RuntimeSurfaceStatusV1.self, from: data)
            guard value.schemaId == schemaId,
                value.protocolVersion == protocolVersion,
                value.reportedAtUnixMilliseconds <= maximumUnixMilliseconds
            else { throw RuntimeSurfaceStatusProtocolError.invalidEnvelope }
            return value
        } catch {
            throw RuntimeSurfaceStatusProtocolError.invalidEnvelope
        }
    }

    private static func exactKeys(_ object: [String: Any], _ keys: [String]) -> Bool {
        object.count == keys.count && keys.allSatisfy { object[$0] != nil }
    }
}
