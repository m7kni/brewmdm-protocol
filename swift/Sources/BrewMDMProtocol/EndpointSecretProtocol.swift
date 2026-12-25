import Foundation

public enum EndpointSecretProtocolError: Error, Equatable, Sendable { case invalidProtocol }

public enum EndpointSecretProtocolV1 {
    private static let uuid = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$"
    private static let digest = "^[A-Za-z0-9_-]{43}$"
    private static let environmentName = "^[A-Za-z_][A-Za-z0-9_]*$"

    public static func decodeDelivery(_ data: Data) throws -> EndpointSecretDeliveryV1 {
        let object = try preflight(data)
        guard exact(object, ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "deliveryId", "bindings"]),
            let bindings = object["bindings"] as? [[String: Any]], !bindings.isEmpty,
            bindings.count <= EndpointSecretLimitsV1.deliverySecretsMaximum
        else { throw EndpointSecretProtocolError.invalidProtocol }
        for binding in bindings where !exact(binding, ["secretId", "revisionId", "environmentVariableName", "wrappedValue"]) { throw EndpointSecretProtocolError.invalidProtocol }
        let value: EndpointSecretDeliveryV1
        do { value = try JSONDecoder().decode(EndpointSecretDeliveryV1.self, from: data) } catch { throw EndpointSecretProtocolError.invalidProtocol }
        guard value.schemaId == EndpointSecretSchemaIDsV1.delivery, value.protocolVersion == 1,
            common(value.operationId, value.deliveryAttemptId, value.offerDigest, value.deliveryId)
        else { throw EndpointSecretProtocolError.invalidProtocol }
        var previous = ""
        for binding in value.bindings {
            guard match(binding.secretId, uuid), match(binding.revisionId, uuid),
                validName(binding.environmentVariableName), binding.environmentVariableName > previous,
                !binding.wrappedValue.isEmpty, !binding.wrappedValue.contains("\0"),
                binding.wrappedValue.utf8.count <= EndpointSecretLimitsV1.wrappedValueUtf8BytesMaximum
            else { throw EndpointSecretProtocolError.invalidProtocol }
            previous = binding.environmentVariableName
        }
        return value
    }

    public static func decodeReceipt(_ data: Data) throws -> EndpointSecretReceiptV1 {
        let object = try preflight(data)
        guard exact(object, ["schemaId", "protocolVersion", "operationId", "deliveryAttemptId", "offerDigest", "deliveryId", "bindings", "acceptedAt"]),
            let bindings = object["bindings"] as? [[String: Any]], !bindings.isEmpty,
            bindings.count <= EndpointSecretLimitsV1.deliverySecretsMaximum
        else { throw EndpointSecretProtocolError.invalidProtocol }
        for binding in bindings where !exact(binding, ["secretId", "revisionId", "environmentVariableName"]) { throw EndpointSecretProtocolError.invalidProtocol }
        let value: EndpointSecretReceiptV1
        do { value = try JSONDecoder().decode(EndpointSecretReceiptV1.self, from: data) } catch { throw EndpointSecretProtocolError.invalidProtocol }
        guard value.schemaId == EndpointSecretSchemaIDsV1.receipt, value.protocolVersion == 1,
            value.acceptedAt <= UInt64(EndpointSecretLimitsV1.maximumSafeInteger),
            common(value.operationId, value.deliveryAttemptId, value.offerDigest, value.deliveryId)
        else { throw EndpointSecretProtocolError.invalidProtocol }
        var previous = ""
        for binding in value.bindings {
            guard match(binding.secretId, uuid), match(binding.revisionId, uuid),
                validName(binding.environmentVariableName), binding.environmentVariableName > previous
            else { throw EndpointSecretProtocolError.invalidProtocol }
            previous = binding.environmentVariableName
        }
        return value
    }

    private static func preflight(_ data: Data) throws -> [String: Any] {
        do {
            try StrictJSONPreflight.validate(
                data, maximumBytes: EndpointSecretLimitsV1.outerIngressBytes, maximumNestingDepth: EndpointSecretLimitsV1.nestingDepth,
                maximumNodes: EndpointSecretLimitsV1.aggregateJsonNodes)
            guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw EndpointSecretProtocolError.invalidProtocol }
            return object
        } catch { throw EndpointSecretProtocolError.invalidProtocol }
    }
    private static func common(_ operation: String, _ attempt: String, _ offer: String, _ delivery: String) -> Bool {
        match(operation, uuid) && match(attempt, uuid) && match(offer, digest) && match(delivery, uuid)
    }
    private static func validName(_ value: String) -> Bool { value.utf8.count <= EndpointSecretLimitsV1.environmentVariableNameAsciiBytesMaximum && match(value, environmentName) }
    private static func exact(_ object: [String: Any], _ fields: [String]) -> Bool { Set(object.keys) == Set(fields) }
    private static func match(_ value: String, _ pattern: String) -> Bool { fullyMatches(value, pattern) }
}
