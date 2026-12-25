import Foundation

extension ReaderCapabilityCandidateV11 {
    /// This constructs a claim only. Authentication must bind these exact bytes to the session.
    public init(deviceId: String, keyId: String) {
        self.init(
            schemaId: LinuxFormulaReaderV11.candidateSchemaId, deviceId: deviceId, keyId: keyId,
            readerCapabilities: LinuxFormulaReaderV11.readerSet)
    }
}

public enum ReaderCandidateCodecV11 {
    public static func validate(_ capabilities: [String]) throws {
        guard capabilities.count <= DeviceAuthenticationV2Limits.maximumReaderCapabilities,
            capabilities.map({ Data($0.utf8) }) == LinuxFormulaReaderV11.readerSet.map({ Data($0.utf8) })
        else { throw DeviceAuthenticationProtocolError.invalidTransport }
    }

    public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV11 {
        try V4JSON.preflight(
            data, bytes: Int(DeviceAuthenticationV2Limits.authenticationIngressBytes),
            depth: Int(DeviceAuthenticationV2Limits.nestingDepth),
            nodes: Int(DeviceAuthenticationV2Limits.aggregateJsonNodes), plainMemberNames: true)
        try V4JSON.Shape.object([
            "schemaId": .leaf, "deviceId": .leaf, "keyId": .leaf, "readerCapabilities": .array(.leaf),
        ]).validate(JSONSerialization.jsonObject(with: data))
        let value = try JSONDecoder().decode(ReaderCapabilityCandidateV11.self, from: data)
        guard value.schemaId.utf8.elementsEqual(LinuxFormulaReaderV11.candidateSchemaId.utf8) else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        try validate(value.readerCapabilities)
        for id in [value.deviceId, value.keyId] {
            _ = try V4JSON.uuid(id, byteCount: Int(DeviceAuthenticationV2Limits.uuidBytes))
        }
        return value
    }

    public static func encode(_ value: ReaderCapabilityCandidateV11) throws -> Data {
        let bytes = try V4JSON.canonical(V4JSON.object(value))
        _ = try decode(bytes)
        return bytes
    }

    public static func bodyDigest(_ data: Data) throws -> String {
        _ = try decode(data)
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(
            Data(BrewMDMCryptoSHA256.hash(data: data)))
    }

    public static func setDigest(_ capabilities: [String]) throws -> String {
        try validate(capabilities)
        let bytes = try V4JSON.frame(
            ([ReaderCapabilitiesProtocolV1.domain] + capabilities).map { Data($0.utf8) },
            lengthBytes: Int(DeviceAuthenticationV2Limits.frameLengthBytes))
        return BrewMDMCryptoSHA256.hash(data: bytes).map { String(format: "%02x", $0) }.joined()
    }
}
