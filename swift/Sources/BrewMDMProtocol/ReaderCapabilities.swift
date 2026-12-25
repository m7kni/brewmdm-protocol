import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

public struct ReaderCapabilityCandidateV1: Equatable, Sendable {
    public let deviceId: String
    public let keyId: String
    public let readerCapabilities: [String]?

    public init(deviceId: String, keyId: String, readerCapabilities: [String]? = nil) {
        self.deviceId = deviceId
        self.keyId = keyId
        self.readerCapabilities = readerCapabilities
    }
}

public enum ReaderCapabilitiesProtocolV1 {
    public static let upgradeSafetyReader = "upgrade-safety-reader/v1"
    public static let domain = "brewmdm.reader-capabilities/v1"

    public static func encode(_ value: ReaderCapabilityCandidateV1) throws -> Data {
        guard validUUID(value.deviceId), validUUID(value.keyId),
            validReaderCapabilitySet(value.readerCapabilities ?? [])
        else { throw DeviceAuthenticationProtocolError.invalidTransport }
        var object: [String: Any] = ["deviceId": value.deviceId, "keyId": value.keyId]
        if let capabilities = value.readerCapabilities, !capabilities.isEmpty {
            object["readerCapabilities"] = capabilities
        }
        return try JSONSerialization.data(withJSONObject: object, options: [.sortedKeys])
    }

    public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV1 {
        try StrictJSONPreflight.validate(
            data,
            maximumBytes: Int(DeviceAuthenticationV2Limits.authenticationIngressBytes),
            maximumNestingDepth: Int(DeviceAuthenticationV2Limits.nestingDepth),
            maximumNodes: Int(DeviceAuthenticationV2Limits.aggregateJsonNodes))
        guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
            Set(object.keys) == Set(["deviceId", "keyId"]) || Set(object.keys) == Set(["deviceId", "keyId", "readerCapabilities"]),
            let deviceId = object["deviceId"] as? String,
            let keyId = object["keyId"] as? String,
            validUUID(deviceId),
            validUUID(keyId)
        else { throw DeviceAuthenticationProtocolError.invalidTransport }

        guard let rawCapabilities = object["readerCapabilities"] else {
            return ReaderCapabilityCandidateV1(deviceId: deviceId, keyId: keyId)
        }
        guard let capabilities = rawCapabilities as? [String], !capabilities.isEmpty,
            validReaderCapabilitySet(capabilities)
        else { throw DeviceAuthenticationProtocolError.invalidTransport }
        return ReaderCapabilityCandidateV1(
            deviceId: deviceId, keyId: keyId, readerCapabilities: capabilities)
    }

    public static func digest(_ capabilities: [String]) throws -> String {
        guard validReaderCapabilitySet(capabilities) else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        var bytes = Data()
        for value in [domain] + capabilities {
            let valueBytes = Data(value.utf8)
            guard valueBytes.count <= Int(UInt16.max) else {
                throw DeviceAuthenticationProtocolError.invalidTransport
            }
            bytes.append(UInt8(valueBytes.count >> 8))
            bytes.append(UInt8(valueBytes.count & 0xff))
            bytes.append(valueBytes)
        }
        return SHA256.hash(bytes).map { String(format: "%02x", $0) }.joined()
    }

    private static func validUUID(_ value: String) -> Bool {
        guard let parsed = UUID(uuidString: value) else { return false }
        return parsed.uuidString.lowercased() == value
    }

    private static func validReaderCapabilitySet(_ capabilities: [String]) -> Bool {
        guard capabilities.count <= DeviceAuthenticationV2Limits.maximumReaderCapabilities else {
            return false
        }
        for (index, capability) in capabilities.enumerated() {
            guard capability == upgradeSafetyReader,
                index == 0 || capabilities[index - 1] < capability
            else { return false }
        }
        return true
    }
}
