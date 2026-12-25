import Foundation

#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif

/// Tagged candidate data only. A successfully decoded set or digest is not an
/// authenticated session capability, actor identity, or execution authorization.
public enum ReaderCapabilitiesProtocolV2 {
    public static func encode(_ value: ReaderCapabilityCandidateV2) throws -> Data {
        try TaggedReaderCandidate.encode(value, schemaId: readerCapabilityCandidateSchemaIdV2)
    }

    public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV2 {
        try TaggedReaderCandidate.decode(data, schemaId: readerCapabilityCandidateSchemaIdV2)
    }

    public static func digest(_ capabilities: [String]) throws -> String {
        try TaggedReaderCandidate.digest(capabilities, schemaId: readerCapabilityCandidateSchemaIdV2)
    }

    public static func bodyDigest(_ data: Data) throws -> String {
        try TaggedReaderCandidate.bodyDigest(data, schemaId: readerCapabilityCandidateSchemaIdV2)
    }
}

/// Managed tap trust (effective-policy v8) reader advertisement. Validation does not
/// authenticate a session.
public enum ReaderCapabilitiesProtocolV3 {
    public static func encode(_ value: ReaderCapabilityCandidateV3) throws -> Data {
        try TaggedReaderCandidate.encode(
            ReaderCapabilityCandidateV2(
                schemaId: value.schemaId, deviceId: value.deviceId, keyId: value.keyId,
                readerCapabilities: value.readerCapabilities),
            schemaId: readerCapabilityCandidateSchemaIdV3)
    }

    public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV3 {
        let value = try TaggedReaderCandidate.decode(
            data, schemaId: readerCapabilityCandidateSchemaIdV3)
        return ReaderCapabilityCandidateV3(
            schemaId: value.schemaId, deviceId: value.deviceId, keyId: value.keyId,
            readerCapabilities: value.readerCapabilities)
    }

    public static func digest(_ capabilities: [String]) throws -> String {
        try TaggedReaderCandidate.digest(capabilities, schemaId: readerCapabilityCandidateSchemaIdV3)
    }

    public static func bodyDigest(_ data: Data) throws -> String {
        try TaggedReaderCandidate.bodyDigest(data, schemaId: readerCapabilityCandidateSchemaIdV3)
    }
}

/// Managed scripts (effective-policy v6) reader advertisement, added to the v3
/// vocabulary. Validation does not authenticate a session.
public enum ReaderCapabilitiesProtocolV4 {
    public static func encode(_ value: ReaderCapabilityCandidateV4) throws -> Data {
        try TaggedReaderCandidate.encode(
            ReaderCapabilityCandidateV2(
                schemaId: value.schemaId, deviceId: value.deviceId, keyId: value.keyId,
                readerCapabilities: value.readerCapabilities),
            schemaId: readerCapabilityCandidateSchemaIdV4)
    }

    public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV4 {
        let value = try TaggedReaderCandidate.decode(
            data, schemaId: readerCapabilityCandidateSchemaIdV4)
        return ReaderCapabilityCandidateV4(
            schemaId: value.schemaId, deviceId: value.deviceId, keyId: value.keyId,
            readerCapabilities: value.readerCapabilities)
    }

    public static func digest(_ capabilities: [String]) throws -> String {
        try TaggedReaderCandidate.digest(capabilities, schemaId: readerCapabilityCandidateSchemaIdV4)
    }

    public static func bodyDigest(_ data: Data) throws -> String {
        try TaggedReaderCandidate.bodyDigest(data, schemaId: readerCapabilityCandidateSchemaIdV4)
    }
}

/// Version-lock visibility reader advertisement. Validation does not authenticate a session.
public enum ReaderCapabilitiesProtocolV5 {
    public static func encode(_ value: ReaderCapabilityCandidateV5) throws -> Data {
        try TaggedReaderCandidate.encode(
            ReaderCapabilityCandidateV2(
                schemaId: value.schemaId, deviceId: value.deviceId, keyId: value.keyId,
                readerCapabilities: value.readerCapabilities),
            schemaId: readerCapabilityCandidateSchemaIdV5)
    }

    public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV5 {
        let value = try TaggedReaderCandidate.decode(data, schemaId: readerCapabilityCandidateSchemaIdV5)
        guard let capabilities = value.readerCapabilities else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        return ReaderCapabilityCandidateV5(
            schemaId: value.schemaId, deviceId: value.deviceId, keyId: value.keyId,
            readerCapabilities: capabilities)
    }

    /// Digests also accept valid earlier sets, without adding a tag or lock token.
    public static func digest(_ capabilities: [String]) throws -> String {
        try TaggedReaderCandidate.digest(capabilities, schemaId: readerCapabilityCandidateSchemaIdV5)
    }

    public static func bodyDigest(_ data: Data) throws -> String {
        try TaggedReaderCandidate.bodyDigest(data, schemaId: readerCapabilityCandidateSchemaIdV5)
    }
}

/// Local Homebrew writes reader advertisement. A claim is not authenticated here.
public enum ReaderCapabilitiesProtocolV6 {
    public static func encode(_ value: ReaderCapabilityCandidateV6) throws -> Data {
        try TaggedReaderCandidate.encode(
            ReaderCapabilityCandidateV2(
                schemaId: value.schemaId, deviceId: value.deviceId, keyId: value.keyId,
                readerCapabilities: value.readerCapabilities),
            schemaId: readerCapabilityCandidateSchemaIdV6)
    }

    public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV6 {
        let value = try TaggedReaderCandidate.decode(data, schemaId: readerCapabilityCandidateSchemaIdV6)
        guard let capabilities = value.readerCapabilities else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        return ReaderCapabilityCandidateV6(
            schemaId: value.schemaId, deviceId: value.deviceId, keyId: value.keyId,
            readerCapabilities: capabilities)
    }

    public static func digest(_ capabilities: [String]) throws -> String {
        try TaggedReaderCandidate.digest(capabilities, schemaId: readerCapabilityCandidateSchemaIdV6)
    }

    public static func bodyDigest(_ data: Data) throws -> String {
        try TaggedReaderCandidate.bodyDigest(data, schemaId: readerCapabilityCandidateSchemaIdV6)
    }
}

private enum TaggedReaderCandidate {
    static func encode(_ value: ReaderCapabilityCandidateV2, schemaId: String) throws -> Data {
        do {
            try validate(value, schemaId: schemaId)
            var object: [String: Any] = [
                "schemaId": value.schemaId, "deviceId": value.deviceId, "keyId": value.keyId,
            ]
            if let set = value.readerCapabilities, !set.isEmpty { object["readerCapabilities"] = set }
            let bytes = try V4JSON.canonical(object)
            _ = try decode(bytes, schemaId: schemaId)
            return bytes
        } catch { throw DeviceAuthenticationProtocolError.invalidTransport }
    }

    static func decode(_ data: Data, schemaId: String) throws -> ReaderCapabilityCandidateV2 {
        do {
            try V4JSON.preflight(
                data, bytes: Int(DeviceAuthenticationV2Limits.authenticationIngressBytes),
                depth: Int(DeviceAuthenticationV2Limits.nestingDepth),
                nodes: Int(DeviceAuthenticationV2Limits.aggregateJsonNodes))
            try V4JSON.Shape.object(
                [
                    "schemaId": .leaf, "deviceId": .leaf, "keyId": .leaf,
                    "readerCapabilities": .array(.leaf),
                ], optional: ["readerCapabilities"]
            ).validate(JSONSerialization.jsonObject(with: data))
            let value = try JSONDecoder().decode(ReaderCapabilityCandidateV2.self, from: data)
            guard value.readerCapabilities == nil || !value.readerCapabilities!.isEmpty else {
                throw DeviceAuthenticationProtocolError.invalidTransport
            }
            try validate(value, schemaId: schemaId)
            return value
        } catch { throw DeviceAuthenticationProtocolError.invalidTransport }
    }

    static func digest(_ capabilities: [String], schemaId: String) throws -> String {
        guard validSet(capabilities, schemaId: schemaId) else {
            throw DeviceAuthenticationProtocolError.invalidTransport
        }
        let bytes = try V4JSON.frame(
            ([ReaderCapabilitiesProtocolV1.domain] + capabilities).map { Data($0.utf8) },
            lengthBytes: Int(DeviceAuthenticationV2Limits.frameLengthBytes))
        return SHA256.hash(bytes).map { String(format: "%02x", $0) }.joined()
    }

    /// Validate first, then hash the exact original bytes. Never reserialize a
    /// projection, normalize spelling/order, or invent a new proof framing domain.
    static func bodyDigest(_ data: Data, schemaId: String) throws -> String {
        _ = try decode(data, schemaId: schemaId)
        return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(data)))
    }

    private static func validate(_ value: ReaderCapabilityCandidateV2, schemaId: String) throws {
        let capabilities = value.readerCapabilities ?? []
        guard Data(value.schemaId.utf8) == Data(schemaId.utf8),
            validSet(capabilities, schemaId: schemaId),
            schemaId != readerCapabilityCandidateSchemaIdV5
                || capabilities.contains(VersionLockProtocolV1.capability),
            schemaId != readerCapabilityCandidateSchemaIdV6
                || capabilities.contains(localHomebrewWritesReaderCapabilityV1)
        else { throw DeviceAuthenticationProtocolError.invalidTransport }
        _ = try V4JSON.uuid(value.deviceId, byteCount: Int(DeviceAuthenticationV2Limits.uuidBytes))
        _ = try V4JSON.uuid(value.keyId, byteCount: Int(DeviceAuthenticationV2Limits.uuidBytes))
    }

    private static func validSet(_ values: [String], schemaId: String) -> Bool {
        guard values.count <= DeviceAuthenticationV2Limits.maximumReaderCapabilities else {
            return false
        }
        var vocabulary = [
            ReaderCapabilitiesProtocolV1.upgradeSafetyReader, versionCeilingsEnforcementCapabilityV1,
        ]
        if schemaId == readerCapabilityCandidateSchemaIdV3
            || schemaId == readerCapabilityCandidateSchemaIdV4
            || schemaId == readerCapabilityCandidateSchemaIdV5
            || schemaId == readerCapabilityCandidateSchemaIdV6
        {
            vocabulary.append(managedTapTrustReaderCapabilityV1)
        }
        if schemaId == readerCapabilityCandidateSchemaIdV4
            || schemaId == readerCapabilityCandidateSchemaIdV5
            || schemaId == readerCapabilityCandidateSchemaIdV6
        {
            vocabulary.append(managedScriptsReaderCapabilityV2)
        }
        if schemaId == readerCapabilityCandidateSchemaIdV5 || schemaId == readerCapabilityCandidateSchemaIdV6 {
            vocabulary.append(VersionLockProtocolV1.capability)
        }
        if schemaId == readerCapabilityCandidateSchemaIdV6 {
            vocabulary.append(localHomebrewWritesReaderCapabilityV1)
        }
        let allowedBytes = vocabulary.map { Data($0.utf8) }
        for (index, value) in values.enumerated() {
            let bytes = Data(value.utf8)
            guard allowedBytes.contains(bytes),
                index == 0 || Data(values[index - 1].utf8).lexicographicallyPrecedes(bytes)
            else { return false }
        }
        return true
    }
}
