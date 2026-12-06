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
    do {
      try validate(value)
      var object: [String: Any] = [
        "schemaId": value.schemaId, "deviceId": value.deviceId, "keyId": value.keyId,
      ]
      if let set = value.readerCapabilities, !set.isEmpty { object["readerCapabilities"] = set }
      let bytes = try V4JSON.canonical(object)
      _ = try decode(bytes)
      return bytes
    } catch { throw DeviceAuthenticationProtocolError.invalidTransport }
  }

  public static func decode(_ data: Data) throws -> ReaderCapabilityCandidateV2 {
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
      try validate(value)
      return value
    } catch { throw DeviceAuthenticationProtocolError.invalidTransport }
  }

  /// The legacy hex digest/domain is unchanged; only the new set validator differs.
  public static func digest(_ capabilities: [String]) throws -> String {
    guard validSet(capabilities) else { throw DeviceAuthenticationProtocolError.invalidTransport }
    let bytes = try V4JSON.frame(
      ([ReaderCapabilitiesProtocolV1.domain] + capabilities).map { Data($0.utf8) },
      lengthBytes: Int(DeviceAuthenticationV2Limits.frameLengthBytes))
    return SHA256.hash(bytes).map { String(format: "%02x", $0) }.joined()
  }

  /// Validate first, then hash the exact original bytes. Never reserialize a
  /// projection, normalize spelling/order, or invent a new proof framing domain.
  public static func bodyDigest(_ data: Data) throws -> String {
    _ = try decode(data)
    return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(data)))
  }

  private static func validate(_ value: ReaderCapabilityCandidateV2) throws {
    guard Data(value.schemaId.utf8) == Data(readerCapabilityCandidateSchemaIdV2.utf8),
      validSet(value.readerCapabilities ?? [])
    else { throw DeviceAuthenticationProtocolError.invalidTransport }
    _ = try V4JSON.uuid(value.deviceId, byteCount: Int(DeviceAuthenticationV2Limits.uuidBytes))
    _ = try V4JSON.uuid(value.keyId, byteCount: Int(DeviceAuthenticationV2Limits.uuidBytes))
  }

  private static func validSet(_ values: [String]) -> Bool {
    guard values.count <= DeviceAuthenticationV2Limits.maximumReaderCapabilities else {
      return false
    }
    let vocabulary = [
      ReaderCapabilitiesProtocolV1.upgradeSafetyReader, versionCeilingsEnforcementCapabilityV1,
      adminScriptPolicyCapabilityV1,
    ]
    .map { Data($0.utf8) }
    for (index, value) in values.enumerated() {
      let bytes = Data(value.utf8)
      guard vocabulary.contains(bytes),
        index == 0 || Data(values[index - 1].utf8).lexicographicallyPrecedes(bytes)
      else { return false }
    }
    return true
  }
}
