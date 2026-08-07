import CryptoKit
import Foundation

public enum EndpointUpdateProtocolError: Error, Equatable, Sendable {
  case invalidEnvelope
  case invalidSignature
}

public enum EndpointUpdateProtocolV1 {
  public static let manifestDomain = "brewmdm.endpoint-update-manifest"
  public static let rollbackDomain = "brewmdm.rollback-directive"

  public static func manifestSignedBytes(_ value: EndpointUpdateManifestV1) throws -> Data {
    guard validManifest(value, signature: false) else { throw EndpointUpdateProtocolError.invalidEnvelope }
    return try frame([
      Data(manifestDomain.utf8), Data([UInt8(EndpointUpdateLimitsV1.protocolVersion)]), try uuid(value.manifestId), Data(value.projectTrustRootId.utf8), Data(value.packageIdentifier.utf8), Data(value.developerTeamIdentifier.utf8), Data(value.releaseVersion.utf8), unsigned(value.packageSizeBytes), try digest(value.packageSha256), Data(value.compatibility.minimumAgentVersion.utf8), Data(value.compatibility.maximumAgentVersion.utf8), Data(value.compatibility.minimumMacOSVersion.utf8), Data(value.compatibility.maximumMacOSVersion.utf8), Data(value.channel.rawValue.utf8), Data(value.rolloutRing.rawValue.utf8), unsigned(value.rollbackFloor), unsigned(value.issuedAt), unsigned(value.expiresAt),
    ])
  }

  public static func rollbackDirectiveSignedBytes(_ value: RollbackDirectiveV1) throws -> Data {
    guard validRollback(value, signature: false) else { throw EndpointUpdateProtocolError.invalidEnvelope }
    return try frame([
      Data(rollbackDomain.utf8), Data([UInt8(EndpointUpdateLimitsV1.protocolVersion)]), try uuid(value.directiveId), Data(value.rollbackTrustRootId.utf8), try digest(value.fromManifestDigest), try digest(value.toManifestDigest), unsigned(value.rollbackFloor), unsigned(value.issuedAt), unsigned(value.expiresAt),
    ])
  }

  public static func manifestDigest(_ value: EndpointUpdateManifestV1) throws -> String {
    DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(Data(SHA256.hash(try manifestSignedBytes(value))))
  }

  public static func decodeManifest(_ data: Data) throws -> EndpointUpdateManifestV1 {
    do {
      try StrictJSONPreflight.validate(data, maximumBytes: Int(EndpointUpdateLimitsV1.outerIngressBytes), maximumNestingDepth: Int.max, maximumNodes: Int.max)
      guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any], exactKeys(object, ["schemaId", "protocolVersion", "manifestId", "projectTrustRootId", "packageIdentifier", "developerTeamIdentifier", "releaseVersion", "packageSizeBytes", "packageSha256", "compatibility", "channel", "rolloutRing", "rollbackFloor", "issuedAt", "expiresAt", "signature"]), let compatibility = object["compatibility"] as? [String: Any], exactKeys(compatibility, ["minimumAgentVersion", "maximumAgentVersion", "minimumMacOSVersion", "maximumMacOSVersion"]), let channel = EndpointUpdateChannelV1(rawValue: text(object["channel"])), let rolloutRing = EndpointUpdateRolloutRingV1(rawValue: text(object["rolloutRing"])) else { throw EndpointUpdateProtocolError.invalidEnvelope }
      let value = EndpointUpdateManifestV1(schemaId: text(object["schemaId"]), protocolVersion: integer(object["protocolVersion"]), manifestId: text(object["manifestId"]), projectTrustRootId: text(object["projectTrustRootId"]), packageIdentifier: text(object["packageIdentifier"]), developerTeamIdentifier: text(object["developerTeamIdentifier"]), releaseVersion: text(object["releaseVersion"]), packageSizeBytes: integer(object["packageSizeBytes"]), packageSha256: text(object["packageSha256"]), compatibility: EndpointUpdateCompatibilityV1(minimumAgentVersion: text(compatibility["minimumAgentVersion"]), maximumAgentVersion: text(compatibility["maximumAgentVersion"]), minimumMacOSVersion: text(compatibility["minimumMacOSVersion"]), maximumMacOSVersion: text(compatibility["maximumMacOSVersion"])), channel: channel, rolloutRing: rolloutRing, rollbackFloor: integer(object["rollbackFloor"]), issuedAt: integer(object["issuedAt"]), expiresAt: integer(object["expiresAt"]), signature: text(object["signature"]))
      guard validManifest(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
      return value
    } catch { throw EndpointUpdateProtocolError.invalidEnvelope }
  }

  public static func decodeRollbackDirective(_ data: Data) throws -> RollbackDirectiveV1 {
    do {
      try StrictJSONPreflight.validate(data, maximumBytes: Int(EndpointUpdateLimitsV1.outerIngressBytes), maximumNestingDepth: Int.max, maximumNodes: Int.max)
      guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any], exactKeys(object, ["schemaId", "protocolVersion", "directiveId", "rollbackTrustRootId", "fromManifestDigest", "toManifestDigest", "rollbackFloor", "issuedAt", "expiresAt", "signature"]) else { throw EndpointUpdateProtocolError.invalidEnvelope }
      let value = RollbackDirectiveV1(schemaId: text(object["schemaId"]), protocolVersion: integer(object["protocolVersion"]), directiveId: text(object["directiveId"]), rollbackTrustRootId: text(object["rollbackTrustRootId"]), fromManifestDigest: text(object["fromManifestDigest"]), toManifestDigest: text(object["toManifestDigest"]), rollbackFloor: integer(object["rollbackFloor"]), issuedAt: integer(object["issuedAt"]), expiresAt: integer(object["expiresAt"]), signature: text(object["signature"]))
      guard validRollback(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
      return value
    } catch { throw EndpointUpdateProtocolError.invalidEnvelope }
  }

  public static func verifyManifest(_ value: EndpointUpdateManifestV1) throws -> Bool {
    guard validManifest(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
    guard let root = projectReleaseRoot(value.projectTrustRootId, eligibility: "production"),
          EndpointUpdateTrustRootsV1.mode == "production"
    else { return false }
    return try verify(signature: value.signature, signedBytes: manifestSignedBytes(value), publicKey: root.publicKey)
  }

  public static func verifyRollbackDirective(_ value: RollbackDirectiveV1) throws -> Bool {
    guard validRollback(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
    guard let root = rollbackRoot(value.rollbackTrustRootId, eligibility: "production"),
          EndpointUpdateTrustRootsV1.mode == "production"
    else { return false }
    return try verify(signature: value.signature, signedBytes: rollbackDirectiveSignedBytes(value), publicKey: root.publicKey)
  }

  public static func verifyManifestTestVector(_ value: EndpointUpdateManifestV1) throws -> Bool {
    guard validManifest(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
    guard let root = projectReleaseRoot(value.projectTrustRootId, eligibility: "test-only"),
          EndpointUpdateTrustRootsV1.mode != "production"
    else { return false }
    return try verify(signature: value.signature, signedBytes: manifestSignedBytes(value), publicKey: root.publicKey)
  }

  public static func verifyRollbackDirectiveTestVector(_ value: RollbackDirectiveV1) throws -> Bool {
    guard validRollback(value, signature: true) else { throw EndpointUpdateProtocolError.invalidEnvelope }
    guard let root = rollbackRoot(value.rollbackTrustRootId, eligibility: "test-only"),
          EndpointUpdateTrustRootsV1.mode != "production"
    else { return false }
    return try verify(signature: value.signature, signedBytes: rollbackDirectiveSignedBytes(value), publicKey: root.publicKey)
  }

  private static func projectReleaseRoot(_ id: String, eligibility: String? = nil) -> EndpointUpdateTrustRootV1? {
    EndpointUpdateTrustRootsV1.projectReleaseRoots.first {
      $0.id == id && (eligibility == nil || $0.eligibility == eligibility)
    }
  }

  private static func rollbackRoot(_ id: String, eligibility: String? = nil) -> EndpointUpdateTrustRootV1? {
    EndpointUpdateTrustRootsV1.rollbackRoots.first {
      $0.id == id && (eligibility == nil || $0.eligibility == eligibility)
    }
  }

  private static func validManifest(_ value: EndpointUpdateManifestV1, signature: Bool) -> Bool {
    value.schemaId == "urn:brewmdm:protocol:endpoint-update-manifest:v1"
      && value.protocolVersion == EndpointUpdateLimitsV1.protocolVersion
      && validUUID(value.manifestId)
      && projectReleaseRoot(value.projectTrustRootId) != nil
      && valid(value.packageIdentifier, pattern: "^[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+$", maximum: EndpointUpdateLimitsV1.packageIdentifierUtf8Bytes)
      && valid(value.developerTeamIdentifier, pattern: "^[A-Z0-9]{10}$", maximum: EndpointUpdateLimitsV1.developerTeamIdentifierAsciiBytes)
      && validVersion(value.releaseVersion, maximum: EndpointUpdateLimitsV1.releaseVersionUtf8Bytes)
      && value.packageSizeBytes >= EndpointUpdateLimitsV1.minimumPackageSizeBytes
      && value.packageSizeBytes <= EndpointUpdateLimitsV1.maximumPackageSizeBytes
      && validDigest(value.packageSha256)
      && validVersion(value.compatibility.minimumAgentVersion, maximum: EndpointUpdateLimitsV1.compatibilityVersionUtf8Bytes)
      && validVersion(value.compatibility.maximumAgentVersion, maximum: EndpointUpdateLimitsV1.compatibilityVersionUtf8Bytes)
      && validVersion(value.compatibility.minimumMacOSVersion, maximum: EndpointUpdateLimitsV1.compatibilityVersionUtf8Bytes)
      && validVersion(value.compatibility.maximumMacOSVersion, maximum: EndpointUpdateLimitsV1.compatibilityVersionUtf8Bytes)
      && (value.channel == .stable || value.channel == .beta)
      && value.expiresAt > value.issuedAt && value.expiresAt <= EndpointUpdateLimitsV1.maximumSafeInteger
      && value.rollbackFloor <= EndpointUpdateLimitsV1.maximumSafeInteger
      && (value.rolloutRing == .canary || value.rolloutRing == .general)
      && (!signature || validSignature(value.signature))
  }

  private static func validRollback(_ value: RollbackDirectiveV1, signature: Bool) -> Bool {
    value.schemaId == "urn:brewmdm:protocol:rollback-directive:v1"
      && value.protocolVersion == EndpointUpdateLimitsV1.protocolVersion
      && validUUID(value.directiveId) && rollbackRoot(value.rollbackTrustRootId) != nil && validDigest(value.fromManifestDigest) && validDigest(value.toManifestDigest)
      && value.fromManifestDigest != value.toManifestDigest && value.expiresAt > value.issuedAt
      && value.expiresAt <= EndpointUpdateLimitsV1.maximumSafeInteger && value.rollbackFloor <= EndpointUpdateLimitsV1.maximumSafeInteger && (!signature || validSignature(value.signature))
  }

  private static func validUUID(_ value: String) -> Bool {
    valid(value, pattern: "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", maximum: EndpointUpdateLimitsV1.uuidTextBytes)
  }
  private static func exactKeys(_ object: [String: Any], _ expected: [String]) -> Bool { Set(object.keys) == Set(expected) }
  private static func text(_ value: Any?) -> String { value as? String ?? "" }
  private static func integer(_ value: Any?) -> UInt64 {
    guard let number = value as? NSNumber, String(cString: number.objCType) != "c", number.doubleValue.rounded() == number.doubleValue, number.doubleValue >= 0, number.doubleValue <= Double(EndpointUpdateLimitsV1.maximumSafeInteger) else { return UInt64.max }
    return number.uint64Value
  }
  private static func validVersion(_ value: String, maximum: Int) -> Bool { valid(value, pattern: "^[0-9A-Za-z][0-9A-Za-z.+_-]*$", maximum: maximum) }
  private static func valid(_ value: String, pattern: String, maximum: Int) -> Bool { value.lengthOfBytes(using: .utf8) <= maximum && value.range(of: pattern, options: .regularExpression) != nil && value.range(of: "^" + pattern + "$", options: .regularExpression) != nil }
  private static func validDigest(_ value: String) -> Bool { (try? DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(value, expectedByteCount: EndpointUpdateLimitsV1.digestBytes)) != nil }
  private static func validSignature(_ value: String) -> Bool { (try? DeviceAuthenticationProtocolV1.validateP1363Signature(value)) != nil }
  private static func digest(_ value: String) throws -> Data { try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(value, expectedByteCount: EndpointUpdateLimitsV1.digestBytes) }
  private static func uuid(_ value: String) throws -> Data { guard validUUID(value) else { throw EndpointUpdateProtocolError.invalidEnvelope }; var text = value; text.removeAll { $0 == "-" }; guard let data = Data(hex: text), data.count == EndpointUpdateLimitsV1.uuidBytes else { throw EndpointUpdateProtocolError.invalidEnvelope }; return data }
  private static func unsigned(_ value: UInt64) -> Data { var number = value.bigEndian; return Data(bytes: &number, count: EndpointUpdateLimitsV1.unsignedIntegerFrameBytes) }
  private static func frame(_ parts: [Data]) throws -> Data { guard parts.count == EndpointUpdateLimitsV1.endpointUpdateManifestSignedFrames || parts.count == EndpointUpdateLimitsV1.rollbackDirectiveSignedFrames else { throw EndpointUpdateProtocolError.invalidEnvelope }; var output = Data(); for part in parts { guard part.count <= UInt16.max else { throw EndpointUpdateProtocolError.invalidEnvelope }; var count = UInt16(part.count).bigEndian; output.append(Data(bytes: &count, count: 2)); output.append(part) }; return output }
  private static func verify(signature: String, signedBytes: Data, publicKey: String) throws -> Bool { let keyData = try DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey); let key = try P256.Signing.PublicKey(x963Representation: keyData); let p1363 = try P256.Signing.ECDSASignature(rawRepresentation: DeviceAuthenticationProtocolV1.validateP1363Signature(signature)); return key.isValidSignature(p1363, for: signedBytes) }
}

private extension Data {
  init?(hex: String) {
    guard hex.count.isMultiple(of: 2) else { return nil }
    var value = Data(); var index = hex.startIndex
    while index < hex.endIndex { let end = hex.index(index, offsetBy: 2); guard let byte = UInt8(hex[index..<end], radix: 16) else { return nil }; value.append(byte); index = end }
    self = value
  }
}
