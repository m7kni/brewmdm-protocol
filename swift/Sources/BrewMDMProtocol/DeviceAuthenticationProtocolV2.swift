#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public enum DeviceAuthenticationProofKindV2: String, Sendable {
  case enrollmentKeyPossession = "enrollment-key-possession"
  case deviceSession = "device-session"
}

public struct DeviceAuthenticationSignedEnvelopeV2: Equatable, Sendable {
  public let protocolVersion: UInt8 = UInt8(DeviceAuthenticationV2Limits.protocolVersion)
  public var instanceId: String
  public var proofKind: DeviceAuthenticationProofKindV2
  public var challenge: String
  public var challengeId: String
  public var deviceId: String
  public var keyId: String
  public var method: String
  public var registeredRoute: String
  public var issuedAt: UInt64
  public var expiresAt: UInt64
  public var bodyDigest: String

  public init(
    instanceId: String, proofKind: DeviceAuthenticationProofKindV2, challenge: String,
    challengeId: String, deviceId: String, keyId: String, method: String,
    registeredRoute: String, issuedAt: UInt64, expiresAt: UInt64, bodyDigest: String
  ) {
    self.instanceId = instanceId
    self.proofKind = proofKind
    self.challenge = challenge
    self.challengeId = challengeId
    self.deviceId = deviceId
    self.keyId = keyId
    self.method = method
    self.registeredRoute = registeredRoute
    self.issuedAt = issuedAt
    self.expiresAt = expiresAt
    self.bodyDigest = bodyDigest
  }
}

public enum DeviceAuthenticationProtocolV2 {
  public static let domain = "brewmdm.device-authentication"
  private static let p256Order = hexData(
    "ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551")
  private static let p256LowSMaximum = hexData(
    "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8")

  private static func hexData(_ value: String) -> Data {
    Data(stride(from: 0, to: value.count, by: 2).map {
      UInt8(value[value.index(value.startIndex, offsetBy: $0)...value.index(value.startIndex, offsetBy: $0 + 1)], radix: 16)!
    })
  }

  public static func encodeCanonicalBase64URL(_ bytes: Data) -> String {
    bytes.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  public static func decodeCanonicalBase64URL(
    _ value: String, expectedByteCount: Int
  ) throws -> Data {
    guard !value.isEmpty,
      value.utf8.allSatisfy({
        ($0 >= 0x41 && $0 <= 0x5A) || ($0 >= 0x61 && $0 <= 0x7A)
          || ($0 >= 0x30 && $0 <= 0x39) || $0 == 0x2D || $0 == 0x5F
      })
    else { throw DeviceAuthenticationProtocolError.invalidBase64URL }
    let remainder = value.utf8.count % 4
    guard remainder != 1 else { throw DeviceAuthenticationProtocolError.invalidBase64URL }
    let translated = value
      .replacingOccurrences(of: "-", with: "+")
      .replacingOccurrences(of: "_", with: "/")
      + String(repeating: "=", count: (4 - remainder) % 4)
    guard let decoded = Data(base64Encoded: translated), decoded.count == expectedByteCount,
      encodeCanonicalBase64URL(decoded) == value
    else { throw DeviceAuthenticationProtocolError.invalidBase64URL }
    return decoded
  }

  @discardableResult
  public static func validateP256PublicKey(_ value: String) throws -> Data {
    let bytes = try decodeCanonicalBase64URL(
      value, expectedByteCount: Int(DeviceAuthenticationV2Limits.publicKeyBytes))
    guard bytes.first == 0x04 else { throw DeviceAuthenticationProtocolError.invalidPublicKey }
    do {
      _ = try P256.Signing.PublicKey(x963Representation: bytes)
    } catch {
      throw DeviceAuthenticationProtocolError.invalidPublicKey
    }
    return bytes
  }

  @discardableResult
  public static func validateP1363Signature(_ value: String) throws -> Data {
    let bytes = try decodeCanonicalBase64URL(
      value, expectedByteCount: Int(DeviceAuthenticationV2Limits.signatureBytes))
    guard bytes.count > 0, bytes.count.isMultiple(of: 2) else {
      throw DeviceAuthenticationProtocolError.invalidSignature
    }
    let half = bytes.count / 2
    guard p256Order.count == half, p256LowSMaximum.count == half else {
      throw DeviceAuthenticationProtocolError.invalidSignature
    }
    let r = bytes.prefix(half), s = bytes.suffix(half)
    guard !r.allSatisfy({ $0 == 0 }), compareUnsigned(r, p256Order) < 0,
      !s.allSatisfy({ $0 == 0 }), compareUnsigned(s, p256Order) < 0,
      compareUnsigned(s, p256LowSMaximum) <= 0
    else { throw DeviceAuthenticationProtocolError.invalidSignature }
    return bytes
  }

  public static func normalizeP1363Signature(_ value: String) throws -> String {
    var bytes = try decodeCanonicalBase64URL(
      value, expectedByteCount: Int(DeviceAuthenticationV2Limits.signatureBytes))
    guard bytes.count > 0, bytes.count.isMultiple(of: 2) else {
      throw DeviceAuthenticationProtocolError.invalidSignature
    }
    let half = bytes.count / 2
    guard p256Order.count == half, p256LowSMaximum.count == half else {
      throw DeviceAuthenticationProtocolError.invalidSignature
    }
    let r = bytes.prefix(half), s = bytes.suffix(half)
    guard !r.allSatisfy({ $0 == 0 }), compareUnsigned(r, p256Order) < 0,
      !s.allSatisfy({ $0 == 0 }), compareUnsigned(s, p256Order) < 0
    else { throw DeviceAuthenticationProtocolError.invalidSignature }
    if compareUnsigned(s, p256LowSMaximum) > 0 {
      bytes.replaceSubrange(half..<bytes.count, with: subtractUnsigned(p256Order, Data(s)))
    }
    let encoded = encodeCanonicalBase64URL(bytes)
    _ = try validateP1363Signature(encoded)
    return encoded
  }

  public static func buildSignedBytes(_ envelope: DeviceAuthenticationSignedEnvelopeV2) throws -> Data {
    try validate(envelope)
    return try frame([
      Data(domain.utf8), Data([envelope.protocolVersion]), try uuid(envelope.instanceId),
      Data(envelope.proofKind.rawValue.utf8),
      try decodeCanonicalBase64URL(
        envelope.challenge, expectedByteCount: Int(DeviceAuthenticationV2Limits.challengeBytes)),
      try uuid(envelope.challengeId), try uuid(envelope.deviceId), try uuid(envelope.keyId),
      Data(envelope.method.utf8), Data(envelope.registeredRoute.utf8), try uint64(envelope.issuedAt),
      try uint64(envelope.expiresAt),
      try decodeCanonicalBase64URL(
        envelope.bodyDigest, expectedByteCount: Int(DeviceAuthenticationV2Limits.digestBytes)),
    ])
  }

  public static func parseSignedBytes(_ bytes: Data) throws -> DeviceAuthenticationSignedEnvelopeV2 {
    var reader = V2FrameReader(bytes)
    let frames = try (0..<Int(DeviceAuthenticationV2Limits.signedFrames)).map { _ in try reader.next() }
    guard reader.atEnd, try ascii(frames[0]) == domain,
      frames[1] == Data([UInt8(DeviceAuthenticationV2Limits.protocolVersion)]),
      let kind = DeviceAuthenticationProofKindV2(rawValue: try ascii(frames[3]))
    else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    let envelope = DeviceAuthenticationSignedEnvelopeV2(
      instanceId: try uuidText(frames[2]), proofKind: kind,
      challenge: try fixed(frames[4], Int(DeviceAuthenticationV2Limits.challengeBytes)),
      challengeId: try uuidText(frames[5]), deviceId: try uuidText(frames[6]),
      keyId: try uuidText(frames[7]), method: try ascii(frames[8]),
      registeredRoute: try ascii(frames[9]), issuedAt: try readUInt64(frames[10]),
      expiresAt: try readUInt64(frames[11]),
      bodyDigest: try fixed(frames[12], Int(DeviceAuthenticationV2Limits.digestBytes)))
    try validate(envelope)
    return envelope
  }

  public static func verifySignature(
    publicKey: String, signature: String, envelope: DeviceAuthenticationSignedEnvelopeV2
  ) throws -> Bool {
    let key = try P256.Signing.PublicKey(
      x963Representation: validateP256PublicKey(publicKey))
    let signature = try P256.Signing.ECDSASignature(
      rawRepresentation: validateP1363Signature(signature))
    return key.isValidSignature(signature, for: try buildSignedBytes(envelope))
  }

  public static func isFresh(
    _ envelope: DeviceAuthenticationSignedEnvelopeV2, serverUnixSeconds: UInt64
  ) throws -> Bool {
    try validate(envelope)
    guard serverUnixSeconds <= DeviceAuthenticationV2Limits.maximumUnixSeconds else {
      throw DeviceAuthenticationProtocolError.invalidEnvelope
    }
    return serverUnixSeconds >= envelope.issuedAt && serverUnixSeconds < envelope.expiresAt
  }

  public static func envelope(from value: [String: Any]) throws -> DeviceAuthenticationSignedEnvelopeV2 {
    guard let instanceId = value["instanceId"] as? String,
      let proofKind = value["proofKind"] as? String,
      let kind = DeviceAuthenticationProofKindV2(rawValue: proofKind),
      let challenge = value["challenge"] as? String,
      let challengeId = value["challengeId"] as? String,
      let deviceId = value["deviceId"] as? String,
      let keyId = value["keyId"] as? String,
      let method = value["method"] as? String,
      let route = value["registeredRoute"] as? String,
      let issuedAt = jsonUInt64(value["issuedAt"]),
      let expiresAt = jsonUInt64(value["expiresAt"]),
      let digest = value["bodyDigest"] as? String
    else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    let envelope = DeviceAuthenticationSignedEnvelopeV2(
      instanceId: instanceId, proofKind: kind, challenge: challenge, challengeId: challengeId,
      deviceId: deviceId, keyId: keyId, method: method, registeredRoute: route,
      issuedAt: issuedAt, expiresAt: expiresAt, bodyDigest: digest)
    try validate(envelope)
    return envelope
  }

  /// Decodes a complete v2 enrollment transport message before application processing.
  /// The encoded-byte, UTF-8, duplicate-key, nesting, and aggregate-node checks run first.
  public static func decodeEnrollmentTransport(_ data: Data) throws -> [String: Any] {
    let value = try decodeTransportJSON(
      data, maximumBytes: DeviceAuthenticationV2Limits.enrollmentIngressBytes)
    do {
      try validateEnrollmentTransport(value)
    } catch {
      throw DeviceAuthenticationProtocolError.invalidTransport
    }
    return value
  }

  /// Decodes a complete v2 device-authentication transport message before application processing.
  /// The encoded-byte, UTF-8, duplicate-key, nesting, and aggregate-node checks run first.
  public static func decodeAuthenticationTransport(_ data: Data) throws -> [String: Any] {
    let value = try decodeTransportJSON(
      data, maximumBytes: DeviceAuthenticationV2Limits.authenticationIngressBytes)
    do {
      try validateAuthenticationTransport(value)
    } catch {
      throw DeviceAuthenticationProtocolError.invalidTransport
    }
    return value
  }

  private static func validate(_ value: DeviceAuthenticationSignedEnvelopeV2) throws {
    _ = try uuid(value.instanceId)
    _ = try decodeCanonicalBase64URL(
      value.challenge, expectedByteCount: Int(DeviceAuthenticationV2Limits.challengeBytes))
    _ = try uuid(value.challengeId); _ = try uuid(value.deviceId); _ = try uuid(value.keyId)
    let method = Array(value.method.utf8), route = Array(value.registeredRoute.utf8)
    guard method.count <= DeviceAuthenticationV2Limits.methodAsciiBytes,
      !method.isEmpty, method.allSatisfy({ $0 >= 65 && $0 <= 90 }),
      route.count <= DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes, !route.isEmpty,
      value.method == "POST", value.expiresAt > value.issuedAt,
      value.issuedAt <= DeviceAuthenticationV2Limits.maximumUnixSeconds,
      value.expiresAt <= DeviceAuthenticationV2Limits.maximumUnixSeconds
    else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    let expectedRoute = value.proofKind == .enrollmentKeyPossession
      ? "/agent/v1/enrollment/complete" : "/agent/v1/authentication/session"
    guard value.registeredRoute == expectedRoute else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    _ = try decodeCanonicalBase64URL(
      value.bodyDigest, expectedByteCount: Int(DeviceAuthenticationV2Limits.digestBytes))
  }

  private static func compareUnsigned(_ left: Data.SubSequence, _ right: Data) -> Int {
    for (a, b) in zip(left, right) {
      if a != b { return a < b ? -1 : 1 }
    }
    return left.count == right.count ? 0 : left.count < right.count ? -1 : 1
  }

  private static func subtractUnsigned(_ left: Data, _ right: Data) -> Data {
    var result = Array(left)
    let rightBytes = Array(right)
    var borrow = 0
    for index in result.indices.reversed() {
      let difference = Int(result[index]) - Int(rightBytes[index]) - borrow
      if difference < 0 {
        result[index] = UInt8(difference + 256)
        borrow = 1
      } else {
        result[index] = UInt8(difference)
        borrow = 0
      }
    }
    precondition(borrow == 0)
    return Data(result)
  }

  private static func decodeTransportJSON(_ data: Data, maximumBytes: Int) throws -> [String: Any] {
    guard data.count <= maximumBytes else { throw DeviceAuthenticationProtocolError.limitExceeded }
    guard String(data: data, encoding: .utf8) != nil else {
      throw DeviceAuthenticationProtocolError.invalidJSON
    }
    var preflight = DeviceAuthenticationV2JSONPreflight(bytes: Array(data))
    try preflight.parseDocument()
    let decoded: Any
    do {
      decoded = try JSONSerialization.jsonObject(with: data)
    } catch {
      throw DeviceAuthenticationProtocolError.invalidJSON
    }
    guard let object = decoded as? [String: Any] else {
      throw DeviceAuthenticationProtocolError.invalidTransport
    }
    return object
  }

  private static func validateEnrollmentTransport(_ value: [String: Any]) throws {
    let type = try text(value, "messageType", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes)
    guard integer(value, "protocolVersion") == UInt64(DeviceAuthenticationV2Limits.protocolVersion) else {
      throw DeviceAuthenticationProtocolError.invalidTransport
    }
    switch type {
    case "interactive-claim-initiation":
      try exactKeys(value, [
        "messageType", "protocolVersion", "endpointUpdateVariant", "proposedDeviceName",
        "proposedPlacement", "publicKey",
      ])
      guard ["test", "production"].contains(
        try text(value, "endpointUpdateVariant", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes))
      else { throw DeviceAuthenticationProtocolError.invalidTransport }
      _ = try text(value, "proposedDeviceName", maximumBytes: DeviceAuthenticationV2Limits.deviceNameUtf8Bytes)
      try nullableText(value, "proposedPlacement", maximumBytes: DeviceAuthenticationV2Limits.placementUtf8Bytes)
      _ = try validateP256PublicKey(
        text(value, "publicKey", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes))
    case "interactive-claim-created":
      try exactKeys(value, [
        "messageType", "protocolVersion", "claimId", "claimSecret", "locatorCode", "verificationUri", "expiresAt",
      ] + enrollmentProofKeys(expiry: "challengeExpiresAt"))
      try uuid(value, "claimId")
      _ = try decodeCanonicalBase64URL(
        text(value, "claimSecret", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
        expectedByteCount: Int(DeviceAuthenticationV2Limits.credentialBytes))
      try validateLocatorCode(value)
      guard isVerificationURI(try text(value, "verificationUri", maximumBytes: DeviceAuthenticationV2Limits.verificationUriUtf8Bytes)) else {
        throw DeviceAuthenticationProtocolError.invalidTransport
      }
      _ = try unix(value, "expiresAt")
      try validateEnrollmentProof(value, expiry: "challengeExpiresAt")
    case "claim-consumption-challenge":
      try exactKeys(value, ["messageType", "protocolVersion", "claimId"] + enrollmentProofKeys(expiry: "challengeExpiresAt"))
      try uuid(value, "claimId")
      try validateEnrollmentProof(value, expiry: "challengeExpiresAt")
    case "interactive-claim-status":
      try exactKeys(value, ["messageType", "protocolVersion", "claimId", "status", "expiresAt"])
      try uuid(value, "claimId")
      guard ["pending", "approved", "rejected", "expired", "consumed"].contains(
        try text(value, "status", maximumBytes: DeviceAuthenticationV2Limits.methodAsciiBytes))
      else { throw DeviceAuthenticationProtocolError.invalidTransport }
      _ = try unix(value, "expiresAt")
    case "owner-approval-projection":
      try exactKeys(value, [
        "messageType", "protocolVersion", "claimId", "locatorCode", "instanceId", "deviceId", "keyId",
        "keyFingerprint", "approvedDeviceName", "approvedPlacement", "expiresAt",
      ])
      for key in ["claimId", "instanceId", "deviceId", "keyId"] { try uuid(value, key) }
      _ = try decodeCanonicalBase64URL(
        text(value, "keyFingerprint", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
        expectedByteCount: Int(DeviceAuthenticationV2Limits.digestBytes))
      try validateLocatorCode(value)
      _ = try text(value, "approvedDeviceName", maximumBytes: DeviceAuthenticationV2Limits.deviceNameUtf8Bytes)
      try nullableText(value, "approvedPlacement", maximumBytes: DeviceAuthenticationV2Limits.placementUtf8Bytes)
      _ = try unix(value, "expiresAt")
    case "enrollment-completion":
      try exactKeys(value, [
        "messageType", "protocolVersion", "claimId", "claimSecret", "challengeId", "deviceId", "keyId", "signature",
      ])
      for key in ["claimId", "challengeId", "deviceId", "keyId"] { try uuid(value, key) }
      _ = try decodeCanonicalBase64URL(
        text(value, "claimSecret", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
        expectedByteCount: Int(DeviceAuthenticationV2Limits.credentialBytes))
      _ = try validateP1363Signature(
        text(value, "signature", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes))
    case "preauthorized-claim-initiation", "preauthorized-claim-created", "preauthorized-claim-refused", "preauthorized-prepare-initiation", "preauthorized-prepare-created", "preauthorized-reconciliation-request", "preauthorized-reconciliation-disposition":
      do { try PreauthorisedEnrollmentProtocolV2.validateEnrollmentTransport(value) } catch { throw DeviceAuthenticationProtocolError.invalidTransport }
    default:
      throw DeviceAuthenticationProtocolError.invalidTransport
    }
  }

  private static func validateAuthenticationTransport(_ value: [String: Any]) throws {
    let type = try text(value, "messageType", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes)
    guard integer(value, "protocolVersion") == UInt64(DeviceAuthenticationV2Limits.protocolVersion) else {
      throw DeviceAuthenticationProtocolError.invalidTransport
    }
    switch type {
    case "proof-challenge":
      try exactKeys(value, ["messageType", "protocolVersion"] + proofKeys(expiry: "expiresAt"))
      try validateProof(value, expiry: "expiresAt")
    case "proof-submission":
      try exactKeys(value, ["messageType", "protocolVersion", "challenge", "challengeId", "deviceId", "keyId", "signature", "bodyDigest"])
      for key in ["challengeId", "deviceId", "keyId"] { try uuid(value, key) }
      _ = try decodeCanonicalBase64URL(
        text(value, "challenge", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
        expectedByteCount: Int(DeviceAuthenticationV2Limits.challengeBytes))
      _ = try validateP1363Signature(
        text(value, "signature", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes))
      _ = try decodeCanonicalBase64URL(
        text(value, "bodyDigest", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
        expectedByteCount: Int(DeviceAuthenticationV2Limits.digestBytes))
    case "device-session":
      try exactKeys(value, [
        "messageType", "protocolVersion", "authorizationScheme", "sessionToken", "issuedAt", "idleExpiresAt", "expiresAt",
      ])
      guard value["authorizationScheme"] as? String == "Bearer" else {
        throw DeviceAuthenticationProtocolError.invalidTransport
      }
      _ = try decodeCanonicalBase64URL(
        text(value, "sessionToken", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
        expectedByteCount: Int(DeviceAuthenticationV2Limits.credentialBytes))
      for key in ["issuedAt", "idleExpiresAt", "expiresAt"] { _ = try unix(value, key) }
    default:
      throw DeviceAuthenticationProtocolError.invalidTransport
    }
  }

  private static func proofKeys(expiry: String) -> [String] {
    [
      "proofKind", "challenge", "challengeId", "deviceId", "keyId", "method", "registeredRoute", "issuedAt",
      expiry, "bodyDigest", "instanceId",
    ]
  }

  private static func enrollmentProofKeys(expiry: String) -> [String] { proofKeys(expiry: expiry) }

  private static func validateEnrollmentProof(_ value: [String: Any], expiry: String) throws {
    guard value["proofKind"] as? String == DeviceAuthenticationProofKindV2.enrollmentKeyPossession.rawValue,
      value["method"] as? String == "POST",
      value["registeredRoute"] as? String == "/agent/v1/enrollment/complete"
    else { throw DeviceAuthenticationProtocolError.invalidTransport }
    try validateProof(value, expiry: expiry)
  }

  private static func validateProof(_ value: [String: Any], expiry: String) throws {
    guard let kind = DeviceAuthenticationProofKindV2(
      rawValue: try text(value, "proofKind", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes))
    else { throw DeviceAuthenticationProtocolError.invalidTransport }
    let envelope = DeviceAuthenticationSignedEnvelopeV2(
      instanceId: try text(value, "instanceId", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
      proofKind: kind,
      challenge: try text(value, "challenge", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
      challengeId: try text(value, "challengeId", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
      deviceId: try text(value, "deviceId", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
      keyId: try text(value, "keyId", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
      method: try text(value, "method", maximumBytes: DeviceAuthenticationV2Limits.methodAsciiBytes),
      registeredRoute: try text(value, "registeredRoute", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes),
      issuedAt: try unix(value, "issuedAt"), expiresAt: try unix(value, expiry),
      bodyDigest: try text(value, "bodyDigest", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes))
    _ = try buildSignedBytes(envelope)
  }

  private static func exactKeys(_ value: [String: Any], _ expected: [String]) throws {
    guard Set(value.keys) == Set(expected) else { throw DeviceAuthenticationProtocolError.invalidTransport }
  }

  private static func text(_ value: [String: Any], _ key: String, maximumBytes: Int) throws -> String {
    guard let field = value[key] as? String, !field.isEmpty, field.utf8.count <= maximumBytes,
      field.unicodeScalars.allSatisfy({ !($0.value <= 0x1F || (0x7F...0x9F).contains($0.value)) })
    else { throw DeviceAuthenticationProtocolError.invalidTransport }
    return field
  }

  private static func nullableText(_ value: [String: Any], _ key: String, maximumBytes: Int) throws {
    if !(value[key] is NSNull) { _ = try text(value, key, maximumBytes: maximumBytes) }
  }

  private static func uuid(_ value: [String: Any], _ key: String) throws {
    _ = try uuid(try text(value, key, maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes))
  }

  private static func integer(_ value: [String: Any], _ key: String) -> UInt64? {
    guard let number = value[key] as? NSNumber, String(cString: number.objCType) != "c",
      number.doubleValue.isFinite, number.doubleValue >= 0,
      number.doubleValue.rounded(.towardZero) == number.doubleValue,
      number.doubleValue <= Double(UInt64.max)
    else { return nil }
    return number.uint64Value
  }

  private static func unix(_ value: [String: Any], _ key: String) throws -> UInt64 {
    guard let result = integer(value, key), result <= DeviceAuthenticationV2Limits.maximumUnixSeconds else {
      throw DeviceAuthenticationProtocolError.invalidTransport
    }
    return result
  }

  private static func validateLocatorCode(_ value: [String: Any]) throws {
    let code = try text(value, "locatorCode", maximumBytes: DeviceAuthenticationV2Limits.locatorCodeCharacters)
    guard code.utf8.count == DeviceAuthenticationV2Limits.locatorCodeCharacters,
      fullyMatches(code, "^[0-9A-HJKMNP-TV-Z]+$")
    else { throw DeviceAuthenticationProtocolError.invalidTransport }
  }

  private static func isVerificationURI(_ value: String) -> Bool {
    value.hasPrefix("https://") && value.utf8.count > "https://".utf8.count
      && value.unicodeScalars.allSatisfy { $0.value > 0x20 && !(0x7F...0x9F).contains($0.value) }
  }

  private static func frame(_ frames: [Data]) throws -> Data {
    var output = Data()
    let width = Int(DeviceAuthenticationV2Limits.frameLengthBytes)
    guard width > 0 else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    for value in frames {
      var remaining = value.count
      var length = Data(repeating: 0, count: width)
      for index in length.indices.reversed() {
        length[index] = UInt8(remaining & 0xff)
        remaining >>= 8
      }
      guard remaining == 0 else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
      output.append(length); output.append(value)
    }
    return output
  }
  private static func uuid(_ value: String) throws -> Data {
    guard let parsed = UUID(uuidString: value), parsed.uuidString.lowercased() == value
    else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    var raw = parsed.uuid
    return withUnsafeBytes(of: &raw) { Data($0) }
  }
  private static func uuidText(_ value: Data) throws -> String {
    guard value.count == DeviceAuthenticationV2Limits.uuidBytes else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    let hex = value.map { String(format: "%02x", $0) }.joined()
    return "\(hex.prefix(8))-\(hex.dropFirst(8).prefix(4))-\(hex.dropFirst(12).prefix(4))-\(hex.dropFirst(16).prefix(4))-\(hex.dropFirst(20))"
  }
  private static func fixed(_ value: Data, _ count: Int) throws -> String {
    guard value.count == count else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    return encodeCanonicalBase64URL(value)
  }
  private static func uint64(_ value: UInt64) throws -> Data {
    let width = Int(DeviceAuthenticationV2Limits.unsignedIntegerFrameBytes)
    guard width > 0 else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    var remaining = value
    var output = Data(repeating: 0, count: width)
    for index in output.indices.reversed() {
      output[index] = UInt8(remaining & 0xff)
      remaining >>= 8
    }
    guard remaining == 0 else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    return output
  }
  private static func readUInt64(_ value: Data) throws -> UInt64 {
    guard value.count == DeviceAuthenticationV2Limits.unsignedIntegerFrameBytes else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    var result: UInt64 = 0
    for byte in value {
      guard result <= (UInt64.max >> 8) else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
      result = (result << 8) | UInt64(byte)
    }
    return result
  }
  private static func ascii(_ value: Data) throws -> String {
    guard value.allSatisfy({ $0 <= 127 }), let text = String(data: value, encoding: .utf8) else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    return text
  }

  private static func jsonUInt64(_ value: Any?) -> UInt64? {
    guard let number = value as? NSNumber else { return nil }
    let decimal = number.doubleValue
    guard decimal.isFinite, decimal >= 0, decimal.rounded(.towardZero) == decimal,
      decimal <= Double(UInt64.max)
    else { return nil }
    return number.uint64Value
  }
}

extension DeviceAuthenticationProtocolV2 {
  /// Validates only initiation v3. This neither approves a claim nor attests to custody.
  public static func decodeInteractiveClaimInitiationV3(
    _ data: Data
  ) throws -> DeviceEnrollmentInteractiveClaimInitiationV3 {
    let keys = [
      "messageType", "protocolVersion", "endpointUpdateVariant", "proposedDeviceName",
      "proposedPlacement", "publicKey", "platform", "deviceIdentityCustody",
    ]
    do {
      try StrictJSONPreflight.validate(
        data, maximumBytes: DeviceAuthenticationV2Limits.enrollmentIngressBytes,
        maximumNestingDepth: DeviceAuthenticationV2Limits.nestingDepth,
        maximumNodes: DeviceAuthenticationV2Limits.aggregateJsonNodes,
        canonicalUnsignedIntegersEverywhere: true,
        exactRootObjectMemberNames: Set(keys.map { Data($0.utf8) })
      )
      guard let value = try JSONSerialization.jsonObject(with: data) as? [String: Any],
        value["messageType"] as? String == DeviceEnrollmentV3Schema.messageType,
        integer(value, "protocolVersion") == DeviceEnrollmentV3Schema.protocolVersion,
        let platform = value["platform"] as? String, let custody = value["deviceIdentityCustody"] as? String,
        matchesDeviceIdentityCustodyV2(platform, custody),
        let variant = value["endpointUpdateVariant"] as? String, ["test", "production"].contains(variant)
      else { throw DeviceAuthenticationProtocolError.invalidTransport }
      let name = try text(value, "proposedDeviceName", maximumBytes: DeviceAuthenticationV2Limits.deviceNameUtf8Bytes)
      try nullableText(value, "proposedPlacement", maximumBytes: DeviceAuthenticationV2Limits.placementUtf8Bytes)
      let key = try text(value, "publicKey", maximumBytes: DeviceAuthenticationV2Limits.registeredRouteUtf8Bytes)
      _ = try validateP256PublicKey(key)
      return DeviceEnrollmentInteractiveClaimInitiationV3(
        endpointUpdateVariant: variant, proposedDeviceName: name,
        proposedPlacement: value["proposedPlacement"] as? String, publicKey: key,
        platform: platform, deviceIdentityCustody: custody
      )
    } catch { throw DeviceAuthenticationProtocolError.invalidTransport }
  }

  /// Validates v3 and hashes the original JSON bytes for the existing preapproval proof.
  public static func interactiveClaimInitiationBodyDigestV3(_ data: Data) throws -> String {
    _ = try decodeInteractiveClaimInitiationV3(data)
    return encodeCanonicalBase64URL(Data(SHA256.hash(data)))
  }
}

private struct V2FrameReader {
  let data: Data; var offset = 0
  init(_ data: Data) { self.data = data }
  var atEnd: Bool { offset == data.count }
  mutating func next() throws -> Data {
    let width = Int(DeviceAuthenticationV2Limits.frameLengthBytes)
    guard width > 0, offset + width <= data.count else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    var count = 0
    for byte in data[offset..<(offset + width)] {
      guard count <= (Int.max - Int(byte)) / 256 else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
      count = count * 256 + Int(byte)
    }
    offset += width
    guard offset + count <= data.count else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    defer { offset += count }; return data[offset..<(offset + count)]
  }
}

private struct DeviceAuthenticationV2JSONPreflight {
  let bytes: [UInt8]
  var position = 0
  var aggregateNodes = 0

  mutating func parseDocument() throws {
    space()
    try value(containerDepth: 0)
    space()
    guard position == bytes.count else { throw invalid() }
  }

  private mutating func value(containerDepth: Int) throws {
    guard aggregateNodes < DeviceAuthenticationV2Limits.aggregateJsonNodes else {
      throw DeviceAuthenticationProtocolError.limitExceeded
    }
    aggregateNodes += 1
    guard let current else { throw invalid() }
    switch current {
    case 0x7B:
      guard containerDepth + 1 <= DeviceAuthenticationV2Limits.nestingDepth else {
        throw DeviceAuthenticationProtocolError.limitExceeded
      }
      try object(containerDepth: containerDepth + 1)
    case 0x5B:
      guard containerDepth + 1 <= DeviceAuthenticationV2Limits.nestingDepth else {
        throw DeviceAuthenticationProtocolError.limitExceeded
      }
      try array(containerDepth: containerDepth + 1)
    case 0x22:
      _ = try string()
    case 0x74:
      try literal([0x74, 0x72, 0x75, 0x65])
    case 0x66:
      try literal([0x66, 0x61, 0x6C, 0x73, 0x65])
    case 0x6E:
      try literal([0x6E, 0x75, 0x6C, 0x6C])
    case 0x2D, 0x30...0x39:
      try number()
    default:
      throw invalid()
    }
  }

  private mutating func object(containerDepth: Int) throws {
    position += 1
    space()
    if take(0x7D) { return }
    var keys = Set<Data>()
    while true {
      let key = try string()
      guard keys.insert(key).inserted else { throw DeviceAuthenticationProtocolError.duplicateKey }
      space()
      guard take(0x3A) else { throw invalid() }
      space()
      try value(containerDepth: containerDepth)
      space()
      if take(0x7D) { return }
      guard take(0x2C) else { throw invalid() }
      space()
    }
  }

  private mutating func array(containerDepth: Int) throws {
    position += 1
    space()
    if take(0x5D) { return }
    while true {
      try value(containerDepth: containerDepth)
      space()
      if take(0x5D) { return }
      guard take(0x2C) else { throw invalid() }
      space()
    }
  }

  private mutating func string() throws -> Data {
    guard take(0x22) else { throw invalid() }
    var result: [UInt8] = []
    while let byte = current {
      position += 1
      switch byte {
      case 0x22:
        return Data(result)
      case 0x00...0x1F:
        throw invalid()
      case 0x5C:
        guard let escaped = current else { throw invalid() }
        position += 1
        switch escaped {
        case 0x22, 0x2F, 0x5C: result.append(escaped)
        case 0x62: result.append(0x08)
        case 0x66: result.append(0x0C)
        case 0x6E: result.append(0x0A)
        case 0x72: result.append(0x0D)
        case 0x74: result.append(0x09)
        case 0x75: try unicodeEscape(into: &result)
        default: throw invalid()
        }
      default:
        result.append(byte)
      }
    }
    throw invalid()
  }

  private mutating func unicodeEscape(into result: inout [UInt8]) throws {
    let first = try hexQuad()
    let scalar: UInt32
    if (0xD800...0xDBFF).contains(first) {
      guard take(0x5C), take(0x75) else { throw invalid() }
      let second = try hexQuad()
      guard (0xDC00...0xDFFF).contains(second) else { throw invalid() }
      scalar = 0x10000 + ((first - 0xD800) << 10) + second - 0xDC00
    } else {
      guard !(0xDC00...0xDFFF).contains(first) else { throw invalid() }
      scalar = first
    }
    guard let unicode = UnicodeScalar(scalar) else { throw invalid() }
    result.append(contentsOf: String(unicode).utf8)
  }

  private mutating func hexQuad() throws -> UInt32 {
    var value: UInt32 = 0
    for _ in 0..<4 {
      guard let byte = current else { throw invalid() }
      let digit: UInt32
      switch byte {
      case 0x30...0x39: digit = UInt32(byte - 0x30)
      case 0x41...0x46: digit = UInt32(byte - 0x41 + 10)
      case 0x61...0x66: digit = UInt32(byte - 0x61 + 10)
      default: throw invalid()
      }
      position += 1
      value = (value << 4) | digit
    }
    return value
  }

  /// Accepts only the canonical unsigned decimal spelling of an integer. Every number a v2 transport
  /// message carries is an integer, so a sign, a leading zero, a fraction or an exponent is a
  /// non-canonical spelling and never reaches the decoders.
  private mutating func number() throws {
    if take(0x30) {
      // A lone zero.
    } else {
      guard let first = current, (0x31...0x39).contains(first) else { throw invalid() }
      position += 1
      while let digit = current, (0x30...0x39).contains(digit) { position += 1 }
    }
    if let next = current, [0x2E, 0x65, 0x45, 0x2B, 0x2D].contains(next) || (0x30...0x39).contains(next) {
      throw invalid()
    }
  }

  private mutating func literal(_ expected: [UInt8]) throws {
    guard position + expected.count <= bytes.count,
      Array(bytes[position..<(position + expected.count)]) == expected
    else { throw invalid() }
    position += expected.count
  }

  private mutating func space() {
    while let current, [0x20, 0x09, 0x0A, 0x0D].contains(current) { position += 1 }
  }

  private mutating func take(_ byte: UInt8) -> Bool {
    guard current == byte else { return false }
    position += 1
    return true
  }

  private var current: UInt8? { position < bytes.count ? bytes[position] : nil }
  private func invalid() -> DeviceAuthenticationProtocolError { .invalidJSON }
}
