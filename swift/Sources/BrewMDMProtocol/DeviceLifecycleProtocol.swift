#if canImport(CryptoKit)
import CryptoKit
#else
import Crypto
#endif
import Foundation

public enum DeviceLifecycleProofKindV1: String, Sendable {
  case deviceKeyRotationAuthorize = "device-key-rotation-authorize"
  case deviceKeyRotationPossession = "device-key-rotation-possession"
  case deviceReEnrollmentPossession = "device-re-enrollment-possession"
  case deviceReEnrollmentCompletion = "device-re-enrollment-completion"
}

public struct DeviceLifecycleSignedEnvelopeV1: Equatable, Sendable {
  public let protocolVersion: UInt8 = 1
  public var proofKind: DeviceLifecycleProofKindV1
  public var challenge: String
  public var challengeId: String
  public var operationId: String
  public var deviceId: String
  public var currentKeyId: String
  public var newKeyId: String
  public var expectedAuthorityVersion: UInt64
  public var expectedGeneration: UInt64
  public var proposedKeyFingerprint: String
  public var method: String
  public var registeredRoute: String
  public var issuedAt: UInt64
  public var expiresAt: UInt64
  public var bodyDigest: String

  public init(
    proofKind: DeviceLifecycleProofKindV1,
    challenge: String,
    challengeId: String,
    operationId: String,
    deviceId: String,
    currentKeyId: String,
    newKeyId: String,
    expectedAuthorityVersion: UInt64,
    expectedGeneration: UInt64,
    proposedKeyFingerprint: String,
    method: String,
    registeredRoute: String,
    issuedAt: UInt64,
    expiresAt: UInt64,
    bodyDigest: String
  ) {
    self.proofKind = proofKind
    self.challenge = challenge
    self.challengeId = challengeId
    self.operationId = operationId
    self.deviceId = deviceId
    self.currentKeyId = currentKeyId
    self.newKeyId = newKeyId
    self.expectedAuthorityVersion = expectedAuthorityVersion
    self.expectedGeneration = expectedGeneration
    self.proposedKeyFingerprint = proposedKeyFingerprint
    self.method = method
    self.registeredRoute = registeredRoute
    self.issuedAt = issuedAt
    self.expiresAt = expiresAt
    self.bodyDigest = bodyDigest
  }
}

public enum DeviceLifecycleProtocolError: String, Error, Sendable {
  case invalidBase64URL = "invalid-base64url"
  case invalidPublicKey = "invalid-public-key"
  case invalidSignature = "invalid-signature"
  case invalidEnvelope = "invalid-envelope"
  case invalidJSON = "invalid-json"
  case duplicateKey = "duplicate-key"
  case limitExceeded = "limit-exceeded"
  case invalidTransport = "invalid-transport"
}

public enum DeviceLifecycleProtocolV1 {
  public static let domain = "brewmdm.device-lifecycle"
  public static let zeroUUID = "00000000-0000-0000-0000-000000000000"

  private static let maximumUnixSeconds: UInt64 = 253_402_300_799
  private static let maximumSafeInteger: UInt64 = 9_007_199_254_740_991

  public static func buildSignedBytes(_ envelope: DeviceLifecycleSignedEnvelopeV1) throws -> Data {
    try validate(envelope)
    let frames = try [
      Data(domain.utf8),
      Data([1]),
      Data(envelope.proofKind.rawValue.utf8),
      DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
        envelope.challenge,
        expectedByteCount: 32
      ),
      decodeUUID(envelope.challengeId),
      decodeUUID(envelope.operationId),
      decodeUUID(envelope.deviceId),
      decodeUUID(envelope.currentKeyId),
      decodeUUID(envelope.newKeyId),
      encodeUnsigned64(envelope.expectedAuthorityVersion),
      encodeUnsigned64(envelope.expectedGeneration),
      DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
        envelope.proposedKeyFingerprint,
        expectedByteCount: 32
      ),
      Data(envelope.method.utf8),
      Data(envelope.registeredRoute.utf8),
      encodeUnsigned64(envelope.issuedAt),
      encodeUnsigned64(envelope.expiresAt),
      DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
        envelope.bodyDigest,
        expectedByteCount: 32
      ),
    ]
    var output = Data()
    output.reserveCapacity(frames.reduce(0) { $0 + 2 + $1.count })
    for frame in frames {
      guard frame.count <= Int(UInt16.max) else {
        throw DeviceLifecycleProtocolError.invalidEnvelope
      }
      output.append(UInt8(frame.count >> 8))
      output.append(UInt8(frame.count & 0xFF))
      output.append(frame)
    }
    return output
  }

  public static func parseSignedBytes(_ bytes: Data) throws -> DeviceLifecycleSignedEnvelopeV1 {
    var reader = LifecycleFrameReader(data: bytes)
    var frames: [Data] = []
    frames.reserveCapacity(17)
    for _ in 0..<17 { frames.append(try reader.next()) }
    guard reader.isAtEnd,
      try decodeASCII(frames[0]) == domain,
      frames[1] == Data([1]),
      let proofKind = DeviceLifecycleProofKindV1(
        rawValue: try decodeASCII(frames[2])
      )
    else {
      throw DeviceLifecycleProtocolError.invalidEnvelope
    }
    let envelope = DeviceLifecycleSignedEnvelopeV1(
      proofKind: proofKind,
      challenge: try encodeFixed(frames[3], byteCount: 32),
      challengeId: try encodeUUID(frames[4]),
      operationId: try encodeUUID(frames[5]),
      deviceId: try encodeUUID(frames[6]),
      currentKeyId: try encodeUUID(frames[7]),
      newKeyId: try encodeUUID(frames[8]),
      expectedAuthorityVersion: try decodeUnsigned64(frames[9]),
      expectedGeneration: try decodeUnsigned64(frames[10]),
      proposedKeyFingerprint: try encodeFixed(frames[11], byteCount: 32),
      method: try decodeASCII(frames[12]),
      registeredRoute: try decodeASCII(frames[13]),
      issuedAt: try decodeUnsigned64(frames[14]),
      expiresAt: try decodeUnsigned64(frames[15]),
      bodyDigest: try encodeFixed(frames[16], byteCount: 32)
    )
    try validate(envelope)
    return envelope
  }

  public static func computeKeyFingerprint(publicKey: String) throws -> String {
    let bytes = try DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey)
    return DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(
      Data(BrewMDMCryptoSHA256.hash(data: bytes))
    )
  }

  public static func verifySignature(
    publicKey: String,
    signature: String,
    envelope: DeviceLifecycleSignedEnvelopeV1
  ) throws -> Bool {
    do {
      let keyBytes = try DeviceAuthenticationProtocolV1.validateP256PublicKey(publicKey)
      let signatureBytes = try DeviceAuthenticationProtocolV1.validateP1363Signature(signature)
      let key = try P256.Signing.PublicKey(x963Representation: keyBytes)
      let p1363 = try P256.Signing.ECDSASignature(rawRepresentation: signatureBytes)
      return key.isValidSignature(p1363, for: try buildSignedBytes(envelope))
    } catch {
      return false
    }
  }

  public static func validateRotationChallengePair(
    authorize: DeviceLifecycleSignedEnvelopeV1,
    possession: DeviceLifecycleSignedEnvelopeV1
  ) throws {
    try validate(authorize)
    try validate(possession)
    guard authorize.proofKind == .deviceKeyRotationAuthorize,
      possession.proofKind == .deviceKeyRotationPossession,
      authorize.challenge != possession.challenge,
      authorize.challengeId != possession.challengeId,
      authorize.protocolVersion == possession.protocolVersion,
      authorize.operationId == possession.operationId,
      authorize.deviceId == possession.deviceId,
      authorize.currentKeyId == possession.currentKeyId,
      authorize.newKeyId == possession.newKeyId,
      authorize.expectedAuthorityVersion == possession.expectedAuthorityVersion,
      authorize.expectedGeneration == possession.expectedGeneration,
      authorize.proposedKeyFingerprint == possession.proposedKeyFingerprint,
      authorize.method == possession.method,
      authorize.registeredRoute == possession.registeredRoute,
      authorize.issuedAt == possession.issuedAt,
      authorize.expiresAt == possession.expiresAt,
      authorize.bodyDigest == possession.bodyDigest
    else {
      throw DeviceLifecycleProtocolError.invalidEnvelope
    }
  }

  public static func isFresh(
    _ envelope: DeviceLifecycleSignedEnvelopeV1,
    serverUnixSeconds: UInt64
  ) throws -> Bool {
    try validate(envelope)
    guard serverUnixSeconds <= maximumUnixSeconds else {
      throw DeviceLifecycleProtocolError.invalidEnvelope
    }
    return serverUnixSeconds >= envelope.issuedAt && serverUnixSeconds < envelope.expiresAt
  }

  public static func decodeRotationTransport(_ data: Data) throws -> [String: Any] {
    let value = try decodeTransportJSON(data, maximumBytes: DeviceLifecycleLimitsV1.rotationIngressBytes)
    try validateRotationTransport(value)
    return value
  }

  public static func decodeReEnrollmentTransport(_ data: Data) throws -> [String: Any] {
    let value = try decodeTransportJSON(data, maximumBytes: DeviceLifecycleLimitsV1.reEnrollmentIngressBytes)
    try validateReEnrollmentTransport(value)
    return value
  }

  private static func validate(_ envelope: DeviceLifecycleSignedEnvelopeV1) throws {
    _ = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
      envelope.challenge,
      expectedByteCount: 32
    )
    for value in [
      envelope.challengeId,
      envelope.operationId,
      envelope.deviceId,
      envelope.currentKeyId,
      envelope.newKeyId,
    ] {
      _ = try decodeUUID(value)
    }
    guard envelope.challengeId != zeroUUID,
      envelope.operationId != zeroUUID,
      envelope.newKeyId != zeroUUID,
      envelope.expectedAuthorityVersion <= maximumSafeInteger,
      envelope.expectedGeneration <= maximumSafeInteger,
      envelope.method == "POST",
      envelope.issuedAt <= maximumUnixSeconds,
      envelope.expiresAt <= maximumUnixSeconds,
      envelope.expiresAt >= envelope.issuedAt,
      envelope.expiresAt - envelope.issuedAt == 300
    else {
      throw DeviceLifecycleProtocolError.invalidEnvelope
    }
    _ = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
      envelope.proposedKeyFingerprint,
      expectedByteCount: 32
    )
    _ = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
      envelope.bodyDigest,
      expectedByteCount: 32
    )
    let isRotation =
      envelope.proofKind == .deviceKeyRotationAuthorize
      || envelope.proofKind == .deviceKeyRotationPossession
    let route =
      isRotation
      ? "/agent/v1/device-key-rotation/complete"
      : "/agent/v1/re-enrollment/complete"
    guard envelope.registeredRoute == route else {
      throw DeviceLifecycleProtocolError.invalidEnvelope
    }
    if envelope.proofKind == .deviceReEnrollmentPossession {
      guard envelope.deviceId == zeroUUID,
        envelope.currentKeyId == zeroUUID,
        envelope.expectedAuthorityVersion == 0,
        envelope.expectedGeneration == 0
      else { throw DeviceLifecycleProtocolError.invalidEnvelope }
    } else {
      guard envelope.deviceId != zeroUUID,
        envelope.currentKeyId != zeroUUID
      else { throw DeviceLifecycleProtocolError.invalidEnvelope }
    }
  }

  private static func decodeTransportJSON(
    _ data: Data,
    maximumBytes: Int
  ) throws -> [String: Any] {
    guard data.count <= maximumBytes else {
      throw DeviceLifecycleProtocolError.limitExceeded
    }
    guard String(data: data, encoding: .utf8) != nil else {
      throw DeviceLifecycleProtocolError.invalidJSON
    }
    var preflight = LifecycleJSONPreflight(bytes: Array(data))
    try preflight.parseDocument()
    let decoded: Any
    do {
      decoded = try JSONSerialization.jsonObject(with: data)
    } catch {
      throw DeviceLifecycleProtocolError.invalidJSON
    }
    guard let value = decoded as? [String: Any] else {
      throw DeviceLifecycleProtocolError.invalidTransport
    }
    return value
  }

  private static func validateRotationTransport(_ value: [String: Any]) throws {
    let type = try text(value, "messageType", maximumBytes: 64)
    guard integer(value, "protocolVersion") == 1 else { throw invalidTransport() }
    switch type {
    case "device-key-rotation-initiation":
      try validateInitiation(value)
    case "device-key-rotation-challenges":
      try exactKeys(value, ["messageType", "protocolVersion", "authorizeProof", "possessionProof"])
      try validateRotationChallengePair(
        authorize: proofChallenge(value, "authorizeProof"),
        possession: proofChallenge(value, "possessionProof")
      )
    case "device-key-rotation-completion":
      try exactKeys(value, ["messageType", "protocolVersion", "authorizeProof", "possessionProof"])
      try validateSubmission(
        object(value, "authorizeProof"),
        expected: .deviceKeyRotationAuthorize,
        flat: false
      )
      try validateSubmission(
        object(value, "possessionProof"),
        expected: .deviceKeyRotationPossession,
        flat: false
      )
    case "device-key-rotation-result":
      try validateCredentialResult(value)
    case "device-revocation-result":
      try exactKeys(value, ["messageType", "protocolVersion", "receipt"])
      try validateReceipt(object(value, "receipt"), state: "revoked")
    default:
      throw invalidTransport()
    }
  }

  private static func validateReEnrollmentTransport(_ value: [String: Any]) throws {
    let type = try text(value, "messageType", maximumBytes: 64)
    guard integer(value, "protocolVersion") == 1 else { throw invalidTransport() }
    switch type {
    case "device-re-enrollment-initiation":
      try validateInitiation(value)
    case "device-re-enrollment-claim-created":
      try exactKeys(
        value,
        [
          "messageType", "protocolVersion", "claimId", "locatorCode",
          "verificationUri", "expiresAt", "possessionProof",
        ])
      let claimId = try uuid(value, "claimId")
      guard
        try fullyMatches(text(value, "locatorCode", maximumBytes: 8), "^[0-9A-HJKMNP-TV-Z]{8}$")
      else { throw invalidTransport() }
      let uri = try text(value, "verificationUri", maximumBytes: 2_048)
      guard isVerificationURI(uri) else { throw invalidTransport() }
      let expiresAt = try unix(value, "expiresAt")
      let proof = try proofChallenge(value, "possessionProof")
      guard proof.proofKind == .deviceReEnrollmentPossession,
        proof.operationId == claimId,
        expiresAt == proof.issuedAt + UInt64(DeviceLifecycleLimitsV1.reEnrollmentClaimLifetimeSeconds)
      else { throw invalidTransport() }
    case "device-re-enrollment-possession":
      try validateSubmission(value, expected: .deviceReEnrollmentPossession, flat: true)
    case "device-re-enrollment-challenge":
      try exactKeys(value, ["messageType", "protocolVersion", "completionProof"])
      guard
        try proofChallenge(value, "completionProof").proofKind
          == .deviceReEnrollmentCompletion
      else { throw invalidTransport() }
    case "device-re-enrollment-completion":
      try validateSubmission(value, expected: .deviceReEnrollmentCompletion, flat: true)
    case "device-re-enrollment-result":
      try validateCredentialResult(value)
    default:
      throw invalidTransport()
    }
  }

  private static func validateInitiation(_ value: [String: Any]) throws {
    try exactKeys(value, ["messageType", "protocolVersion", "proposedPublicKey"])
    do {
      _ = try DeviceAuthenticationProtocolV1.validateP256PublicKey(
        text(value, "proposedPublicKey", maximumBytes: 87)
      )
    } catch {
      throw invalidTransport()
    }
  }

  private static func validateCredentialResult(_ value: [String: Any]) throws {
    switch try text(value, "credentialState", maximumBytes: 16) {
    case "issued":
      try exactKeys(
        value, ["messageType", "protocolVersion", "credentialState", "receipt", "session"])
      try validateSession(object(value, "session"))
    case "not-reissued":
      try exactKeys(value, ["messageType", "protocolVersion", "credentialState", "receipt"])
    default:
      throw invalidTransport()
    }
    try validateReceipt(object(value, "receipt"), state: "active")
  }

  private static func validateReceipt(_ value: [String: Any], state: String) throws {
    var keys = [
      "schemaVersion", "deviceId", "oldKeyId", "generation",
      "authorityVersion", "committedAt", "publicState",
    ]
    if state == "active" { keys.append("newKeyId") }
    try exactKeys(value, keys)
    guard integer(value, "schemaVersion") == 1,
      value["publicState"] as? String == state,
      try uuid(value, "deviceId") != zeroUUID,
      try uuid(value, "oldKeyId") != zeroUUID
    else { throw invalidTransport() }
    if state == "active", try uuid(value, "newKeyId") == zeroUUID {
      throw invalidTransport()
    }
    guard try safeInteger(value, "generation") > 0,
      try safeInteger(value, "authorityVersion") > 0
    else { throw invalidTransport() }
    _ = try unix(value, "committedAt")
  }

  private static func validateSession(_ value: [String: Any]) throws {
    try exactKeys(
      value,
      [
        "messageType", "protocolVersion", "authorizationScheme", "sessionToken",
        "issuedAt", "idleExpiresAt", "expiresAt",
      ])
    guard value["messageType"] as? String == "device-session",
      integer(value, "protocolVersion") == 1,
      value["authorizationScheme"] as? String == "Bearer"
    else { throw invalidTransport() }
    do {
      _ = try DeviceAuthenticationProtocolV1.decodeCanonicalBase64URL(
        text(value, "sessionToken", maximumBytes: 43),
        expectedByteCount: 32
      )
    } catch { throw invalidTransport() }
    let issuedAt = try unix(value, "issuedAt")
    let idleExpiresAt = try unix(value, "idleExpiresAt")
    let expiresAt = try unix(value, "expiresAt")
    guard idleExpiresAt > issuedAt, expiresAt > issuedAt, idleExpiresAt <= expiresAt
    else { throw invalidTransport() }
  }

  private static func proofChallenge(
    _ parent: [String: Any],
    _ key: String
  ) throws -> DeviceLifecycleSignedEnvelopeV1 {
    let value = try object(parent, key)
    try exactKeys(
      value,
      [
        "messageType", "protocolVersion", "proofKind", "challenge", "challengeId",
        "operationId", "deviceId", "currentKeyId", "newKeyId",
        "expectedAuthorityVersion", "expectedGeneration", "proposedKeyFingerprint",
        "method", "registeredRoute", "issuedAt", "expiresAt", "bodyDigest",
      ])
    guard value["messageType"] as? String == "proof-challenge",
      integer(value, "protocolVersion") == 1,
      let kind = DeviceLifecycleProofKindV1(
        rawValue: try text(value, "proofKind", maximumBytes: 31)
      )
    else { throw invalidTransport() }
    let envelope = DeviceLifecycleSignedEnvelopeV1(
      proofKind: kind,
      challenge: try text(value, "challenge", maximumBytes: 43),
      challengeId: try text(value, "challengeId", maximumBytes: 36),
      operationId: try text(value, "operationId", maximumBytes: 36),
      deviceId: try text(value, "deviceId", maximumBytes: 36),
      currentKeyId: try text(value, "currentKeyId", maximumBytes: 36),
      newKeyId: try text(value, "newKeyId", maximumBytes: 36),
      expectedAuthorityVersion: try safeInteger(value, "expectedAuthorityVersion"),
      expectedGeneration: try safeInteger(value, "expectedGeneration"),
      proposedKeyFingerprint: try text(value, "proposedKeyFingerprint", maximumBytes: 43),
      method: try text(value, "method", maximumBytes: 16),
      registeredRoute: try text(value, "registeredRoute", maximumBytes: 128),
      issuedAt: try unix(value, "issuedAt"),
      expiresAt: try unix(value, "expiresAt"),
      bodyDigest: try text(value, "bodyDigest", maximumBytes: 43)
    )
    do { _ = try buildSignedBytes(envelope) } catch { throw invalidTransport() }
    return envelope
  }

  private static func validateSubmission(
    _ value: [String: Any],
    expected: DeviceLifecycleProofKindV1,
    flat: Bool
  ) throws {
    try exactKeys(
      value,
      flat
        ? ["messageType", "protocolVersion", "proofKind", "challengeId", "signature"]
        : ["proofKind", "challengeId", "signature"]
    )
    if flat {
      guard integer(value, "protocolVersion") == 1 else { throw invalidTransport() }
    }
    guard value["proofKind"] as? String == expected.rawValue else { throw invalidTransport() }
    _ = try uuid(value, "challengeId")
    do {
      _ = try DeviceAuthenticationProtocolV1.validateP1363Signature(
        text(value, "signature", maximumBytes: 86)
      )
    } catch { throw invalidTransport() }
  }

  private static func exactKeys(_ value: [String: Any], _ expected: [String]) throws {
    guard Set(value.keys) == Set(expected) else { throw invalidTransport() }
  }

  private static func object(_ value: [String: Any], _ key: String) throws -> [String: Any] {
    guard let field = value[key] as? [String: Any] else { throw invalidTransport() }
    return field
  }

  private static func text(
    _ value: [String: Any],
    _ key: String,
    maximumBytes: Int
  ) throws -> String {
    guard let field = value[key] as? String,
      !field.isEmpty,
      field.utf8.count <= maximumBytes,
      field.unicodeScalars.allSatisfy({
        !($0.value <= 0x1F || (0x7F...0x9F).contains($0.value))
      })
    else { throw invalidTransport() }
    return field
  }

  private static func uuid(_ value: [String: Any], _ key: String) throws -> String {
    let field = try text(value, key, maximumBytes: 36)
    do { _ = try decodeUUID(field) } catch { throw invalidTransport() }
    return field
  }

  private static func integer(_ value: [String: Any], _ key: String) -> Int? {
    guard let number = value[key] as? NSNumber,
      String(cString: number.objCType) != "c",
      number.doubleValue.rounded() == number.doubleValue
    else { return nil }
    return number.intValue
  }

  private static func safeInteger(_ value: [String: Any], _ key: String) throws -> UInt64 {
    guard let number = value[key] as? NSNumber,
      String(cString: number.objCType) != "c",
      number.doubleValue.rounded() == number.doubleValue,
      number.doubleValue >= 0,
      number.doubleValue <= Double(maximumSafeInteger)
    else { throw invalidTransport() }
    return number.uint64Value
  }

  private static func unix(_ value: [String: Any], _ key: String) throws -> UInt64 {
    let field = try safeInteger(value, key)
    guard field <= maximumUnixSeconds else { throw invalidTransport() }
    return field
  }

  private static func invalidTransport() -> DeviceLifecycleProtocolError { .invalidTransport }

  private static func isVerificationURI(_ value: String) -> Bool {
    guard value.hasPrefix("https://"), value.utf8.count > 8 else { return false }
    return value.unicodeScalars.allSatisfy {
      $0.value > 0x20 && !(0x7F...0x9F).contains($0.value)
    }
  }

  private static func decodeUUID(_ value: String) throws -> Data {
    let bytes = Array(value.utf8)
    guard bytes.count == 36,
      [8, 13, 18, 23].allSatisfy({ bytes[$0] == 0x2D }),
      bytes.enumerated().allSatisfy({ index, byte in
        [8, 13, 18, 23].contains(index)
          || (byte >= 0x30 && byte <= 0x39)
          || (byte >= 0x61 && byte <= 0x66)
      })
    else { throw DeviceLifecycleProtocolError.invalidEnvelope }
    return try lifecycleHexData(value.replacingOccurrences(of: "-", with: ""))
  }

  private static func encodeUUID(_ bytes: Data) throws -> String {
    guard bytes.count == 16 else { throw DeviceLifecycleProtocolError.invalidEnvelope }
    let hex = bytes.map { String(format: "%02x", $0) }.joined()
    return [
      String(hex.prefix(8)),
      String(hex.dropFirst(8).prefix(4)),
      String(hex.dropFirst(12).prefix(4)),
      String(hex.dropFirst(16).prefix(4)),
      String(hex.dropFirst(20)),
    ].joined(separator: "-")
  }

  private static func encodeUnsigned64(_ value: UInt64) -> Data {
    Data(
      stride(from: 56, through: 0, by: -8).map { shift in
        UInt8((value >> UInt64(shift)) & 0xFF)
      })
  }

  private static func decodeUnsigned64(_ bytes: Data) throws -> UInt64 {
    guard bytes.count == 8 else { throw DeviceLifecycleProtocolError.invalidEnvelope }
    let value = bytes.reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
    guard value <= maximumSafeInteger else {
      throw DeviceLifecycleProtocolError.invalidEnvelope
    }
    return value
  }

  private static func encodeFixed(_ bytes: Data, byteCount: Int) throws -> String {
    guard bytes.count == byteCount else { throw DeviceLifecycleProtocolError.invalidEnvelope }
    return DeviceAuthenticationProtocolV1.encodeCanonicalBase64URL(bytes)
  }

  private static func decodeASCII(_ bytes: Data) throws -> String {
    guard !bytes.isEmpty,
      bytes.allSatisfy({ $0 >= 0x20 && $0 <= 0x7E }),
      let value = String(data: bytes, encoding: .ascii)
    else { throw DeviceLifecycleProtocolError.invalidEnvelope }
    return value
  }
}

private struct LifecycleFrameReader {
  let data: Data
  private(set) var offset = 0
  var isAtEnd: Bool { offset == data.count }

  mutating func next() throws -> Data {
    guard offset + 2 <= data.count else {
      throw DeviceLifecycleProtocolError.invalidEnvelope
    }
    let length = Int(data[offset]) << 8 | Int(data[offset + 1])
    offset += 2
    guard offset + length <= data.count else {
      throw DeviceLifecycleProtocolError.invalidEnvelope
    }
    defer { offset += length }
    return data.subdata(in: offset..<(offset + length))
  }
}

private func lifecycleHexData(_ value: String) throws -> Data {
  guard value.count.isMultiple(of: 2) else {
    throw DeviceLifecycleProtocolError.invalidEnvelope
  }
  var data = Data()
  data.reserveCapacity(value.count / 2)
  var index = value.startIndex
  while index < value.endIndex {
    let next = value.index(index, offsetBy: 2)
    guard let byte = UInt8(value[index..<next], radix: 16) else {
      throw DeviceLifecycleProtocolError.invalidEnvelope
    }
    data.append(byte)
    index = next
  }
  return data
}

private struct LifecycleJSONPreflight {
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
    guard aggregateNodes < DeviceLifecycleLimitsV1.aggregateJsonNodes else {
      throw DeviceLifecycleProtocolError.limitExceeded
    }
    aggregateNodes += 1
    guard let current else { throw invalid() }
    switch current {
    case 0x7B:
      guard containerDepth + 1 <= DeviceLifecycleLimitsV1.nestingDepth else {
        throw DeviceLifecycleProtocolError.limitExceeded
      }
      try object(containerDepth: containerDepth + 1)
    case 0x5B:
      guard containerDepth + 1 <= DeviceLifecycleLimitsV1.nestingDepth else {
        throw DeviceLifecycleProtocolError.limitExceeded
      }
      try array(containerDepth: containerDepth + 1)
    case 0x22: _ = try string()
    case 0x74: try literal([0x74, 0x72, 0x75, 0x65])
    case 0x66: try literal([0x66, 0x61, 0x6C, 0x73, 0x65])
    case 0x6E: try literal([0x6E, 0x75, 0x6C, 0x6C])
    case 0x2D, 0x30...0x39: try number()
    default: throw invalid()
    }
  }

  private mutating func object(containerDepth: Int) throws {
    position += 1
    space()
    if take(0x7D) { return }
    var keys = Set<Data>()
    while true {
      let key = try string()
      guard keys.insert(key).inserted else {
        throw DeviceLifecycleProtocolError.duplicateKey
      }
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
      case 0x22: return Data(result)
      case 0x00...0x1F: throw invalid()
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
      default: result.append(byte)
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

  private mutating func number() throws {
    let start = position
    if take(0x2D), current == nil { throw invalid() }
    if take(0x30) {
      if let current, (0x30...0x39).contains(current) { throw invalid() }
    } else {
      guard let first = current, (0x31...0x39).contains(first) else { throw invalid() }
      position += 1
      while let digit = current, (0x30...0x39).contains(digit) { position += 1 }
    }
    if take(0x2E) {
      guard let first = current, (0x30...0x39).contains(first) else { throw invalid() }
      while let digit = current, (0x30...0x39).contains(digit) { position += 1 }
    }
    if current == 0x65 || current == 0x45 {
      position += 1
      if current == 0x2B || current == 0x2D { position += 1 }
      guard let first = current, (0x30...0x39).contains(first) else { throw invalid() }
      while let digit = current, (0x30...0x39).contains(digit) { position += 1 }
    }
    guard position > start else { throw invalid() }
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
  private func invalid() -> DeviceLifecycleProtocolError { .invalidJSON }
}
