import Foundation
import Testing
@testable import BrewMDMProtocol

@Test("device authentication v2 keeps instance identity in the signed envelope")
func deviceAuthenticationV2BindsInstanceIdentity() throws {
  let vectorURL = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent()
    .appendingPathComponent("vectors/valid/device-authentication-v2.json")
  let vector = try JSONSerialization.jsonObject(with: Data(contentsOf: vectorURL)) as! [String: Any]
  let envelopes = vector["envelopes"] as! [[String: Any]]
  let publicKey = vector["publicKey"] as! String
  for item in envelopes {
    let envelope = try DeviceAuthenticationProtocolV2.envelope(from: item["envelope"] as! [String: Any])
    let signed = try DeviceAuthenticationProtocolV2.buildSignedBytes(envelope)
    #expect(signed.map { String(format: "%02x", $0) }.joined() == item["signedBytesHex"] as! String)
    #expect(try DeviceAuthenticationProtocolV2.parseSignedBytes(signed).instanceId == envelope.instanceId)
    #expect(try DeviceAuthenticationProtocolV2.verifySignature(
      publicKey: publicKey, signature: item["signature"] as! String, envelope: envelope))
  }
}

@Test("device authentication v2 requires instance identity in strict proof challenges")
func deviceAuthenticationV2TransportRequiresInstanceIdentity() throws {
  let proof = authenticationProofV2()
  #expect(try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(proof)["instanceId"] as? String
    == "00112233-4455-6677-8899-aabbccddeeff")

  let missingInstance = try jsonData(removing: "instanceId", from: proof)
  #expect(throws: DeviceAuthenticationProtocolError.invalidTransport) {
    try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(missingInstance)
  }
}

@Test("device enrollment v2 embedded proof requires instance identity")
func deviceEnrollmentV2EmbeddedProofRequiresInstanceIdentity() throws {
  var claim = try JSONSerialization.jsonObject(with: authenticationProofV2()) as! [String: Any]
  claim["messageType"] = "claim-consumption-challenge"
  claim["claimId"] = "11223344-5566-7788-99aa-bbccddeeff00"
  claim["challengeExpiresAt"] = claim.removeValue(forKey: "expiresAt")
  claim["proofKind"] = "enrollment-key-possession"
  claim["registeredRoute"] = "/agent/v1/enrollment/complete"
  let valid = try JSONSerialization.data(withJSONObject: claim)
  #expect(try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(valid)["instanceId"] as? String
    == "00112233-4455-6677-8899-aabbccddeeff")

  claim.removeValue(forKey: "instanceId")
  #expect(throws: DeviceAuthenticationProtocolError.invalidTransport) {
    try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(
      JSONSerialization.data(withJSONObject: claim))
  }
}

@Test("device authentication v2 strict transport rejects duplicate and unknown keys")
func deviceAuthenticationV2TransportRejectsDuplicateAndUnknownKeys() throws {
  let duplicate = Data(
    "{\"messageType\":\"proof-challenge\",\"messageType\":\"proof-challenge\"}".utf8)
  #expect(throws: DeviceAuthenticationProtocolError.duplicateKey) {
    try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(duplicate)
  }

  var object = try JSONSerialization.jsonObject(with: authenticationProofV2()) as! [String: Any]
  object["organizationId"] = "00112233-4455-6677-8899-aabbccddeeff"
  let unknown = try JSONSerialization.data(withJSONObject: object)
  #expect(throws: DeviceAuthenticationProtocolError.invalidTransport) {
    try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(unknown)
  }
}

@Test("device enrollment v2 owner approval uses instance identity")
func deviceEnrollmentV2OwnerApprovalRejectsOrganizationIdentity() throws {
  var projection: [String: Any] = [
    "messageType": "owner-approval-projection",
    "protocolVersion": DeviceAuthenticationV2Limits.protocolVersion,
    "claimId": "11223344-5566-7788-99aa-bbccddeeff00",
    "locatorCode": "ABCDEFGH",
    "instanceId": "00112233-4455-6677-8899-aabbccddeeff",
    "deviceId": "10213243-5465-7687-98a9-bacbdcedfe0f",
    "keyId": "ffeeddcc-bbaa-9988-7766-554433221100",
    "keyFingerprint": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8",
    "approvedDeviceName": "Mac",
    "approvedPlacement": NSNull(),
    "expiresAt": 1_785_753_900,
  ]
  #expect(try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(
    JSONSerialization.data(withJSONObject: projection))["instanceId"] as? String
    == "00112233-4455-6677-8899-aabbccddeeff")

  projection["organizationId"] = projection.removeValue(forKey: "instanceId")
  #expect(throws: DeviceAuthenticationProtocolError.invalidTransport) {
    try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(
      JSONSerialization.data(withJSONObject: projection))
  }
}

@Test("device authentication v2 applies byte-first strict JSON preflight limits")
func deviceAuthenticationV2TransportPreflightsBytesAndStructure() throws {
  #expect(throws: DeviceAuthenticationProtocolError.invalidJSON) {
    try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(Data([0xFF]))
  }
  #expect(throws: DeviceAuthenticationProtocolError.limitExceeded) {
    try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(
      Data(repeating: 0x20, count: DeviceAuthenticationV2Limits.authenticationIngressBytes + 1))
  }

  let tooDeep = Data(
    (String(repeating: "[", count: DeviceAuthenticationV2Limits.nestingDepth + 1)
      + "0" + String(repeating: "]", count: DeviceAuthenticationV2Limits.nestingDepth + 1)).utf8)
  #expect(throws: DeviceAuthenticationProtocolError.limitExceeded) {
    try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(tooDeep)
  }

  let tooManyNodes = Data(
    ("[" + String(repeating: "0,", count: DeviceAuthenticationV2Limits.aggregateJsonNodes)
      + "0]").utf8)
  #expect(throws: DeviceAuthenticationProtocolError.limitExceeded) {
    try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(tooManyNodes)
  }
}

@Test("Swift consumes every shared device authentication v2 invalid vector")
func deviceAuthenticationV2ConsumesSharedInvalidCorpus() throws {
  let root = URL(fileURLWithPath: #filePath)
    .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    .deletingLastPathComponent()
  let invalid = try JSONSerialization.jsonObject(
    with: Data(contentsOf: root.appendingPathComponent("vectors/invalid/device-authentication-v2.json"))) as! [String: Any]
  let valid = try JSONSerialization.jsonObject(
    with: Data(contentsOf: root.appendingPathComponent("vectors/valid/device-authentication-v2.json"))) as! [String: Any]
  let publicKey = valid["publicKey"] as! String
  let vector = (valid["envelopes"] as! [[String: Any]]).last!
  let baseline = try DeviceAuthenticationProtocolV2.envelope(from: vector["envelope"] as! [String: Any])
  let signature = vector["signature"] as! String
  let baselineBytes = try DeviceAuthenticationProtocolV2.buildSignedBytes(baseline)

  for item in invalid["cases"] as! [[String: Any]] {
    let id = item["id"] as! String, operation = item["operation"] as! String
    switch operation {
    case "decode-base64url":
      var candidate = baseline; candidate.challenge = item["value"] as! String
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.buildSignedBytes(candidate) }
    case "validate-public-key":
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.validateP256PublicKey(item["value"] as! String) }
    case "validate-signature":
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.validateP1363Signature(item["value"] as! String) }
    case "parse-signed-bytes":
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.parseSignedBytes(try v2Data(hex: item["valueHex"] as! String)) }
    case "substitute":
      var candidate = baseline
      let value = item["value"]!
      switch item["field"] as! String {
      case "proofKind": candidate.proofKind = DeviceAuthenticationProofKindV2(rawValue: value as! String)!
      case "challenge": candidate.challenge = value as! String
      case "challengeId": candidate.challengeId = value as! String
      case "deviceId": candidate.deviceId = value as! String
      case "keyId": candidate.keyId = value as! String
      case "method": candidate.method = value as! String
      case "registeredRoute": candidate.registeredRoute = value as! String
      case "issuedAt": candidate.issuedAt = (value as! NSNumber).uint64Value
      case "expiresAt": candidate.expiresAt = (value as! NSNumber).uint64Value
      case "bodyDigest": candidate.bodyDigest = value as! String
      default: Issue.record("unknown substitution field for \(id)"); continue
      }
      do { #expect(try DeviceAuthenticationProtocolV2.buildSignedBytes(candidate) != baselineBytes, Comment(rawValue: id)) }
      catch { #expect(error is DeviceAuthenticationProtocolError, Comment(rawValue: id)) }
    case "expiry-equality":
      var candidate = baseline; candidate.expiresAt = candidate.issuedAt
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.buildSignedBytes(candidate) }
    case "decode-authentication-raw", "decode-enrollment-raw":
      let raw = try invalidRawV2(item["source"] as! [String: Any], root: root)
      expectV2Rejection(id) {
        if operation == "decode-authentication-raw" {
          _ = try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(raw)
        } else { _ = try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(raw) }
      }
    case "reject-verification-uri":
      var message = enrollmentCreatedV2(baseline); message["verificationUri"] = item["value"]
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(JSONSerialization.data(withJSONObject: message)) }
    case "mutate-instance-id":
      var candidate = baseline; candidate.instanceId = item["instanceId"] as! String
      #expect(try !DeviceAuthenticationProtocolV2.verifySignature(publicKey: publicKey, signature: signature, envelope: candidate), Comment(rawValue: id))
    case "reject-authentication-transport":
      var message = authenticationChallengeV2(baseline); message.removeValue(forKey: "instanceId")
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(JSONSerialization.data(withJSONObject: message)) }
    case "reject-enrollment-proof-transport":
      var message = enrollmentChallengeV2(baseline); message.removeValue(forKey: "instanceId")
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(JSONSerialization.data(withJSONObject: message)) }
    case "reject-owner-projection-transport":
      var message = ownerProjectionV2(baseline); message.removeValue(forKey: "instanceId"); message["organizationId"] = baseline.instanceId
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.decodeEnrollmentTransport(JSONSerialization.data(withJSONObject: message)) }
    case "duplicate-authentication-key":
      let data = try JSONSerialization.data(withJSONObject: authenticationChallengeV2(baseline))
      let marker = "\"instanceId\":\"\(baseline.instanceId)\","
      let duplicate = String(decoding: data, as: UTF8.self).replacingOccurrences(of: marker, with: marker + marker)
      expectV2Rejection(id) { _ = try DeviceAuthenticationProtocolV2.decodeAuthenticationTransport(Data(duplicate.utf8)) }
    default: Issue.record("unknown v2 invalid operation \(operation)")
    }
  }
}

private func authenticationProofV2() -> Data {
  try! JSONSerialization.data(withJSONObject: [
    "messageType": "proof-challenge",
    "protocolVersion": DeviceAuthenticationV2Limits.protocolVersion,
    "instanceId": "00112233-4455-6677-8899-aabbccddeeff",
    "proofKind": "device-session",
    "challenge": "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    "challengeId": "11223344-5566-7788-99aa-bbccddeeff00",
    "deviceId": "10213243-5465-7687-98a9-bacbdcedfe0f",
    "keyId": "ffeeddcc-bbaa-9988-7766-554433221100",
    "method": "POST",
    "registeredRoute": "/agent/v1/authentication/session",
    "issuedAt": 1_785_753_600,
    "expiresAt": 1_785_753_900,
    "bodyDigest": "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8",
  ])
}

private func jsonData(removing key: String, from data: Data) throws -> Data {
  var value = try JSONSerialization.jsonObject(with: data) as! [String: Any]
  value.removeValue(forKey: key)
  return try JSONSerialization.data(withJSONObject: value)
}

private func authenticationChallengeV2(_ envelope: DeviceAuthenticationSignedEnvelopeV2) -> [String: Any] {
  [
    "messageType": "proof-challenge", "protocolVersion": DeviceAuthenticationV2Limits.protocolVersion,
    "instanceId": envelope.instanceId, "proofKind": envelope.proofKind.rawValue,
    "challenge": envelope.challenge, "challengeId": envelope.challengeId, "deviceId": envelope.deviceId,
    "keyId": envelope.keyId, "method": envelope.method, "registeredRoute": envelope.registeredRoute,
    "issuedAt": envelope.issuedAt, "expiresAt": envelope.expiresAt, "bodyDigest": envelope.bodyDigest,
  ]
}

private func enrollmentChallengeV2(_ envelope: DeviceAuthenticationSignedEnvelopeV2) -> [String: Any] {
  [
    "messageType": "claim-consumption-challenge", "protocolVersion": DeviceAuthenticationV2Limits.protocolVersion,
    "claimId": envelope.challengeId, "instanceId": envelope.instanceId,
    "proofKind": "enrollment-key-possession", "challenge": envelope.challenge,
    "challengeId": envelope.challengeId, "deviceId": envelope.deviceId, "keyId": envelope.keyId,
    "method": "POST", "registeredRoute": "/agent/v1/enrollment/complete", "issuedAt": envelope.issuedAt,
    "challengeExpiresAt": envelope.expiresAt, "bodyDigest": envelope.bodyDigest,
  ]
}

private func enrollmentCreatedV2(_ envelope: DeviceAuthenticationSignedEnvelopeV2) -> [String: Any] {
  var message = enrollmentChallengeV2(envelope)
  message["messageType"] = "interactive-claim-created"; message["claimSecret"] = envelope.challenge
  message["locatorCode"] = "01ABCDEF"; message["verificationUri"] = "https://brewmdm.example/claim/01ABCDEF"
  message["expiresAt"] = envelope.expiresAt
  return message
}

private func ownerProjectionV2(_ envelope: DeviceAuthenticationSignedEnvelopeV2) -> [String: Any] {
  [
    "messageType": "owner-approval-projection", "protocolVersion": DeviceAuthenticationV2Limits.protocolVersion,
    "claimId": envelope.challengeId, "locatorCode": "01ABCDEF", "instanceId": envelope.instanceId,
    "deviceId": envelope.deviceId, "keyId": envelope.keyId, "keyFingerprint": envelope.bodyDigest,
    "approvedDeviceName": "Mac", "approvedPlacement": NSNull(), "expiresAt": envelope.expiresAt,
  ]
}

private func invalidRawV2(_ source: [String: Any], root: URL) throws -> Data {
  switch source["kind"] as! String {
  case "raw-file": return try Data(contentsOf: root.appendingPathComponent("vectors/invalid/\(source["file"] as! String)"))
  case "hex-bytes": return try v2Data(hex: source["hex"] as! String)
  case "generated-spaces": return Data(repeating: 0x20, count: source["encodedBytes"] as! Int)
  case "nested-arrays":
    let depth = source["depth"] as! Int
    return Data((String(repeating: "[", count: depth) + "null" + String(repeating: "]", count: depth)).utf8)
  case "flat-zero-array":
    return Data(("[" + Array(repeating: "0", count: source["scalarNodes"] as! Int).joined(separator: ",") + "]").utf8)
  default: throw DeviceAuthenticationProtocolError.invalidTransport
  }
}

private func v2Data(hex: String) throws -> Data {
  guard hex.count.isMultiple(of: 2) else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
  var result = Data(); var index = hex.startIndex
  while index < hex.endIndex {
    let end = hex.index(index, offsetBy: 2)
    guard let byte = UInt8(hex[index..<end], radix: 16) else { throw DeviceAuthenticationProtocolError.invalidEnvelope }
    result.append(byte); index = end
  }
  return result
}

private func expectV2Rejection(_ id: String, _ operation: () throws -> Void) {
  do {
    try operation()
    Issue.record("invalid v2 vector was accepted: \(id)")
  } catch {
    // The corpus case is accepted only when the named operation rejects it.
  }
}
