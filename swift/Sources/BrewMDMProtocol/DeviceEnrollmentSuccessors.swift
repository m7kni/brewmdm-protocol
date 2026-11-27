import Foundation

extension DeviceEnrollmentRecordV2 {
  /// Checks the record shape, not whether custody was established by a commitment.
  public static func decode(_ data: Data) throws -> Self {
    typealias Limits = DeviceAuthenticationV2Limits
    do {
      try StrictJSONPreflight.validate(
        data, maximumBytes: Limits.enrollmentIngressBytes,
        maximumNestingDepth: Limits.nestingDepth, maximumNodes: Limits.aggregateJsonNodes,
        exactRootObjectMemberNames: Set(["platform", "deviceIdentityCustody", "deviceIdentityCustodyClass"].map { Data($0.utf8) })
      )
      guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
        let platform = object["platform"] as? String,
        let custody = object["deviceIdentityCustody"] as? String,
        let custodyClass = object["deviceIdentityCustodyClass"] as? String,
        matchesEnrollmentRecordV2(platform, custody, custodyClass)
      else { throw DeviceAuthenticationProtocolError.invalidTransport }
      return Self(platform: platform, deviceIdentityCustody: custody, deviceIdentityCustodyClass: custodyClass)
    } catch { throw DeviceAuthenticationProtocolError.invalidTransport }
  }
}

extension DeviceEnrollmentCommitmentProtocolV2 {
  /// Validates only v2. Select the proposal revision from the held claim context.
  public static func decodePlatformPrefixProposal(_ data: Data) throws -> DeviceEnrollmentPlatformPrefixProposalV2 {
    typealias Limits = DeviceEnrollmentCommitmentV1Limits
    do {
      try StrictJSONPreflight.validate(
        data, maximumBytes: Int(Limits.ingressBytes),
        maximumNestingDepth: Int(Limits.nestingDepth), maximumNodes: Int(Limits.aggregateJsonNodes),
        exactRootObjectMemberNames: Set(["platform", "deviceIdentityCustody", "homebrewPrefix"].map { Data($0.utf8) })
      )
      guard let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
        let platform = object["platform"] as? String,
        let custody = object["deviceIdentityCustody"] as? String,
        let prefix = object["homebrewPrefix"] as? String,
        custody.utf8.count <= DeviceEnrollmentCommitmentV2Limits.deviceIdentityCustodyUtf8Bytes,
        prefix.utf8.count <= Int(Limits.homebrewPrefixUtf8Bytes),
        matchesCommitmentV2Row(platform, custody, prefix)
      else { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
      return DeviceEnrollmentPlatformPrefixProposalV2(platform: platform, deviceIdentityCustody: custody, homebrewPrefix: prefix)
    } catch { throw DeviceEnrollmentCommitmentProtocolError.invalidProtocol }
  }

  /// Validates v2 and binds the original proposal bytes, not a JSON re-encoding.
  public static func platformPrefixProposalBodyDigest(_ data: Data) throws -> String {
    _ = try decodePlatformPrefixProposal(data)
    return DeviceAuthenticationProtocolV2.encodeCanonicalBase64URL(Data(SHA256.hash(data)))
  }
}
