import Foundation

/// Wire data only. Decoding does not verify policy trust or authorise execution.
public enum AdminScriptProtocolV1 {
  public static func decodeResult(_ data: Data) throws -> AdminScriptResultV1 {
    try V4JSON.preflight(
      data, bytes: AdminScriptLimitsV1.resultOuterIngressBytes,
      depth: AdminScriptLimitsV1.resultNestingDepth,
      nodes: AdminScriptLimitsV1.resultAggregateJsonNodes,
      unsigned: ["effectiveRevision", "durationMillis", "exitCode"])
    try resultShape.validate(JSONSerialization.jsonObject(with: data))
    let value = try JSONDecoder().decode(AdminScriptResultV1.self, from: data)
    try validateResult(value)
    return value
  }

  /// Bind to the authenticated sender's exact, previously verified effective policy.
  public static func validateResultContext(
    _ value: AdminScriptResultV1, policy: EffectivePolicyEnvelopeV4
  ) throws {
    try validateResult(value)
    guard value.instanceId == policy.instanceId, value.deviceId == policy.deviceId,
      value.effectiveRevision == policy.effectiveRevision,
      let scripts = policy.payload.adminScripts,
      let script = scripts.first(where: { $0.scriptId == value.scriptId })
    else { throw invalid }
    try validateScripts(scripts)
    guard script.revisionId == value.revisionId, value.durationMillis <= script.limits.timeoutMillis,
      UInt64(value.stdout.utf8.count + value.stderr.utf8.count) <= script.limits.outputBytes,
      masked(value.stdout, keys: script.redactOutputKeys),
      masked(value.stderr, keys: script.redactOutputKeys)
    else { throw invalid }
    if let attribute = value.attribute {
      guard attribute.definitionId == script.attributeDefinitionId,
        masked(attribute.value, keys: script.redactOutputKeys)
      else { throw invalid }
    }
  }

  static func validateScripts(_ scripts: [AdminScriptV1]) throws {
    guard !scripts.isEmpty, scripts.count <= AdminScriptLimitsV1.maximumScripts else { throw invalid }
    var previous = Data()
    for script in scripts {
      let identity = try V4JSON.uuid(script.scriptId)
      _ = try V4JSON.uuid(script.revisionId)
      if let attribute = script.attributeDefinitionId { _ = try V4JSON.uuid(attribute) }
      guard previous.lexicographicallyPrecedes(identity), script.runAs == adminScriptRunAsV1,
        !script.source.isEmpty, script.source.utf8.count <= AdminScriptLimitsV1.sourceUtf8Bytes,
        !script.source.utf8.contains(0),
        (UInt64(AdminScriptLimitsV1.minimumTimeoutMillis)...UInt64(AdminScriptLimitsV1.maximumTimeoutMillis))
          .contains(script.limits.timeoutMillis),
        script.limits.outputBytes <= UInt64(AdminScriptLimitsV1.maximumOutputUtf8Bytes),
        script.redactOutputKeys.count <= AdminScriptLimitsV1.maximumRedactionKeys
      else { throw invalid }
      previous = identity
      switch script.schedule.kind {
      case "once":
        guard script.schedule.intervalSeconds == nil else { throw invalid }
      case "recurring":
        guard let interval = script.schedule.intervalSeconds,
          (UInt64(AdminScriptLimitsV1.minimumIntervalSeconds)...UInt64(AdminScriptLimitsV1.maximumIntervalSeconds))
            .contains(interval)
        else { throw invalid }
      default: throw invalid
      }
      var previousKey = Data()
      for key in script.redactOutputKeys {
        let bytes = Data(key.utf8)
        guard previousKey.lexicographicallyPrecedes(bytes),
          bytes.count <= AdminScriptLimitsV1.redactionKeyAsciiBytes,
          bytes.enumerated().allSatisfy({ index, byte in
            byte == 0x5f || (0x41...0x5a).contains(byte) || (0x61...0x7a).contains(byte)
              || (index > 0 && (0x30...0x39).contains(byte))
          })
        else { throw invalid }
        previousKey = bytes
      }
    }
  }

  private static func validateResult(_ value: AdminScriptResultV1) throws {
    guard value.schemaId == adminScriptResultSchemaIdV1,
      value.effectiveRevision <= EffectivePolicyV2Generated.maximumSafeInteger,
      value.exitCode <= UInt64(AdminScriptLimitsV1.maximumExitCode),
      value.durationMillis <= UInt64(AdminScriptLimitsV1.maximumTimeoutMillis),
      value.stdout.utf8.count + value.stderr.utf8.count <= AdminScriptLimitsV1.maximumOutputUtf8Bytes
    else { throw invalid }
    for id in [value.instanceId, value.deviceId, value.scriptId, value.revisionId, value.runId] {
      _ = try V4JSON.uuid(id)
    }
    if let attribute = value.attribute {
      _ = try V4JSON.uuid(attribute.definitionId)
      guard value.exitCode == 0, attribute.value.utf8.count <= AdminScriptLimitsV1.maximumAttributeUtf8Bytes
      else { throw invalid }
    }
  }

  private static func masked(_ text: String, keys: [String]) -> Bool {
    let protected = Set(keys.map { Data($0.utf8) })
    let mask = Data("[REDACTED]".utf8)
    for line in text.utf8.split(whereSeparator: { $0 == 0x0a || $0 == 0x0d }) {
      guard let equals = line.firstIndex(of: 0x3d), protected.contains(Data(line[..<equals])) else {
        continue
      }
      let value = Data(line[line.index(after: equals)...])
      if value != mask { return false }
    }
    return true
  }

  static let scriptShape: V4JSON.Shape = .object([
    "scriptId": .leaf, "revisionId": .leaf, "source": .leaf, "runAs": .leaf,
    "schedule": .object(["kind": .leaf, "intervalSeconds": .leaf], optional: ["intervalSeconds"]),
    "limits": .object(["timeoutMillis": .leaf, "outputBytes": .leaf]),
    "redactOutputKeys": .array(.leaf), "attributeDefinitionId": .leaf,
  ], optional: ["attributeDefinitionId"])

  private static let resultShape: V4JSON.Shape = .object([
    "schemaId": .leaf, "instanceId": .leaf, "deviceId": .leaf, "effectiveRevision": .leaf,
    "scriptId": .leaf, "revisionId": .leaf, "runId": .leaf, "exitCode": .leaf,
    "durationMillis": .leaf, "stdout": .leaf, "stderr": .leaf,
    "attribute": .object(["definitionId": .leaf, "value": .leaf]),
  ], optional: ["attribute"])
  private static var invalid: EffectivePolicyProtocolError { .invalidEnvelope }
}
