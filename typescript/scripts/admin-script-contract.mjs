// Schema and model fragments used by the signed effective-policy generator.
export function adminScriptContract(limits, v4) {
  const capability = "admin-script-policy/v1";
  const resultId = "urn:brewmdm:protocol:admin-script-result:v1";
  const runAs = "daemon-non-root";
  const keyPattern = "^[A-Za-z_][A-Za-z0-9_]*$(?![\\s\\S])";
  const sourcePattern = "^[^\\u0000]+$(?![\\s\\S])";
  const closed = (properties, optional = []) => ({
    type: "object",
    additionalProperties: false,
    required: Object.keys(properties).filter((name) => !optional.includes(name)),
    properties,
  });
  const integer = (minimum, maximum) => ({ type: "integer", minimum, maximum });
  const text = (maxLength) => ({ type: "string", maxLength });
  const uuid = { $ref: "#/$defs/uuid" };
  v4.$defs.payload.properties.adminScripts = {
    type: "array",
    minItems: 1,
    maxItems: limits.maximumScripts,
    items: { $ref: "#/$defs/adminScript" },
    $comment:
      "Strict codecs also enforce UTF-8 byte limits, script and key order, and capability admission.",
  };
  v4.$defs.adminScript = closed(
    {
      scriptId: uuid,
      revisionId: uuid,
      source: { ...text(limits.sourceUtf8Bytes), pattern: sourcePattern },
      runAs: { const: runAs },
      schedule: {
        oneOf: [
          closed({ kind: { const: "once" } }),
          closed({
            kind: { const: "recurring" },
            intervalSeconds: integer(limits.minimumIntervalSeconds, limits.maximumIntervalSeconds),
          }),
        ],
      },
      limits: closed({
        timeoutMillis: integer(limits.minimumTimeoutMillis, limits.maximumTimeoutMillis),
        outputBytes: integer(0, limits.maximumOutputUtf8Bytes),
      }),
      redactOutputKeys: {
        type: "array",
        maxItems: limits.maximumRedactionKeys,
        uniqueItems: true,
        items: { ...text(limits.redactionKeyAsciiBytes), pattern: keyPattern },
      },
      attributeDefinitionId: uuid,
    },
    ["attributeDefinitionId"],
  );
  const result = {
    $schema: v4.$schema,
    $id: resultId,
    title: "BrewMDM administrator script result v1",
    ...closed(
      {
        schemaId: { const: resultId },
        instanceId: uuid,
        deviceId: uuid,
        effectiveRevision: { $ref: "#/$defs/safeInteger" },
        scriptId: uuid,
        revisionId: uuid,
        runId: uuid,
        exitCode: integer(0, limits.maximumExitCode),
        durationMillis: integer(0, limits.maximumTimeoutMillis),
        stdout: text(limits.maximumOutputUtf8Bytes),
        stderr: text(limits.maximumOutputUtf8Bytes),
        attribute: closed({ definitionId: uuid, value: text(limits.maximumAttributeUtf8Bytes) }),
      },
      ["attribute"],
    ),
    allOf: [
      {
        if: { properties: { attribute: {} }, required: ["attribute"] },
        // biome-ignore lint/suspicious/noThenProperty: JSON Schema conditional keyword.
        then: { properties: { exitCode: { const: 0 } } },
      },
    ],
    $defs: { uuid: v4.$defs.uuid, safeInteger: v4.$defs.safeInteger },
    $comment:
      "Strict codecs apply combined UTF-8 output limits, require successful exit for attributes, and validate against the enrolled device's exact signed policy.",
  };
  const models = {
    AdminScriptScheduleV1: { kind: "text", intervalSeconds: "integer?" },
    AdminScriptRunLimitsV1: { timeoutMillis: "integer", outputBytes: "integer" },
    AdminScriptV1: {
      scriptId: "text",
      revisionId: "text",
      source: "text",
      runAs: "text",
      schedule: "AdminScriptScheduleV1",
      limits: "AdminScriptRunLimitsV1",
      redactOutputKeys: "texts",
      attributeDefinitionId: "text?",
    },
    AdminScriptAttributeV1: { definitionId: "text", value: "text" },
    AdminScriptResultV1: {
      schemaId: "text",
      instanceId: "text",
      deviceId: "text",
      effectiveRevision: "integer",
      scriptId: "text",
      revisionId: "text",
      runId: "text",
      exitCode: "integer",
      durationMillis: "integer",
      stdout: "text",
      stderr: "text",
      attribute: "AdminScriptAttributeV1?",
    },
  };
  return { capability, resultId, runAs, keyPattern, result, models };
}
