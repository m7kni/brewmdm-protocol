import { createHash } from "node:crypto";

type JsonObject = Record<string, unknown>;

function numbers(value: JsonObject, label: string): void {
  if (
    !Object.values(value).every((item) => typeof item === "number" && Number.isSafeInteger(item))
  ) {
    throw new Error(`unsupported ${label} limits`);
  }
}

function fingerprint(...sources: JsonObject[]): string {
  const hash = createHash("sha256");
  for (const source of sources) hash.update(JSON.stringify(source));
  return hash.digest("hex");
}
function generatedSchemaValue(schema: JsonObject, path: string[]): unknown {
  let current: unknown = schema;
  for (const key of path) current = (current as JsonObject)[key];
  return current;
}
function closedStringEnum(schema: JsonObject, path: string[], label: string): string[] {
  const value = generatedSchemaValue(schema, path);
  if (!Array.isArray(value) || !value.every((item) => typeof item === "string"))
    throw new Error(`unsupported ${label}`);
  return value;
}
function assertSchemaLimit(schema: JsonObject, path: string[], expected: number): void {
  if (generatedSchemaValue(schema, path) !== expected)
    throw new Error(`operation schema limit drift at ${path.join(".")}`);
}
function assertVocabulary(actual: string[], expected: string[], label: string): void {
  if (actual.length !== expected.length || actual.some((value, index) => value !== expected[index]))
    throw new Error(`${label} vocabulary drift`);
}
function validateOperationSchemaLimits(
  schema: JsonObject,
  command: JsonObject,
  output: JsonObject,
): void {
  const defs = "$defs";
  assertSchemaLimit(schema, [defs, "safeInteger", "maximum"], command.maximumSafeInteger as number);
  assertSchemaLimit(
    schema,
    [defs, "reference", "properties", "identity", "maxLength"],
    command.packageIdentityUtf8Bytes as number,
  );
  assertSchemaLimit(
    schema,
    [defs, "operationTargetSnapshot", "properties", "targets", "maxItems"],
    command.operationTargets as number,
  );
  assertSchemaLimit(
    schema,
    [defs, "commandResult", "properties", "exitStatus", "allOf", "1", "maximum"],
    command.exitStatusMaximum as number,
  );
  assertSchemaLimit(
    schema,
    [defs, "outputManifest", "properties", "chunkDigests", "maxItems"],
    output.chunkCount as number,
  );
  if (
    generatedSchemaValue(schema, [
      defs,
      "operationOutputChunk",
      "properties",
      "ordinal",
      "allOf",
      "1",
      "const",
    ]) !== 0
  )
    throw new Error("operation output chunk ordinal must be zero");
  if (
    generatedSchemaValue(schema, [
      defs,
      "operationOutputChunkReceipt",
      "properties",
      "ordinal",
      "allOf",
      "1",
      "const",
    ]) !== 0
  )
    throw new Error("operation output chunk receipt ordinal must be zero");
  assertSchemaLimit(
    schema,
    [defs, "operationJournalRecord", "properties", "nextOutputOrdinal", "allOf", "1", "maximum"],
    output.chunkCount as number,
  );
  assertSchemaLimit(
    schema,
    [defs, "outputManifest", "properties", "redactedBytes", "allOf", "1", "maximum"],
    output.totalBytes as number,
  );
  assertSchemaLimit(
    schema,
    [defs, "operationOutputChunk", "properties", "payload", "maxLength"],
    Math.ceil(((output.chunkBytes as number) * 4) / 3),
  );
}

function constants(prefix: string, values: JsonObject, language: "ts" | "swift" | "go"): string {
  if (language === "ts")
    return Object.entries(values)
      .map(([key, value]) => `  ${key}: ${value},`)
      .join("\n");
  if (language === "swift")
    return Object.entries(values)
      .map(([key, value]) => `  public static let ${key}: UInt64 = ${value}`)
      .join("\n");
  return Object.entries(values)
    .map(([key, value]) => `\t${prefix}${key[0]?.toUpperCase()}${key.slice(1)} uint64 = ${value}`)
    .join("\n");
}

export function renderOperationBindings(
  command: JsonObject,
  output: JsonObject,
  transport: JsonObject,
  schema: JsonObject,
  outputSummarySchema: JsonObject,
): { typescript: string; swift: string; go: string } {
  numbers(command, "command");
  numbers(output, "operation output");
  numbers(transport, "operation transport");
  if (schema.$id !== "urn:brewmdm:protocol:operation:v1")
    throw new Error("unsupported operation schema");
  if (outputSummarySchema.$id !== "urn:brewmdm:protocol:operation-output-summary:v1")
    throw new Error("unsupported operation output summary schema");
  const outputSummaryCategories = closedStringEnum(
    outputSummarySchema,
    ["$defs", "categories", "items", "enum"],
    "operation output summary categories",
  );
  const outputSummaryTerminations = closedStringEnum(
    outputSummarySchema,
    ["properties", "termination", "enum"],
    "operation output summary terminations",
  );
  validateOperationSchemaLimits(schema, command, output);
  const readOnlyCommandSubcommands = [
    "config",
    "deps",
    "doctor",
    "info",
    "leaves",
    "list",
    "outdated",
    "search",
    "tap-info",
    "uses",
  ];
  const mutatingCommandSubcommands = ["cleanup", "link", "unlink", "pin", "unpin", "update"];
  const commandSubcommands = [...readOnlyCommandSubcommands, ...mutatingCommandSubcommands];
  assertVocabulary(
    closedStringEnum(
      schema,
      ["$defs", "commandRequest", "properties", "subcommand", "enum"],
      "command request subcommands",
    ),
    commandSubcommands,
    "command request subcommand",
  );
  assertVocabulary(
    closedStringEnum(
      schema,
      ["$defs", "commandOffer", "properties", "subcommand", "enum"],
      "command offer subcommands",
    ),
    commandSubcommands,
    "command offer subcommand",
  );
  for (const record of ["commandRequest", "commandOffer"]) {
    assertVocabulary(
      closedStringEnum(
        schema,
        ["$defs", record, "allOf", "0", "then", "properties", "subcommand", "enum"],
        `${record} mutating subcommands`,
      ),
      mutatingCommandSubcommands,
      `${record} mutating subcommand`,
    );
    assertVocabulary(
      closedStringEnum(
        schema,
        ["$defs", record, "allOf", "0", "else", "properties", "subcommand", "enum"],
        `${record} read-only subcommands`,
      ),
      readOnlyCommandSubcommands,
      `${record} read-only subcommand`,
    );
    assertSchemaLimit(schema, ["$defs", record, "properties", "flags", "maxItems"], 0);
  }
  const sourceFingerprint = fingerprint(command, output, transport, schema, outputSummarySchema);
  const ids = [
    "operation-request",
    "command-request",
    "operation-target-snapshot",
    "operation-offer",
    "command-offer",
    "operation-acknowledgement-request",
    "operation-acknowledgement-receipt",
    "operation-start-request",
    "operation-start-receipt",
    "operation-output-chunk",
    "operation-output-chunk-receipt",
    "operation-output-manifest",
    "command-result",
    "command-result-receipt",
    "operation-result",
    "operation-result-receipt",
    "operation-failure-request",
    "operation-failure-receipt",
    "operation-journal-record",
  ];
  const schemaIDs = new Map<string, string>([
    ...ids.map((id) => [id, `urn:brewmdm:protocol:${id}:v1`] as [string, string]),
    ["operation-output-summary", outputSummarySchema.$id as string],
  ]);
  const tsIDs = [...schemaIDs]
    .map(([id, schemaID]) => `  ${JSON.stringify(id)}: ${JSON.stringify(schemaID)},`)
    .join("\n");
  const swiftIDs = [...schemaIDs]
    .map(
      ([id, schemaID]) =>
        `  public static let ${id.replaceAll("-", "_")} = ${JSON.stringify(schemaID)}`,
    )
    .join("\n");
  return {
    typescript: `// biome-ignore-all format: generated source\n// Generated by typescript/scripts/generate.mts. Do not edit.\n// source-fingerprint: ${sourceFingerprint}\nexport const commandLimitsV1 = Object.freeze({\n${constants("", command, "ts")}\n} as const);\nexport const operationOutputLimitsV1 = Object.freeze({\n${constants("", output, "ts")}\n} as const);\nexport const operationTransportLimitsV1 = Object.freeze({\n${constants("", transport, "ts")}\n} as const);\nexport const operationSchemaIdsV1 = Object.freeze({\n${tsIDs}\n} as const);\nexport const operationOutputSummaryCategoriesV1 = Object.freeze(${JSON.stringify(outputSummaryCategories)} as const);\nexport const operationOutputSummaryTerminationsV1 = Object.freeze(${JSON.stringify(outputSummaryTerminations)} as const);\n`,
    swift: `// Generated by typescript/scripts/generate.mts. Do not edit.\n// source-fingerprint: ${sourceFingerprint}\nimport Foundation\n\npublic enum CommandLimitsV1 {\n${constants("Operation", command, "swift")}\n}\npublic enum OperationOutputLimitsV1 {\n${constants("OperationOutput", output, "swift")}\n}\npublic enum OperationTransportLimitsV1 {\n${constants("OperationTransport", transport, "swift")}\n}\npublic enum OperationSchemaIDsV1 {\n${swiftIDs}\n}\npublic enum OperationOutputSummaryVocabularyV1 {\n  public static let categories: [String] = ${JSON.stringify(outputSummaryCategories)}\n  public static let terminations: [String] = ${JSON.stringify(outputSummaryTerminations)}\n}\n`,
    go: `// Code generated by typescript/scripts/generate.mts. DO NOT EDIT.\n// source-fingerprint: ${sourceFingerprint}\n\npackage protocol\n\nconst (\n${constants("OperationCommand", command, "go")}\n)\n\nconst (\n${constants("OperationOutput", output, "go")}\n)\n\nconst (\n${constants("OperationTransport", transport, "go")}\n)\n\nvar operationOutputSummaryCategoriesV1 = []string{${outputSummaryCategories.map((value) => JSON.stringify(value)).join(", ")}}\nvar operationOutputSummaryTerminationsV1 = []string{${outputSummaryTerminations.map((value) => JSON.stringify(value)).join(", ")}}\n`,
  };
}
