import { createHash } from "node:crypto";

type Json = Record<string, unknown>;

const LIMIT_KEYS = [
  "formatVersion",
  "protocolVersion",
  "ingressBytes",
  "nestingDepth",
  "offerRequestAggregateJsonNodes",
  "admissionAggregateJsonNodes",
  "maximumSafeInteger",
  "uuidUTF8Bytes",
  "sha256Base64URLUTF8Bytes",
  "formulaNameUTF8Bytes",
  "bottleTagUTF8Bytes",
  "artefactSHA256HexUTF8Bytes",
  "mirrorURLUTF8Bytes",
] as const;
const OFFER_REQUEST_FIELDS = [
  "schemaId",
  "protocolVersion",
  "operationId",
  "deliveryAttemptId",
  "offerDigest",
  "bottleTag",
] as const;
const ADMISSION_FIELDS = [
  "schemaId",
  "protocolVersion",
  "operationId",
  "deliveryAttemptId",
  "offerDigest",
  "materialisationJobId",
  "materialisationJobDigest",
  "assignmentId",
  "assignmentRevision",
  "assignmentDigest",
  "materialisationPlanId",
  "materialisationPlanDigest",
  "formulaName",
  "bottleTag",
  "artefactSha256",
  "mirrorUrl",
] as const;
const MEMBER_DEFINITIONS: Readonly<Record<string, string>> = {
  operationId: "uuid",
  deliveryAttemptId: "uuid",
  offerDigest: "sha256Base64URL",
  materialisationJobId: "uuid",
  materialisationJobDigest: "sha256Base64URL",
  assignmentId: "uuid",
  assignmentRevision: "assignmentRevision",
  assignmentDigest: "sha256Base64URL",
  materialisationPlanId: "uuid",
  materialisationPlanDigest: "sha256Base64URL",
  formulaName: "formulaName",
  bottleTag: "bottleTag",
  artefactSha256: "artefactSha256",
  mirrorUrl: "mirrorUrl",
};

const OFFER_REQUEST_SCHEMA_ID = "urn:brewmdm:protocol:homebrew-mirror-artefact-offer-request:v1";
const ADMISSION_SCHEMA_ID = "urn:brewmdm:protocol:homebrew-mirror-artefact-admission:v1";
const UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";
const SHA256_BASE64URL_PATTERN = "^[A-Za-z0-9_-]{43}$";
const FORMULA_NAME_PATTERN =
  "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$";
const BOTTLE_TAG_PATTERN = "^[a-z0-9][a-z0-9_]{0,63}$";
const ARTEFACT_SHA256_PATTERN = "^[0-9a-f]{64}$";

function object(value: unknown, label: string): Json {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`unsupported homebrew mirror artefact admission ${label}`);
  }
  return value as Json;
}

function exactKeys(source: Json, keys: readonly string[], label: string): void {
  const actual = Object.keys(source);
  if (actual.length !== keys.length || !keys.every((key) => actual.includes(key))) {
    throw new Error(`unsupported homebrew mirror artefact admission ${label} keys`);
  }
}

function number(limits: Json, key: (typeof LIMIT_KEYS)[number]): number {
  const value = limits[key];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(
      `homebrew mirror artefact admission limit ${key} must be a non-negative safe integer`,
    );
  }
  return value;
}

function definition(schema: Json, name: string): Json {
  return object(object(schema.$defs, "schema definitions")[name], `definition ${name}`);
}

function assertDefinitions(limits: Json, schema: Json, names: readonly string[]): void {
  const expected: Readonly<Record<string, Json>> = {
    uuid: { type: "string", maxLength: limits.uuidUTF8Bytes, pattern: UUID_PATTERN },
    sha256Base64URL: {
      type: "string",
      maxLength: limits.sha256Base64URLUTF8Bytes,
      pattern: SHA256_BASE64URL_PATTERN,
    },
    assignmentRevision: { type: "integer", minimum: 1, maximum: limits.maximumSafeInteger },
    formulaName: {
      type: "string",
      maxLength: limits.formulaNameUTF8Bytes,
      pattern: FORMULA_NAME_PATTERN,
    },
    bottleTag: {
      type: "string",
      maxLength: limits.bottleTagUTF8Bytes,
      pattern: BOTTLE_TAG_PATTERN,
    },
    artefactSha256: {
      type: "string",
      maxLength: limits.artefactSHA256HexUTF8Bytes,
      pattern: ARTEFACT_SHA256_PATTERN,
    },
  };
  exactKeys(object(schema.$defs, "schema definitions"), names, "definitions");
  for (const name of names) {
    const actual = definition(schema, name);
    if (name === "mirrorUrl") {
      if (
        actual.type !== "string" ||
        actual.maxLength !== limits.mirrorURLUTF8Bytes ||
        typeof actual.pattern !== "string" ||
        !actual.pattern.startsWith("^https://") ||
        !actual.pattern.endsWith(")+$")
      ) {
        throw new Error("unsupported homebrew mirror artefact admission mirrorUrl definition");
      }
      continue;
    }
    if (JSON.stringify(actual) !== JSON.stringify(expected[name])) {
      throw new Error(`unsupported homebrew mirror artefact admission definition ${name}`);
    }
  }
}

function assertRecord(
  limits: Json,
  schema: Json,
  schemaID: string,
  fields: readonly string[],
  definitions: readonly string[],
): void {
  if (
    schema.$id !== schemaID ||
    schema.type !== "object" ||
    schema.additionalProperties !== false ||
    JSON.stringify(schema.required) !== JSON.stringify(fields)
  ) {
    throw new Error(
      `unsupported homebrew mirror artefact admission schema identity for ${schemaID}`,
    );
  }
  const properties = object(schema.properties, "schema properties");
  exactKeys(properties, fields, `${schemaID} properties`);
  if (
    object(properties.schemaId, "schemaId").const !== schemaID ||
    object(properties.protocolVersion, "protocolVersion").const !== 1
  ) {
    throw new Error(`unsupported homebrew mirror artefact admission envelope for ${schemaID}`);
  }
  for (const field of fields.slice(2)) {
    const reference = object(properties[field], `property ${field}`).$ref;
    if (reference !== `#/$defs/${MEMBER_DEFINITIONS[field]}`) {
      throw new Error(`unsupported homebrew mirror artefact admission member ${field}`);
    }
  }
  assertDefinitions(limits, schema, definitions);
}

function requireContract(limits: Json, offerRequest: Json, admission: Json): void {
  exactKeys(limits, LIMIT_KEYS, "limits");
  for (const key of LIMIT_KEYS) number(limits, key);
  if (
    limits.formatVersion !== 1 ||
    limits.protocolVersion !== 1 ||
    limits.maximumSafeInteger !== Number.MAX_SAFE_INTEGER ||
    limits.offerRequestAggregateJsonNodes !== OFFER_REQUEST_FIELDS.length + 1 ||
    limits.admissionAggregateJsonNodes !== ADMISSION_FIELDS.length + 1
  ) {
    throw new Error("unsupported homebrew mirror artefact admission limits");
  }
  assertRecord(limits, offerRequest, OFFER_REQUEST_SCHEMA_ID, OFFER_REQUEST_FIELDS, [
    "uuid",
    "sha256Base64URL",
    "bottleTag",
  ]);
  assertRecord(limits, admission, ADMISSION_SCHEMA_ID, ADMISSION_FIELDS, [
    "uuid",
    "assignmentRevision",
    "sha256Base64URL",
    "formulaName",
    "bottleTag",
    "artefactSha256",
    "mirrorUrl",
  ]);
}

function swiftInteger(value: number): string {
  return value.toLocaleString("en-US").replaceAll(",", "_");
}

function pascalCase(value: string): string {
  return value
    .replaceAll(/(^|[^A-Za-z0-9])([A-Za-z0-9])/g, (_, __, character: string) =>
      character.toUpperCase(),
    )
    .replaceAll("Id", "ID")
    .replaceAll("Uuid", "UUID")
    .replaceAll("Sha256", "SHA256")
    .replaceAll("Url", "URL")
    .replaceAll("Utf8", "UTF8")
    .replaceAll("Json", "JSON");
}

const SWIFT_TYPES: Readonly<Record<string, string>> = {
  protocolVersion: "UInt64",
  assignmentRevision: "UInt64",
};
const GO_TYPES: Readonly<Record<string, string>> = {
  protocolVersion: "uint64",
  assignmentRevision: "uint64",
};

function swiftStruct(name: string, fields: readonly string[]): string {
  const members = fields.map((field) => `  public var ${field}: ${SWIFT_TYPES[field] ?? "String"}`);
  const parameters = fields
    .map((field) => `${field}: ${SWIFT_TYPES[field] ?? "String"}`)
    .join(", ");
  const assignments = fields.map((field) => `    self.${field} = ${field}`);
  return [
    `public struct ${name}: Codable, Equatable, Sendable {`,
    ...members,
    `  public init(${parameters}) {`,
    ...assignments,
    "  }",
    "}",
  ].join("\n");
}

function goStruct(name: string, fields: readonly string[]): string {
  return [
    `type ${name} struct {`,
    ...fields.map(
      (field) => `\t${pascalCase(field)} ${GO_TYPES[field] ?? "string"} \`json:"${field}"\``,
    ),
    "}",
  ].join("\n");
}

function typescriptInterface(name: string, schemaKey: string, fields: readonly string[]): string {
  return [
    `export interface ${name} {`,
    ...fields.map((field) => {
      if (field === "schemaId") {
        return `  readonly schemaId: typeof homebrewMirrorArtefactAdmissionSchemaIdsV1.${schemaKey};`;
      }
      if (field === "protocolVersion") return "  readonly protocolVersion: 1;";
      return `  readonly ${field}: ${field === "assignmentRevision" ? "number" : "string"};`;
    }),
    "}",
  ].join("\n");
}

export function renderHomebrewMirrorArtefactAdmissionBindings(
  limits: Json,
  offerRequest: Json,
  admission: Json,
): { readonly typescript: string; readonly swift: string; readonly go: string } {
  requireContract(limits, offerRequest, admission);
  const fingerprint = createHash("sha256")
    .update(JSON.stringify({ limits, offerRequest, admission }))
    .digest("hex");
  const entries = LIMIT_KEYS.map((key) => [key, number(limits, key)] as const);
  const mirrorURLPattern = definition(admission, "mirrorUrl").pattern as string;

  const typescript = `// biome-ignore-all format: generated source
// Generated by typescript/scripts/generate-homebrew-mirror-artefact-admission.mts. Do not edit.
// source-fingerprint: ${fingerprint}

export const homebrewMirrorArtefactAdmissionLimitsV1 = Object.freeze(${JSON.stringify(limits, null, 2)} as const);
export const homebrewMirrorArtefactAdmissionSchemaIdsV1 = Object.freeze({
  offerRequest: ${JSON.stringify(OFFER_REQUEST_SCHEMA_ID)},
  admission: ${JSON.stringify(ADMISSION_SCHEMA_ID)},
} as const);
export const homebrewMirrorArtefactAdmissionPatternsV1 = Object.freeze({
  uuid: ${JSON.stringify(UUID_PATTERN)},
  sha256Base64URL: ${JSON.stringify(SHA256_BASE64URL_PATTERN)},
  formulaName: ${JSON.stringify(FORMULA_NAME_PATTERN)},
  bottleTag: ${JSON.stringify(BOTTLE_TAG_PATTERN)},
  artefactSha256: ${JSON.stringify(ARTEFACT_SHA256_PATTERN)},
  mirrorUrl: ${JSON.stringify(mirrorURLPattern)},
} as const);
export const homebrewMirrorArtefactOfferRequestFieldsV1 = Object.freeze(${JSON.stringify(OFFER_REQUEST_FIELDS)} as const);
export const homebrewMirrorArtefactAdmissionFieldsV1 = Object.freeze(${JSON.stringify(ADMISSION_FIELDS)} as const);

${typescriptInterface("HomebrewMirrorArtefactOfferRequestV1", "offerRequest", OFFER_REQUEST_FIELDS)}
${typescriptInterface("HomebrewMirrorArtefactAdmissionV1", "admission", ADMISSION_FIELDS)}
`;

  const swift = `// Generated by typescript/scripts/generate-homebrew-mirror-artefact-admission.mts. Do not edit.
// source-fingerprint: ${fingerprint}

import Foundation

public enum HomebrewMirrorArtefactAdmissionLimitsV1 {
${entries.map(([key, value]) => `  public static let ${key}: UInt64 = ${swiftInteger(value)}`).join("\n")}
}
public enum HomebrewMirrorArtefactAdmissionV1Schema {
  public static let offerRequestID = ${JSON.stringify(OFFER_REQUEST_SCHEMA_ID)}
  public static let admissionID = ${JSON.stringify(ADMISSION_SCHEMA_ID)}
  public static let uuidPattern = ${JSON.stringify(UUID_PATTERN)}
  public static let sha256Base64URLPattern = ${JSON.stringify(SHA256_BASE64URL_PATTERN)}
  public static let formulaNamePattern = ${JSON.stringify(FORMULA_NAME_PATTERN)}
  public static let bottleTagPattern = ${JSON.stringify(BOTTLE_TAG_PATTERN)}
  public static let artefactSha256Pattern = ${JSON.stringify(ARTEFACT_SHA256_PATTERN)}
  public static let offerRequestFields = ${JSON.stringify(OFFER_REQUEST_FIELDS)}
  public static let admissionFields = ${JSON.stringify(ADMISSION_FIELDS)}
}
${swiftStruct("HomebrewMirrorArtefactOfferRequestV1", OFFER_REQUEST_FIELDS)}
${swiftStruct("HomebrewMirrorArtefactAdmissionV1", ADMISSION_FIELDS)}
`;

  const go = `// Code generated by typescript/scripts/generate-homebrew-mirror-artefact-admission.mts. DO NOT EDIT.
// source-fingerprint: ${fingerprint}

package protocol

const (
${entries.map(([key, value]) => `\tHomebrewMirrorArtefactAdmissionV1${pascalCase(key)} uint64 = ${value}`).join("\n")}
)

const (
\tHomebrewMirrorArtefactOfferRequestV1SchemaID = ${JSON.stringify(OFFER_REQUEST_SCHEMA_ID)}
\tHomebrewMirrorArtefactAdmissionV1SchemaID = ${JSON.stringify(ADMISSION_SCHEMA_ID)}
\tHomebrewMirrorArtefactAdmissionV1FormulaNamePattern = ${JSON.stringify(FORMULA_NAME_PATTERN)}
\tHomebrewMirrorArtefactAdmissionV1BottleTagPattern = ${JSON.stringify(BOTTLE_TAG_PATTERN)}
\tHomebrewMirrorArtefactAdmissionV1ArtefactSHA256Pattern = ${JSON.stringify(ARTEFACT_SHA256_PATTERN)}
)

var homebrewMirrorArtefactOfferRequestFieldsV1 = []string{
${OFFER_REQUEST_FIELDS.map((field) => `\t${JSON.stringify(field)},`).join("\n")}
}

var homebrewMirrorArtefactAdmissionFieldsV1 = []string{
${ADMISSION_FIELDS.map((field) => `\t${JSON.stringify(field)},`).join("\n")}
}

${goStruct("HomebrewMirrorArtefactOfferRequestV1", OFFER_REQUEST_FIELDS)}
${goStruct("HomebrewMirrorArtefactAdmissionV1", ADMISSION_FIELDS)}
`;

  return { typescript, swift, go };
}
