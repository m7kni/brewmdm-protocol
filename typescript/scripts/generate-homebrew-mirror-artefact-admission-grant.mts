import { createHash } from "node:crypto";

type Json = Record<string, unknown>;

const LIMIT_KEYS = [
  "formatVersion",
  "protocolVersion",
  "ingressBytes",
  "nestingDepth",
  "grantAggregateJsonNodes",
  "signedFrames",
  "frameLengthBytes",
  "maximumSafeInteger",
  "maximumTimestampSeconds",
  "maximumLifetimeSeconds",
  "maximumClockSkewSeconds",
  "uuidBytes",
  "uuidUTF8Bytes",
  "sha256Bytes",
  "sha256Base64URLUTF8Bytes",
  "artefactSHA256HexUTF8Bytes",
  "operationUTF8Bytes",
  "formulaNameUTF8Bytes",
  "bottleTagUTF8Bytes",
  "mirrorURLUTF8Bytes",
  "signatureBytes",
  "p1363SignatureTextBytes",
  "unsignedIntegerFrameBytes",
] as const;

const GRANT_FIELDS = [
  "schemaId",
  "protocolVersion",
  "grantId",
  "instanceId",
  "deviceId",
  "operationId",
  "deliveryAttemptId",
  "offerDigest",
  "operation",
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
  "signingKeyEpoch",
  "issuedAt",
  "expiresAt",
  "signature",
] as const;

const GRANT_OPERATIONS = ["install", "upgrade"] as const;

const MEMBER_DEFINITIONS: Readonly<Record<string, string>> = {
  grantId: "uuid",
  instanceId: "uuid",
  deviceId: "uuid",
  operationId: "uuid",
  deliveryAttemptId: "uuid",
  offerDigest: "sha256Base64URL",
  operation: "operation",
  materialisationJobId: "uuid",
  materialisationJobDigest: "sha256Base64URL",
  assignmentId: "uuid",
  assignmentRevision: "positiveSafeInteger",
  assignmentDigest: "sha256Base64URL",
  materialisationPlanId: "uuid",
  materialisationPlanDigest: "sha256Base64URL",
  formulaName: "formulaName",
  bottleTag: "bottleTag",
  artefactSha256: "artefactSha256",
  mirrorUrl: "mirrorUrl",
  signingKeyEpoch: "positiveSafeInteger",
  issuedAt: "issuedAt",
  expiresAt: "expiresAt",
  signature: "p1363Signature",
};

const GRANT_SCHEMA_ID = "urn:brewmdm:protocol:homebrew-mirror-artefact-admission-grant:v1";
const GRANT_DOMAIN = "brewmdm.homebrew-mirror-artefact-admission-grant";
const UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";
const SHA256_BASE64URL_PATTERN = "^[A-Za-z0-9_-]{43}$";
const FORMULA_NAME_PATTERN =
  "^[a-z0-9][a-z0-9-]{0,38}/[a-z0-9][a-z0-9-]{0,98}/[a-z0-9][a-z0-9+@._-]{0,127}$";
const BOTTLE_TAG_PATTERN = "^[a-z0-9][a-z0-9_]{0,63}$";
const ARTEFACT_SHA256_PATTERN = "^[0-9a-f]{64}$";
const P1363_SIGNATURE_PATTERN = "^[A-Za-z0-9_-]{86}$";

const DEFINITION_NAMES = [
  "uuid",
  "sha256Base64URL",
  "operation",
  "positiveSafeInteger",
  "issuedAt",
  "expiresAt",
  "formulaName",
  "bottleTag",
  "artefactSha256",
  "mirrorUrl",
  "p1363Signature",
] as const;

function object(value: unknown, label: string): Json {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`unsupported homebrew mirror artefact admission grant ${label}`);
  }
  return value as Json;
}

function exactKeys(source: Json, keys: readonly string[], label: string): void {
  const actual = Object.keys(source);
  if (actual.length !== keys.length || !keys.every((key) => actual.includes(key))) {
    throw new Error(`unsupported homebrew mirror artefact admission grant ${label} keys`);
  }
}

function number(limits: Json, key: (typeof LIMIT_KEYS)[number]): number {
  const value = limits[key];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(
      `homebrew mirror artefact admission grant limit ${key} must be a non-negative safe integer`,
    );
  }
  return value;
}

function definition(schema: Json, name: string): Json {
  return object(object(schema.$defs, "schema definitions")[name], `definition ${name}`);
}

function assertDefinitions(limits: Json, schema: Json): void {
  const expected: Readonly<Record<string, Json>> = {
    uuid: { type: "string", maxLength: limits.uuidUTF8Bytes, pattern: UUID_PATTERN },
    sha256Base64URL: {
      type: "string",
      maxLength: limits.sha256Base64URLUTF8Bytes,
      pattern: SHA256_BASE64URL_PATTERN,
    },
    operation: {
      type: "string",
      maxLength: limits.operationUTF8Bytes,
      enum: [...GRANT_OPERATIONS],
    },
    positiveSafeInteger: { type: "integer", minimum: 1, maximum: limits.maximumSafeInteger },
    issuedAt: { type: "integer", minimum: 0, maximum: limits.maximumTimestampSeconds },
    expiresAt: { type: "integer", minimum: 1, maximum: limits.maximumTimestampSeconds },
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
    p1363Signature: {
      type: "string",
      maxLength: limits.p1363SignatureTextBytes,
      pattern: P1363_SIGNATURE_PATTERN,
    },
  };
  exactKeys(object(schema.$defs, "schema definitions"), DEFINITION_NAMES, "definitions");
  for (const name of DEFINITION_NAMES) {
    const actual = definition(schema, name);
    if (name === "mirrorUrl") {
      if (
        actual.type !== "string" ||
        actual.maxLength !== limits.mirrorURLUTF8Bytes ||
        typeof actual.pattern !== "string" ||
        !actual.pattern.startsWith("^https://") ||
        !actual.pattern.endsWith(")+$")
      ) {
        throw new Error(
          "unsupported homebrew mirror artefact admission grant mirrorUrl definition",
        );
      }
      continue;
    }
    if (JSON.stringify(actual) !== JSON.stringify(expected[name])) {
      throw new Error(`unsupported homebrew mirror artefact admission grant definition ${name}`);
    }
  }
}

function requireContract(limits: Json, schema: Json): void {
  exactKeys(limits, LIMIT_KEYS, "limits");
  for (const key of LIMIT_KEYS) number(limits, key);
  if (
    limits.formatVersion !== 1 ||
    limits.protocolVersion !== 1 ||
    limits.nestingDepth !== 1 ||
    limits.grantAggregateJsonNodes !== GRANT_FIELDS.length + 1 ||
    limits.signedFrames !== GRANT_FIELDS.length - 1 ||
    limits.frameLengthBytes !== 2 ||
    limits.maximumSafeInteger !== Number.MAX_SAFE_INTEGER ||
    (limits.maximumTimestampSeconds as number) < 1 ||
    (limits.maximumTimestampSeconds as number) > Number.MAX_SAFE_INTEGER ||
    (limits.maximumLifetimeSeconds as number) < 1 ||
    limits.uuidBytes !== 16 ||
    limits.uuidUTF8Bytes !== 36 ||
    limits.sha256Bytes !== 32 ||
    limits.sha256Base64URLUTF8Bytes !== 43 ||
    limits.artefactSHA256HexUTF8Bytes !== 64 ||
    limits.operationUTF8Bytes !== 7 ||
    limits.signatureBytes !== 64 ||
    limits.p1363SignatureTextBytes !== 86 ||
    limits.unsignedIntegerFrameBytes !== 8
  ) {
    throw new Error("unsupported homebrew mirror artefact admission grant limits");
  }
  if (
    schema.$id !== GRANT_SCHEMA_ID ||
    schema.type !== "object" ||
    schema.additionalProperties !== false ||
    JSON.stringify(schema.required) !== JSON.stringify(GRANT_FIELDS)
  ) {
    throw new Error("unsupported homebrew mirror artefact admission grant schema identity");
  }
  const properties = object(schema.properties, "schema properties");
  exactKeys(properties, GRANT_FIELDS, "grant properties");
  if (
    object(properties.schemaId, "schemaId").const !== GRANT_SCHEMA_ID ||
    object(properties.protocolVersion, "protocolVersion").const !== 1
  ) {
    throw new Error("unsupported homebrew mirror artefact admission grant envelope");
  }
  for (const field of GRANT_FIELDS.slice(2)) {
    const reference = object(properties[field], `property ${field}`).$ref;
    if (reference !== `#/$defs/${MEMBER_DEFINITIONS[field]}`) {
      throw new Error(`unsupported homebrew mirror artefact admission grant member ${field}`);
    }
  }
  assertDefinitions(limits, schema);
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
  signingKeyEpoch: "UInt64",
  issuedAt: "UInt64",
  expiresAt: "UInt64",
};

const GO_TYPES: Readonly<Record<string, string>> = {
  protocolVersion: "uint64",
  assignmentRevision: "uint64",
  signingKeyEpoch: "uint64",
  issuedAt: "uint64",
  expiresAt: "uint64",
};

const TS_NUMERIC_FIELDS = new Set<string>([
  "assignmentRevision",
  "signingKeyEpoch",
  "issuedAt",
  "expiresAt",
]);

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

function typescriptInterfaces(): string {
  const unsignedFields = GRANT_FIELDS.filter((field) => field !== "signature");
  const lines = unsignedFields.map((field) => {
    if (field === "schemaId") {
      return "  readonly schemaId: typeof homebrewMirrorArtefactAdmissionGrantSchemaIdV1;";
    }
    if (field === "protocolVersion") return "  readonly protocolVersion: 1;";
    if (field === "operation") {
      return "  readonly operation: HomebrewMirrorArtefactAdmissionGrantOperationV1;";
    }
    return `  readonly ${field}: ${TS_NUMERIC_FIELDS.has(field) ? "number" : "string"};`;
  });
  return [
    "export interface HomebrewMirrorArtefactAdmissionGrantUnsignedV1 {",
    ...lines,
    "}",
    "export interface HomebrewMirrorArtefactAdmissionGrantV1 extends HomebrewMirrorArtefactAdmissionGrantUnsignedV1 {",
    "  readonly signature: string;",
    "}",
  ].join("\n");
}

export function renderHomebrewMirrorArtefactAdmissionGrantBindings(
  limits: Json,
  schema: Json,
): { readonly typescript: string; readonly swift: string; readonly go: string } {
  requireContract(limits, schema);
  const fingerprint = createHash("sha256").update(JSON.stringify({ limits, schema })).digest("hex");
  const entries = LIMIT_KEYS.map((key) => [key, number(limits, key)] as const);
  const mirrorURLPattern = definition(schema, "mirrorUrl").pattern as string;

  const typescript = `// biome-ignore-all format: generated source
// Generated by typescript/scripts/generate-homebrew-mirror-artefact-admission-grant.mts. Do not edit.
// source-fingerprint: ${fingerprint}

export const homebrewMirrorArtefactAdmissionGrantLimitsV1 = Object.freeze(${JSON.stringify(limits, null, 2)} as const);
export const homebrewMirrorArtefactAdmissionGrantSchemaIdV1 = ${JSON.stringify(GRANT_SCHEMA_ID)} as const;
export const homebrewMirrorArtefactAdmissionGrantDomainV1 = ${JSON.stringify(GRANT_DOMAIN)} as const;
export const homebrewMirrorArtefactAdmissionGrantOperationsV1 = Object.freeze(${JSON.stringify(GRANT_OPERATIONS)} as const);
export type HomebrewMirrorArtefactAdmissionGrantOperationV1 = (typeof homebrewMirrorArtefactAdmissionGrantOperationsV1)[number];
export const homebrewMirrorArtefactAdmissionGrantPatternsV1 = Object.freeze({
  uuid: ${JSON.stringify(UUID_PATTERN)},
  sha256Base64URL: ${JSON.stringify(SHA256_BASE64URL_PATTERN)},
  formulaName: ${JSON.stringify(FORMULA_NAME_PATTERN)},
  bottleTag: ${JSON.stringify(BOTTLE_TAG_PATTERN)},
  artefactSha256: ${JSON.stringify(ARTEFACT_SHA256_PATTERN)},
  mirrorUrl: ${JSON.stringify(mirrorURLPattern)},
  p1363Signature: ${JSON.stringify(P1363_SIGNATURE_PATTERN)},
} as const);
export const homebrewMirrorArtefactAdmissionGrantFieldsV1 = Object.freeze(${JSON.stringify(GRANT_FIELDS)} as const);

${typescriptInterfaces()}
`;

  const swift = `// Generated by typescript/scripts/generate-homebrew-mirror-artefact-admission-grant.mts. Do not edit.
// source-fingerprint: ${fingerprint}

import Foundation

public enum HomebrewMirrorArtefactAdmissionGrantLimitsV1 {
${entries.map(([key, value]) => `  public static let ${key}: UInt64 = ${swiftInteger(value)}`).join("\n")}
}
public enum HomebrewMirrorArtefactAdmissionGrantV1Schema {
  public static let grantID = ${JSON.stringify(GRANT_SCHEMA_ID)}
  public static let domain = ${JSON.stringify(GRANT_DOMAIN)}
  public static let operations = ${JSON.stringify(GRANT_OPERATIONS)}
  public static let uuidPattern = ${JSON.stringify(UUID_PATTERN)}
  public static let sha256Base64URLPattern = ${JSON.stringify(SHA256_BASE64URL_PATTERN)}
  public static let formulaNamePattern = ${JSON.stringify(FORMULA_NAME_PATTERN)}
  public static let bottleTagPattern = ${JSON.stringify(BOTTLE_TAG_PATTERN)}
  public static let artefactSha256Pattern = ${JSON.stringify(ARTEFACT_SHA256_PATTERN)}
  public static let p1363SignaturePattern = ${JSON.stringify(P1363_SIGNATURE_PATTERN)}
  public static let grantFields = ${JSON.stringify(GRANT_FIELDS)}
}
${swiftStruct("HomebrewMirrorArtefactAdmissionGrantV1", GRANT_FIELDS)}
`;

  const go = `// Code generated by typescript/scripts/generate-homebrew-mirror-artefact-admission-grant.mts. DO NOT EDIT.
// source-fingerprint: ${fingerprint}

package protocol

const (
${entries.map(([key, value]) => `\tHomebrewMirrorArtefactAdmissionGrantV1${pascalCase(key)} uint64 = ${value}`).join("\n")}
)

const (
\tHomebrewMirrorArtefactAdmissionGrantV1SchemaID              = ${JSON.stringify(GRANT_SCHEMA_ID)}
\tHomebrewMirrorArtefactAdmissionGrantV1Domain                = ${JSON.stringify(GRANT_DOMAIN)}
\tHomebrewMirrorArtefactAdmissionGrantV1OperationInstall      = "install"
\tHomebrewMirrorArtefactAdmissionGrantV1OperationUpgrade      = "upgrade"
\tHomebrewMirrorArtefactAdmissionGrantV1FormulaNamePattern    = ${JSON.stringify(FORMULA_NAME_PATTERN)}
\tHomebrewMirrorArtefactAdmissionGrantV1BottleTagPattern      = ${JSON.stringify(BOTTLE_TAG_PATTERN)}
\tHomebrewMirrorArtefactAdmissionGrantV1ArtefactSHA256Pattern = ${JSON.stringify(ARTEFACT_SHA256_PATTERN)}
\tHomebrewMirrorArtefactAdmissionGrantV1P1363SignaturePattern = ${JSON.stringify(P1363_SIGNATURE_PATTERN)}
)

var homebrewMirrorArtefactAdmissionGrantFieldsV1 = []string{
${GRANT_FIELDS.map((field) => `\t${JSON.stringify(field)},`).join("\n")}
}

${goStruct("HomebrewMirrorArtefactAdmissionGrantV1", GRANT_FIELDS)}
`;

  return { typescript, swift, go };
}
