import { createHash } from "node:crypto";

type Json = Record<string, unknown>;

const LIMIT_KEYS = [
  "formatVersion",
  "protocolVersion",
  "assignmentIngressBytes",
  "reportIngressBytes",
  "nestingDepth",
  "assignmentAggregateJsonNodes",
  "reportAggregateJsonNodes",
  "maximumSafeInteger",
  "uuidUTF8Bytes",
  "sha256Base64URLUTF8Bytes",
] as const;
const ASSIGNMENT_FIELDS = [
  "schemaId",
  "protocolVersion",
  "instanceId",
  "assignmentId",
  "assignmentRevision",
  "materialisationPlanId",
  "materialisationPlanDigest",
  "configuration",
] as const;
const RECEIPT_FIELDS = [
  "schemaId",
  "protocolVersion",
  "receiptId",
  "instanceId",
  "deviceId",
  "assignmentId",
  "assignmentRevision",
  "materialisationPlanId",
  "materialisationPlanDigest",
  "assignmentDigest",
  "retainedAt",
] as const;
const REPORT_FIELDS = [
  "schemaId",
  "protocolVersion",
  "reportId",
  "instanceId",
  "deviceId",
  "effectiveState",
  "assignmentId",
  "assignmentRevision",
  "materialisationPlanId",
  "materialisationPlanDigest",
  "assignmentDigest",
  "transitionedAt",
] as const;

const ASSIGNMENT_SCHEMA_ID = "urn:brewmdm:protocol:homebrew-mirror-assignment:v1";
const RECEIPT_SCHEMA_ID = "urn:brewmdm:protocol:homebrew-mirror-assignment-receipt:v1";
const REPORT_SCHEMA_ID = "urn:brewmdm:protocol:homebrew-mirror-effective-report:v1";
const CONFIGURATION_SCHEMA_ID = "urn:brewmdm:protocol:homebrew-mirror-configuration:v1";
const UUID_PATTERN = "^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$";
const SHA256_BASE64URL_PATTERN = "^[A-Za-z0-9_-]{43}$";
const TIMESTAMP_PATTERN =
  "^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})$";

function exactKeys(source: Json, keys: readonly string[], label: string): void {
  const actual = Object.keys(source);
  if (actual.length !== keys.length || !keys.every((key) => actual.includes(key))) {
    throw new Error(`unsupported homebrew mirror assignment ${label} keys`);
  }
}

function object(value: unknown, label: string): Json {
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    throw new Error(`unsupported homebrew mirror assignment ${label}`);
  }
  return value as Json;
}

function number(limits: Json, key: (typeof LIMIT_KEYS)[number]): number {
  const value = limits[key];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`homebrew mirror assignment limit ${key} must be a non-negative safe integer`);
  }
  return value;
}

function property(schema: Json, name: string): Json {
  return object(object(schema.properties, "schema properties")[name], `property ${name}`);
}

function definition(schema: Json, name: string): Json {
  return object(object(schema.$defs, "schema definitions")[name], `definition ${name}`);
}

function assertScalarDefinitions(limits: Json, schema: Json): void {
  const uuid = definition(schema, "uuid");
  const revision = definition(schema, "assignmentRevision");
  const digest = definition(schema, "sha256Base64URL");
  if (
    uuid.type !== "string" ||
    uuid.maxLength !== limits.uuidUTF8Bytes ||
    uuid.pattern !== UUID_PATTERN ||
    revision.type !== "integer" ||
    revision.minimum !== 1 ||
    revision.maximum !== limits.maximumSafeInteger ||
    digest.type !== "string" ||
    digest.maxLength !== limits.sha256Base64URLUTF8Bytes ||
    digest.pattern !== SHA256_BASE64URL_PATTERN
  ) {
    throw new Error("unsupported homebrew mirror assignment scalar definitions");
  }
}

function assertRecord(
  limits: Json,
  schema: Json,
  schemaID: string,
  fields: readonly string[],
  eventID: string | undefined,
  timestamp: string | undefined,
): void {
  if (
    schema.$id !== schemaID ||
    schema.type !== "object" ||
    schema.additionalProperties !== false ||
    JSON.stringify(schema.required) !== JSON.stringify(fields)
  ) {
    throw new Error(`unsupported homebrew mirror assignment schema identity for ${schemaID}`);
  }
  const properties = object(schema.properties, "schema properties");
  exactKeys(properties, fields, `${schemaID} properties`);
  if (
    property(schema, "schemaId").const !== schemaID ||
    property(schema, "protocolVersion").const !== 1
  ) {
    throw new Error(`unsupported homebrew mirror assignment envelope for ${schemaID}`);
  }
  for (const name of ["instanceId", "assignmentId", "materialisationPlanId"]) {
    if (property(schema, name).$ref !== "#/$defs/uuid") {
      throw new Error(`unsupported homebrew mirror assignment UUID member ${name}`);
    }
  }
  for (const name of ["assignmentRevision"]) {
    if (property(schema, name).$ref !== "#/$defs/assignmentRevision") {
      throw new Error(`unsupported homebrew mirror assignment revision member ${name}`);
    }
  }
  for (const name of ["materialisationPlanDigest"]) {
    if (property(schema, name).$ref !== "#/$defs/sha256Base64URL") {
      throw new Error(`unsupported homebrew mirror assignment digest member ${name}`);
    }
  }
  if (eventID !== undefined && property(schema, eventID).$ref !== "#/$defs/uuid") {
    throw new Error(`unsupported homebrew mirror assignment event UUID ${eventID}`);
  }
  if (timestamp !== undefined) {
    const value = property(schema, timestamp);
    if (
      value.type !== "string" ||
      value.format !== "date-time" ||
      value.pattern !== TIMESTAMP_PATTERN
    ) {
      throw new Error(`unsupported homebrew mirror assignment timestamp ${timestamp}`);
    }
  }
  assertScalarDefinitions(limits, schema);
}

function requireContract(limits: Json, assignment: Json, receipt: Json, report: Json): void {
  exactKeys(limits, LIMIT_KEYS, "limits");
  for (const key of LIMIT_KEYS) number(limits, key);
  if (
    limits.formatVersion !== 1 ||
    limits.protocolVersion !== 1 ||
    limits.assignmentIngressBytes !== 65536 ||
    limits.reportIngressBytes !== 4096 ||
    limits.nestingDepth !== 13 ||
    limits.assignmentAggregateJsonNodes !== 8202 ||
    limits.reportAggregateJsonNodes !== 16 ||
    limits.maximumSafeInteger !== Number.MAX_SAFE_INTEGER ||
    limits.uuidUTF8Bytes !== 36 ||
    limits.sha256Base64URLUTF8Bytes !== 43
  ) {
    throw new Error("unsupported homebrew mirror assignment limits");
  }
  assertRecord(limits, assignment, ASSIGNMENT_SCHEMA_ID, ASSIGNMENT_FIELDS, undefined, undefined);
  if (property(assignment, "configuration").$ref !== CONFIGURATION_SCHEMA_ID) {
    throw new Error("unsupported homebrew mirror assignment configuration member");
  }
  assertRecord(limits, receipt, RECEIPT_SCHEMA_ID, RECEIPT_FIELDS, "receiptId", "retainedAt");
  if (
    property(receipt, "deviceId").$ref !== "#/$defs/uuid" ||
    property(receipt, "assignmentDigest").$ref !== "#/$defs/sha256Base64URL"
  ) {
    throw new Error("unsupported homebrew mirror assignment receipt members");
  }
  assertRecord(limits, report, REPORT_SCHEMA_ID, REPORT_FIELDS, "reportId", "transitionedAt");
  if (
    property(report, "deviceId").$ref !== "#/$defs/uuid" ||
    property(report, "assignmentDigest").$ref !== "#/$defs/sha256Base64URL" ||
    JSON.stringify(property(report, "effectiveState").enum) !==
      JSON.stringify(["selected", "cleared"])
  ) {
    throw new Error("unsupported homebrew mirror effective report members");
  }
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

export function renderHomebrewMirrorAssignmentBindings(
  limits: Json,
  assignment: Json,
  receipt: Json,
  report: Json,
): { readonly typescript: string; readonly swift: string; readonly go: string } {
  requireContract(limits, assignment, receipt, report);
  const fingerprint = createHash("sha256")
    .update(JSON.stringify({ limits, assignment, receipt, report }))
    .digest("hex");
  const entries = LIMIT_KEYS.map((key) => [key, number(limits, key)] as const);

  const typescript = `// biome-ignore-all format: generated source
// Generated by typescript/scripts/generate-homebrew-mirror-assignment.mts. Do not edit.
// source-fingerprint: ${fingerprint}

import type { HomebrewMirrorConfigurationV1 } from "./homebrew-mirror-configuration-generated.js";

export const homebrewMirrorAssignmentLimitsV1 = Object.freeze(${JSON.stringify(limits, null, 2)} as const);
export const homebrewMirrorAssignmentSchemaIdsV1 = Object.freeze({
  assignment: ${JSON.stringify(ASSIGNMENT_SCHEMA_ID)},
  receipt: ${JSON.stringify(RECEIPT_SCHEMA_ID)},
  effectiveReport: ${JSON.stringify(REPORT_SCHEMA_ID)},
} as const);
export const homebrewMirrorAssignmentPatternsV1 = Object.freeze({
  uuid: ${JSON.stringify(UUID_PATTERN)},
  sha256Base64URL: ${JSON.stringify(SHA256_BASE64URL_PATTERN)},
} as const);
export const homebrewMirrorAssignmentFieldsV1 = Object.freeze(${JSON.stringify(ASSIGNMENT_FIELDS)} as const);
export const homebrewMirrorAssignmentReceiptFieldsV1 = Object.freeze(${JSON.stringify(RECEIPT_FIELDS)} as const);
export const homebrewMirrorEffectiveReportFieldsV1 = Object.freeze(${JSON.stringify(REPORT_FIELDS)} as const);
export const homebrewMirrorEffectiveStatesV1 = Object.freeze(["selected", "cleared"] as const);
export type HomebrewMirrorEffectiveStateV1 = (typeof homebrewMirrorEffectiveStatesV1)[number];

export interface HomebrewMirrorAssignmentV1 {
  readonly schemaId: typeof homebrewMirrorAssignmentSchemaIdsV1.assignment;
  readonly protocolVersion: 1;
  readonly instanceId: string;
  readonly assignmentId: string;
  readonly assignmentRevision: number;
  readonly materialisationPlanId: string;
  readonly materialisationPlanDigest: string;
  readonly configuration: HomebrewMirrorConfigurationV1;
}
export interface HomebrewMirrorAssignmentReceiptV1 {
  readonly schemaId: typeof homebrewMirrorAssignmentSchemaIdsV1.receipt;
  readonly protocolVersion: 1;
  readonly receiptId: string;
  readonly instanceId: string;
  readonly deviceId: string;
  readonly assignmentId: string;
  readonly assignmentRevision: number;
  readonly materialisationPlanId: string;
  readonly materialisationPlanDigest: string;
  readonly assignmentDigest: string;
  readonly retainedAt: string;
}
export interface HomebrewMirrorEffectiveReportV1 {
  readonly schemaId: typeof homebrewMirrorAssignmentSchemaIdsV1.effectiveReport;
  readonly protocolVersion: 1;
  readonly reportId: string;
  readonly instanceId: string;
  readonly deviceId: string;
  readonly effectiveState: HomebrewMirrorEffectiveStateV1;
  readonly assignmentId: string;
  readonly assignmentRevision: number;
  readonly materialisationPlanId: string;
  readonly materialisationPlanDigest: string;
  readonly assignmentDigest: string;
  readonly transitionedAt: string;
}
`;

  const swift = `// Generated by typescript/scripts/generate-homebrew-mirror-assignment.mts. Do not edit.
// source-fingerprint: ${fingerprint}

import Foundation

public enum HomebrewMirrorAssignmentLimitsV1 {
${entries.map(([key, value]) => `  public static let ${key}: UInt64 = ${swiftInteger(value)}`).join("\n")}
}
public enum HomebrewMirrorAssignmentV1Schema {
  public static let assignmentID = ${JSON.stringify(ASSIGNMENT_SCHEMA_ID)}
  public static let receiptID = ${JSON.stringify(RECEIPT_SCHEMA_ID)}
  public static let effectiveReportID = ${JSON.stringify(REPORT_SCHEMA_ID)}
  public static let uuidPattern = ${JSON.stringify(UUID_PATTERN)}
  public static let sha256Base64URLPattern = ${JSON.stringify(SHA256_BASE64URL_PATTERN)}
  public static let assignmentFields = ${JSON.stringify(ASSIGNMENT_FIELDS)}
  public static let receiptFields = ${JSON.stringify(RECEIPT_FIELDS)}
  public static let effectiveReportFields = ${JSON.stringify(REPORT_FIELDS)}
}
public enum HomebrewMirrorEffectiveStateV1: String, Codable, Equatable, Sendable {
  case selected
  case cleared
}
public struct HomebrewMirrorAssignmentV1: Codable, Equatable, Sendable {
  public var schemaId: String
  public var protocolVersion: UInt64
  public var instanceId: String
  public var assignmentId: String
  public var assignmentRevision: UInt64
  public var materialisationPlanId: String
  public var materialisationPlanDigest: String
  public var configuration: HomebrewMirrorConfigurationV1
  public init(schemaId: String, protocolVersion: UInt64, instanceId: String, assignmentId: String, assignmentRevision: UInt64, materialisationPlanId: String, materialisationPlanDigest: String, configuration: HomebrewMirrorConfigurationV1) {
    self.schemaId = schemaId
    self.protocolVersion = protocolVersion
    self.instanceId = instanceId
    self.assignmentId = assignmentId
    self.assignmentRevision = assignmentRevision
    self.materialisationPlanId = materialisationPlanId
    self.materialisationPlanDigest = materialisationPlanDigest
    self.configuration = configuration
  }
}
public struct HomebrewMirrorAssignmentReceiptV1: Codable, Equatable, Sendable {
  public var schemaId: String
  public var protocolVersion: UInt64
  public var receiptId: String
  public var instanceId: String
  public var deviceId: String
  public var assignmentId: String
  public var assignmentRevision: UInt64
  public var materialisationPlanId: String
  public var materialisationPlanDigest: String
  public var assignmentDigest: String
  public var retainedAt: String
  public init(schemaId: String, protocolVersion: UInt64, receiptId: String, instanceId: String, deviceId: String, assignmentId: String, assignmentRevision: UInt64, materialisationPlanId: String, materialisationPlanDigest: String, assignmentDigest: String, retainedAt: String) {
    self.schemaId = schemaId
    self.protocolVersion = protocolVersion
    self.receiptId = receiptId
    self.instanceId = instanceId
    self.deviceId = deviceId
    self.assignmentId = assignmentId
    self.assignmentRevision = assignmentRevision
    self.materialisationPlanId = materialisationPlanId
    self.materialisationPlanDigest = materialisationPlanDigest
    self.assignmentDigest = assignmentDigest
    self.retainedAt = retainedAt
  }
}
public struct HomebrewMirrorEffectiveReportV1: Codable, Equatable, Sendable {
  public var schemaId: String
  public var protocolVersion: UInt64
  public var reportId: String
  public var instanceId: String
  public var deviceId: String
  public var effectiveState: HomebrewMirrorEffectiveStateV1
  public var assignmentId: String
  public var assignmentRevision: UInt64
  public var materialisationPlanId: String
  public var materialisationPlanDigest: String
  public var assignmentDigest: String
  public var transitionedAt: String
  public init(schemaId: String, protocolVersion: UInt64, reportId: String, instanceId: String, deviceId: String, effectiveState: HomebrewMirrorEffectiveStateV1, assignmentId: String, assignmentRevision: UInt64, materialisationPlanId: String, materialisationPlanDigest: String, assignmentDigest: String, transitionedAt: String) {
    self.schemaId = schemaId
    self.protocolVersion = protocolVersion
    self.reportId = reportId
    self.instanceId = instanceId
    self.deviceId = deviceId
    self.effectiveState = effectiveState
    self.assignmentId = assignmentId
    self.assignmentRevision = assignmentRevision
    self.materialisationPlanId = materialisationPlanId
    self.materialisationPlanDigest = materialisationPlanDigest
    self.assignmentDigest = assignmentDigest
    self.transitionedAt = transitionedAt
  }
}
`;

  const go = `// Code generated by typescript/scripts/generate-homebrew-mirror-assignment.mts. DO NOT EDIT.
// source-fingerprint: ${fingerprint}

package protocol

const (
${entries.map(([key, value]) => `\tHomebrewMirrorAssignmentV1${pascalCase(key)} uint64 = ${value}`).join("\n")}
)

const (
\tHomebrewMirrorAssignmentV1SchemaID = ${JSON.stringify(ASSIGNMENT_SCHEMA_ID)}
\tHomebrewMirrorAssignmentReceiptV1SchemaID = ${JSON.stringify(RECEIPT_SCHEMA_ID)}
\tHomebrewMirrorEffectiveReportV1SchemaID = ${JSON.stringify(REPORT_SCHEMA_ID)}
\tHomebrewMirrorAssignmentV1UUIDPattern = ${JSON.stringify(UUID_PATTERN)}
\tHomebrewMirrorAssignmentV1SHA256Base64URLPattern = ${JSON.stringify(SHA256_BASE64URL_PATTERN)}
)

type HomebrewMirrorEffectiveStateV1 string

const (
\tHomebrewMirrorEffectiveStateSelectedV1 HomebrewMirrorEffectiveStateV1 = "selected"
\tHomebrewMirrorEffectiveStateClearedV1 HomebrewMirrorEffectiveStateV1 = "cleared"
)

var homebrewMirrorAssignmentFieldsV1 = []string{
${ASSIGNMENT_FIELDS.map((field) => `\t${JSON.stringify(field)},`).join("\n")}
}

var homebrewMirrorAssignmentReceiptFieldsV1 = []string{
${RECEIPT_FIELDS.map((field) => `\t${JSON.stringify(field)},`).join("\n")}
}

var homebrewMirrorEffectiveReportFieldsV1 = []string{
${REPORT_FIELDS.map((field) => `\t${JSON.stringify(field)},`).join("\n")}
}

type HomebrewMirrorAssignmentV1 struct {
\tSchemaID string \`json:"schemaId"\`
\tProtocolVersion uint64 \`json:"protocolVersion"\`
\tInstanceID string \`json:"instanceId"\`
\tAssignmentID string \`json:"assignmentId"\`
\tAssignmentRevision uint64 \`json:"assignmentRevision"\`
\tMaterialisationPlanID string \`json:"materialisationPlanId"\`
\tMaterialisationPlanDigest string \`json:"materialisationPlanDigest"\`
\tConfiguration HomebrewMirrorConfigurationV1 \`json:"configuration"\`
}
type HomebrewMirrorAssignmentReceiptV1 struct {
\tSchemaID string \`json:"schemaId"\`
\tProtocolVersion uint64 \`json:"protocolVersion"\`
\tReceiptID string \`json:"receiptId"\`
\tInstanceID string \`json:"instanceId"\`
\tDeviceID string \`json:"deviceId"\`
\tAssignmentID string \`json:"assignmentId"\`
\tAssignmentRevision uint64 \`json:"assignmentRevision"\`
\tMaterialisationPlanID string \`json:"materialisationPlanId"\`
\tMaterialisationPlanDigest string \`json:"materialisationPlanDigest"\`
\tAssignmentDigest string \`json:"assignmentDigest"\`
\tRetainedAt string \`json:"retainedAt"\`
}
type HomebrewMirrorEffectiveReportV1 struct {
\tSchemaID string \`json:"schemaId"\`
\tProtocolVersion uint64 \`json:"protocolVersion"\`
\tReportID string \`json:"reportId"\`
\tInstanceID string \`json:"instanceId"\`
\tDeviceID string \`json:"deviceId"\`
\tEffectiveState HomebrewMirrorEffectiveStateV1 \`json:"effectiveState"\`
\tAssignmentID string \`json:"assignmentId"\`
\tAssignmentRevision uint64 \`json:"assignmentRevision"\`
\tMaterialisationPlanID string \`json:"materialisationPlanId"\`
\tMaterialisationPlanDigest string \`json:"materialisationPlanDigest"\`
\tAssignmentDigest string \`json:"assignmentDigest"\`
\tTransitionedAt string \`json:"transitionedAt"\`
}
`;

  return { typescript, swift, go };
}
