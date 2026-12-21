import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

type JsonObject = Record<string, unknown>;

const typescriptRoot = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const repositoryRoot = resolve(typescriptRoot, "..");

function readJson(path: string): JsonObject {
  return JSON.parse(readFileSync(resolve(repositoryRoot, path), "utf8")) as JsonObject;
}

function requireArray(source: JsonObject, key: string, expected: readonly string[]): void {
  if (JSON.stringify(source[key]) !== JSON.stringify(expected))
    throw new Error(`unsupported ${key} in Wave 33 contract source`);
}

function readEnum(source: JsonObject, path: readonly string[]): string[] {
  let value: unknown = source;
  for (const key of path) value = (value as JsonObject)[key];
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    !value.every((item) => typeof item === "string")
  )
    throw new Error(`unsupported enum at ${path.join("/")}`);
  return value;
}

function requireEnum(
  source: JsonObject,
  path: readonly string[],
  expected: readonly string[],
): void {
  if (JSON.stringify(readEnum(source, path)) !== JSON.stringify(expected))
    throw new Error(`unsupported enum at ${path.join("/")}`);
}

function requireClosedSchema(source: JsonObject, id: string, required: readonly string[]): void {
  if (source.$id !== id || source.type !== "object" || source.additionalProperties !== false)
    throw new Error(`unsupported schema identity ${id}`);
  requireArray(source, "required", required);
}

function fingerprint(...sources: JsonObject[]): string {
  return createHash("sha256").update(JSON.stringify(sources)).digest("hex");
}

function swiftLiteral(value: unknown): string {
  if (typeof value === "string") return JSON.stringify(value);
  if (typeof value !== "number") throw new Error("unsupported Swift limit value");
  return String(value).replaceAll(/(?<=\d)(?=(\d{3})+$)/g, "_");
}

function goName(name: string): string {
  return `${name[0]?.toUpperCase() ?? ""}${name.slice(1)}`
    .replace(/Id(?=$|[A-Z])/g, "ID")
    .replace(/Sha256(?=$|[A-Z])/g, "SHA256")
    .replace(/P1363/g, "P1363")
    .replace(/UInt64/g, "Uint64");
}

function renderLimits(
  limits: JsonObject,
  names: { readonly typescript: string; readonly swift: string; readonly go: string },
): { readonly typescript: string; readonly swift: string; readonly go: string } {
  const entries = Object.entries(limits);
  if (
    entries.length === 0 ||
    entries.some(([, value]) => typeof value !== "number" && typeof value !== "string")
  )
    throw new Error("Wave 33 limits must contain only named number or string values");
  return {
    typescript: `export const ${names.typescript} = deepFreeze(${JSON.stringify(limits, null, 2)} as const);`,
    swift: `public enum ${names.swift} {\n${entries.map(([key, value]) => `  public static let ${key} = ${swiftLiteral(value)}`).join("\n")}\n}`,
    go: `const (\n${entries.map(([key, value]) => `\t${names.go}${goName(key)} = ${JSON.stringify(value)}`).join("\n")}\n)`,
  };
}

const endpointConfiguration = readJson("schema/endpoint-log-stream-configuration.v1.schema.json");
const endpointBatch = readJson("schema/endpoint-log-batch.v1.schema.json");
const endpointLimits = readJson("schema/endpoint-log-stream-limits.v1.json");
const diagnosticsDirective = readJson("schema/diagnostics-persistence-directive.v1.schema.json");
const diagnosticsLimits = readJson("schema/diagnostics-persistence-directive-limits.v1.json");

requireClosedSchema(
  endpointConfiguration,
  "urn:brewmdm:protocol:endpoint-log-stream-configuration:v1",
  ["schemaId", "protocolVersion", "state", "issuedAt", "expiresAt", "retentionClass"],
);
if (
  endpointBatch.$id !== "urn:brewmdm:protocol:endpoint-log-batch:v1" ||
  !Array.isArray(endpointBatch.oneOf)
)
  throw new Error("unsupported endpoint log batch union schema");
requireEnum(endpointConfiguration, ["properties", "state", "enum"], ["disabled", "enabled"]);
requireEnum(
  endpointConfiguration,
  ["properties", "retentionClass", "enum"],
  ["diagnostic", "audit"],
);
requireEnum(
  endpointBatch,
  ["$defs", "endpointLogBatchReceipt", "properties", "disposition", "enum"],
  ["accepted", "replayed", "refused"],
);
const localCommandKinds = {
  update: "update",
  upgradeAll: "upgrade-all",
  upgrade: "upgrade",
  install: "install",
  uninstall: "uninstall",
};
const logAttributeEnumPath = (name: string) =>
  ["$defs", name, "properties", "value", "properties", "stringValue", "enum"] as const;
requireEnum(
  endpointBatch,
  logAttributeEnumPath("localCommandAttribute"),
  Object.values(localCommandKinds),
);
const localCommandDispositions = readEnum(
  endpointBatch,
  logAttributeEnumPath("localCommandDispositionAttribute"),
);
const localCommandKey = "brewmdm.local-command";
requireClosedSchema(
  diagnosticsDirective,
  "urn:brewmdm:protocol:diagnostics-persistence-directive:v1",
  [
    "schemaId",
    "protocolVersion",
    "instanceId",
    "deviceId",
    "baselineRevision",
    "effectiveRevision",
    "signingKeyEpoch",
    "issuedAt",
    "expiresAt",
    "levels",
    "canonicalDirectiveSha256",
    "canonicalDirectiveLength",
    "signatures",
  ],
);
requireEnum(diagnosticsDirective, ["$defs", "level", "enum"], ["error", "info", "debug"]);

const endpointFingerprint = fingerprint(endpointConfiguration, endpointBatch, endpointLimits);
const diagnosticsFingerprint = fingerprint(diagnosticsDirective, diagnosticsLimits);
const endpointLimitBindings = renderLimits(endpointLimits, {
  typescript: "endpointLogStreamLimitsV1",
  swift: "EndpointLogStreamLimitsV1",
  go: "EndpointLogStreamV1",
});
const diagnosticsLimitBindings = renderLimits(diagnosticsLimits, {
  typescript: "diagnosticsPersistenceDirectiveLimitsV1",
  swift: "DiagnosticsPersistenceDirectiveLimitsV1",
  go: "DiagnosticsPersistenceDirectiveV1",
});

const deepFreeze = `const deepFreeze = <T>(value: T): T => {\n  if (value !== null && typeof value === "object") {\n    for (const child of Object.values(value)) deepFreeze(child);\n    Object.freeze(value);\n  }\n  return value;\n};`;

const endpointTypescript = `// biome-ignore-all format: generated source
// Generated by typescript/scripts/generate-wave33-contracts.mts. Do not edit.
// source-fingerprint: ${endpointFingerprint}

${deepFreeze}

${endpointLimitBindings.typescript}
export const endpointLogStreamConfigurationSchemaIdV1 = "urn:brewmdm:protocol:endpoint-log-stream-configuration:v1" as const;
export const endpointLogBatchSchemaIdV1 = "urn:brewmdm:protocol:endpoint-log-batch:v1" as const;
export const endpointLogBatchReceiptSchemaIdV1 = "urn:brewmdm:protocol:endpoint-log-batch-receipt:v1" as const;
export type EndpointLogStreamStateV1 = "disabled" | "enabled";
export type EndpointLogRetentionClassV1 = "diagnostic" | "audit";
export const endpointLogLocalCommandKeyV1 = ${JSON.stringify(localCommandKey)} as const;
export type EndpointLogLocalCommandKindV1 = ${Object.values(localCommandKinds)
  .map((value) => JSON.stringify(value))
  .join(" | ")};
export type EndpointLogSeverityV1 = "debug" | "info" | "error";
export type EndpointLogLossReasonV1 = "buffer-pressure" | "record-invalid" | "record-oversize" | "batch-oversize" | "authorization-expired" | "batch-expired" | "signing-unavailable" | "server-refused";
export type EndpointLogBatchDispositionV1 = "accepted" | "replayed" | "refused";
export type EndpointLogDeliveryHealthStateV1 = "healthy" | "authentication-unavailable" | "transport-retrying" | "signing-unavailable" | "terminal-refusal" | "backpressure";
export interface EndpointLogStreamConfigurationV1 { readonly schemaId: typeof endpointLogStreamConfigurationSchemaIdV1; readonly protocolVersion: 1; readonly state: EndpointLogStreamStateV1; readonly issuedAt: number; readonly expiresAt: number; readonly retentionClass: EndpointLogRetentionClassV1; }
export interface EndpointLogAttributeValueV1 { readonly stringValue: string; }
export interface EndpointLogAttributeV1 { readonly key: string; readonly value: EndpointLogAttributeValueV1; }
export interface EndpointLogRecordV1 { readonly timeUnixNano: string; readonly severityNumber: 5 | 9 | 17; readonly severityText: "DEBUG" | "INFO" | "ERROR"; readonly attributes: readonly EndpointLogAttributeV1[]; }
export interface EndpointLogScopeLogsV1 { readonly scope: Readonly<Record<string, never>>; readonly logRecords: readonly EndpointLogRecordV1[]; }
export interface EndpointLogResourceV1 { readonly attributes: readonly EndpointLogAttributeV1[]; }
export interface EndpointLogResourceLogsV1 { readonly resource: EndpointLogResourceV1; readonly scopeLogs: readonly [EndpointLogScopeLogsV1]; }
export interface EndpointLogLossIntervalV1 { readonly firstSequence: string; readonly lastSequence: string; readonly severity: EndpointLogSeverityV1; readonly reason: EndpointLogLossReasonV1; }
export interface EndpointLogBatchSignatureV1 { readonly purpose: "endpoint-log-batch-v1"; readonly domain: "brewmdm endpoint-log-batch v1"; readonly algorithm: "p256-sha256-p1363"; readonly value: string; }
export interface EndpointLogBatchEnvelopeV1 { readonly schemaId: typeof endpointLogBatchSchemaIdV1; readonly protocolVersion: 1; readonly batchId: string; readonly firstSequence: string; readonly lastSequence: string; readonly recordCount: string; readonly resourceLogs: readonly [EndpointLogResourceLogsV1]; readonly lossIntervals: readonly EndpointLogLossIntervalV1[]; readonly lossLedgerSha256: string; readonly uncompressedPayloadSha256: string; readonly signature: EndpointLogBatchSignatureV1; }
export interface EndpointLogBatchReceiptV1 { readonly schemaId: typeof endpointLogBatchReceiptSchemaIdV1; readonly protocolVersion: 1; readonly batchId: string; readonly firstSequence: string; readonly lastSequence: string; readonly receivedAt: number; readonly streamReceiptId: string; readonly disposition: EndpointLogBatchDispositionV1; }
export interface EndpointLogDeliveryHealthV1 { readonly state: EndpointLogDeliveryHealthStateV1; readonly lastAcknowledgedSequence: string; }
`;

const endpointSwift = `// Generated by typescript/scripts/generate-wave33-contracts.mts. Do not edit.
// source-fingerprint: ${endpointFingerprint}

import Foundation

${endpointLimitBindings.swift}
public enum EndpointLogStreamV1Constants { public static let configurationSchemaId = "urn:brewmdm:protocol:endpoint-log-stream-configuration:v1"; public static let batchSchemaId = "urn:brewmdm:protocol:endpoint-log-batch:v1"; public static let receiptSchemaId = "urn:brewmdm:protocol:endpoint-log-batch-receipt:v1"; public static let protocolVersion: UInt64 = 1 }
public enum EndpointLogStreamStateV1: String, Codable, Equatable, Sendable { case disabled, enabled }
public enum EndpointLogRetentionClassV1: String, Codable, Equatable, Sendable { case diagnostic, audit }
public enum EndpointLogLocalCommandKindV1: String, Codable, Equatable, Sendable { ${Object.entries(
  localCommandKinds,
)
  .map(([name, value]) => `case ${name} = ${JSON.stringify(value)}`)
  .join("; ")}; public static let attributeKey = ${JSON.stringify(localCommandKey)} }
public enum EndpointLogSeverityV1: String, Codable, Equatable, Sendable { case debug, info, error }
public enum EndpointLogLossReasonV1: String, Codable, Equatable, Sendable { case bufferPressure = "buffer-pressure"; case recordInvalid = "record-invalid"; case recordOversize = "record-oversize"; case batchOversize = "batch-oversize"; case authorizationExpired = "authorization-expired"; case batchExpired = "batch-expired"; case signingUnavailable = "signing-unavailable"; case serverRefused = "server-refused" }
public enum EndpointLogBatchDispositionV1: String, Codable, Equatable, Sendable { case accepted, replayed, refused }
public enum EndpointLogDeliveryHealthStateV1: String, Codable, Equatable, Sendable { case healthy; case authenticationUnavailable = "authentication-unavailable"; case transportRetrying = "transport-retrying"; case signingUnavailable = "signing-unavailable"; case terminalRefusal = "terminal-refusal"; case backpressure }
public struct EndpointLogStreamConfigurationV1: Codable, Equatable, Sendable { public var schemaId: String; public var protocolVersion: UInt64; public var state: EndpointLogStreamStateV1; public var issuedAt: UInt64; public var expiresAt: UInt64; public var retentionClass: EndpointLogRetentionClassV1; public init(schemaId: String = EndpointLogStreamV1Constants.configurationSchemaId, protocolVersion: UInt64 = EndpointLogStreamV1Constants.protocolVersion, state: EndpointLogStreamStateV1, issuedAt: UInt64, expiresAt: UInt64, retentionClass: EndpointLogRetentionClassV1) { self.schemaId = schemaId; self.protocolVersion = protocolVersion; self.state = state; self.issuedAt = issuedAt; self.expiresAt = expiresAt; self.retentionClass = retentionClass } }
public struct EndpointLogAttributeValueV1: Codable, Equatable, Sendable { public var stringValue: String; public init(stringValue: String) { self.stringValue = stringValue } }
public struct EndpointLogAttributeV1: Codable, Equatable, Sendable { public var key: String; public var value: EndpointLogAttributeValueV1; public init(key: String, value: EndpointLogAttributeValueV1) { self.key = key; self.value = value } }
public struct EndpointLogRecordV1: Codable, Equatable, Sendable { public var timeUnixNano: String; public var severityNumber: UInt64; public var severityText: String; public var attributes: [EndpointLogAttributeV1]; public init(timeUnixNano: String, severityNumber: UInt64, severityText: String, attributes: [EndpointLogAttributeV1]) { self.timeUnixNano = timeUnixNano; self.severityNumber = severityNumber; self.severityText = severityText; self.attributes = attributes } }
public struct EndpointLogScopeV1: Codable, Equatable, Sendable { public init() {} }
public struct EndpointLogScopeLogsV1: Codable, Equatable, Sendable { public var scope: EndpointLogScopeV1; public var logRecords: [EndpointLogRecordV1]; public init(scope: EndpointLogScopeV1 = .init(), logRecords: [EndpointLogRecordV1]) { self.scope = scope; self.logRecords = logRecords } }
public struct EndpointLogResourceV1: Codable, Equatable, Sendable { public var attributes: [EndpointLogAttributeV1]; public init(attributes: [EndpointLogAttributeV1]) { self.attributes = attributes } }
public struct EndpointLogResourceLogsV1: Codable, Equatable, Sendable { public var resource: EndpointLogResourceV1; public var scopeLogs: [EndpointLogScopeLogsV1]; public init(resource: EndpointLogResourceV1, scopeLogs: [EndpointLogScopeLogsV1]) { self.resource = resource; self.scopeLogs = scopeLogs } }
public struct EndpointLogLossIntervalV1: Codable, Equatable, Sendable { public var firstSequence: String; public var lastSequence: String; public var severity: EndpointLogSeverityV1; public var reason: EndpointLogLossReasonV1; public init(firstSequence: String, lastSequence: String, severity: EndpointLogSeverityV1, reason: EndpointLogLossReasonV1) { self.firstSequence = firstSequence; self.lastSequence = lastSequence; self.severity = severity; self.reason = reason } }
public struct EndpointLogBatchSignatureV1: Codable, Equatable, Sendable { public var purpose: String; public var domain: String; public var algorithm: String; public var value: String; public init(purpose: String = "endpoint-log-batch-v1", domain: String = "brewmdm endpoint-log-batch v1", algorithm: String = "p256-sha256-p1363", value: String) { self.purpose = purpose; self.domain = domain; self.algorithm = algorithm; self.value = value } }
public struct EndpointLogBatchEnvelopeV1: Codable, Equatable, Sendable { public var schemaId: String; public var protocolVersion: UInt64; public var batchId: String; public var firstSequence: String; public var lastSequence: String; public var recordCount: String; public var resourceLogs: [EndpointLogResourceLogsV1]; public var lossIntervals: [EndpointLogLossIntervalV1]; public var lossLedgerSha256: String; public var uncompressedPayloadSha256: String; public var signature: EndpointLogBatchSignatureV1; public init(schemaId: String = EndpointLogStreamV1Constants.batchSchemaId, protocolVersion: UInt64 = EndpointLogStreamV1Constants.protocolVersion, batchId: String, firstSequence: String, lastSequence: String, recordCount: String, resourceLogs: [EndpointLogResourceLogsV1], lossIntervals: [EndpointLogLossIntervalV1], lossLedgerSha256: String, uncompressedPayloadSha256: String, signature: EndpointLogBatchSignatureV1) { self.schemaId = schemaId; self.protocolVersion = protocolVersion; self.batchId = batchId; self.firstSequence = firstSequence; self.lastSequence = lastSequence; self.recordCount = recordCount; self.resourceLogs = resourceLogs; self.lossIntervals = lossIntervals; self.lossLedgerSha256 = lossLedgerSha256; self.uncompressedPayloadSha256 = uncompressedPayloadSha256; self.signature = signature } }
public struct EndpointLogBatchReceiptV1: Codable, Equatable, Sendable { public var schemaId: String; public var protocolVersion: UInt64; public var batchId: String; public var firstSequence: String; public var lastSequence: String; public var receivedAt: UInt64; public var streamReceiptId: String; public var disposition: EndpointLogBatchDispositionV1 }
public struct EndpointLogDeliveryHealthV1: Codable, Equatable, Sendable { public var state: EndpointLogDeliveryHealthStateV1; public var lastAcknowledgedSequence: String }
`;

const endpointGo = `// Code generated by typescript/scripts/generate-wave33-contracts.mts. DO NOT EDIT.
// source-fingerprint: ${endpointFingerprint}

package endpointlogstream

${endpointLimitBindings.go}
const ConfigurationSchemaIDV1 = "urn:brewmdm:protocol:endpoint-log-stream-configuration:v1"
const BatchSchemaIDV1 = "urn:brewmdm:protocol:endpoint-log-batch:v1"
const ReceiptSchemaIDV1 = "urn:brewmdm:protocol:endpoint-log-batch-receipt:v1"
type StreamStateV1 string
const ( StreamStateV1Disabled StreamStateV1 = "disabled"; StreamStateV1Enabled StreamStateV1 = "enabled" )
type RetentionClassV1 string
const ( RetentionClassV1Diagnostic RetentionClassV1 = "diagnostic"; RetentionClassV1Audit RetentionClassV1 = "audit" )
const LocalCommandKeyV1 = ${JSON.stringify(localCommandKey)}
type LocalCommandKindV1 string
const ( ${Object.entries(localCommandKinds)
  .map(
    ([name, value]) =>
      `LocalCommandKindV1${goName(name)} LocalCommandKindV1 = ${JSON.stringify(value)}`,
  )
  .join("; ")} )
func isLocalCommandDispositionV1(value string) bool {
  switch value {
  case ${localCommandDispositions.map((value) => JSON.stringify(value)).join(", ")}:
    return true
  }
  return false
}
type ConfigurationV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint64 \`json:"protocolVersion"\`; State StreamStateV1 \`json:"state"\`; IssuedAt uint64 \`json:"issuedAt"\`; ExpiresAt uint64 \`json:"expiresAt"\`; RetentionClass RetentionClassV1 \`json:"retentionClass"\` }
type AttributeValueV1 struct { StringValue string \`json:"stringValue"\` }
type AttributeV1 struct { Key string \`json:"key"\`; Value AttributeValueV1 \`json:"value"\` }
type RecordV1 struct { TimeUnixNano string \`json:"timeUnixNano"\`; SeverityNumber uint64 \`json:"severityNumber"\`; SeverityText string \`json:"severityText"\`; Attributes []AttributeV1 \`json:"attributes"\` }
type ScopeV1 struct {}
type ScopeLogsV1 struct { Scope ScopeV1 \`json:"scope"\`; LogRecords []RecordV1 \`json:"logRecords"\` }
type ResourceV1 struct { Attributes []AttributeV1 \`json:"attributes"\` }
type ResourceLogsV1 struct { Resource ResourceV1 \`json:"resource"\`; ScopeLogs []ScopeLogsV1 \`json:"scopeLogs"\` }
type LossIntervalV1 struct { FirstSequence string \`json:"firstSequence"\`; LastSequence string \`json:"lastSequence"\`; Severity string \`json:"severity"\`; Reason string \`json:"reason"\` }
type BatchSignatureV1 struct { Purpose string \`json:"purpose"\`; Domain string \`json:"domain"\`; Algorithm string \`json:"algorithm"\`; Value string \`json:"value"\` }
type BatchEnvelopeV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint64 \`json:"protocolVersion"\`; BatchID string \`json:"batchId"\`; FirstSequence string \`json:"firstSequence"\`; LastSequence string \`json:"lastSequence"\`; RecordCount string \`json:"recordCount"\`; ResourceLogs []ResourceLogsV1 \`json:"resourceLogs"\`; LossIntervals []LossIntervalV1 \`json:"lossIntervals"\`; LossLedgerSHA256 string \`json:"lossLedgerSha256"\`; UncompressedPayloadSHA256 string \`json:"uncompressedPayloadSha256"\`; Signature BatchSignatureV1 \`json:"signature"\` }
type BatchReceiptV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint64 \`json:"protocolVersion"\`; BatchID string \`json:"batchId"\`; FirstSequence string \`json:"firstSequence"\`; LastSequence string \`json:"lastSequence"\`; ReceivedAt uint64 \`json:"receivedAt"\`; StreamReceiptID string \`json:"streamReceiptId"\`; Disposition string \`json:"disposition"\` }
type DeliveryHealthV1 struct { State string \`json:"state"\`; LastAcknowledgedSequence string \`json:"lastAcknowledgedSequence"\` }
`;

const diagnosticsTypescript = `// biome-ignore-all format: generated source
// Generated by typescript/scripts/generate-wave33-contracts.mts. Do not edit.
// source-fingerprint: ${diagnosticsFingerprint}

${deepFreeze}

${diagnosticsLimitBindings.typescript}
export const diagnosticsPersistenceDirectiveSchemaIdV1 = "urn:brewmdm:protocol:diagnostics-persistence-directive:v1" as const;
export type DiagnosticsPersistenceLevelV1 = "error" | "info" | "debug";
export interface DiagnosticsPersistenceLevelsV1 { readonly daemon: DiagnosticsPersistenceLevelV1; readonly containment: DiagnosticsPersistenceLevelV1; readonly rootHelper: DiagnosticsPersistenceLevelV1; }
export interface DiagnosticsPersistenceSignatureV1 { readonly epoch: number; readonly signature: string; }
export interface DiagnosticsPersistenceDirectiveV1 { readonly schemaId: typeof diagnosticsPersistenceDirectiveSchemaIdV1; readonly protocolVersion: 1; readonly instanceId: string; readonly deviceId: string; readonly baselineRevision: number; readonly effectiveRevision: number; readonly signingKeyEpoch: number; readonly issuedAt: number; readonly expiresAt: number; readonly levels: DiagnosticsPersistenceLevelsV1; readonly canonicalDirectiveSha256: string; readonly canonicalDirectiveLength: number; readonly signatures: readonly DiagnosticsPersistenceSignatureV1[]; }
`;

const diagnosticsSwift = `// Generated by typescript/scripts/generate-wave33-contracts.mts. Do not edit.
// source-fingerprint: ${diagnosticsFingerprint}

import Foundation

${diagnosticsLimitBindings.swift}
public enum DiagnosticsPersistenceDirectiveV1Constants { public static let schemaId = "urn:brewmdm:protocol:diagnostics-persistence-directive:v1"; public static let protocolVersion: UInt64 = 1 }
public enum DiagnosticsPersistenceLevelV1: String, Codable, Equatable, Sendable { case error, info, debug }
public struct DiagnosticsPersistenceLevelsV1: Codable, Equatable, Sendable { public var daemon: DiagnosticsPersistenceLevelV1; public var containment: DiagnosticsPersistenceLevelV1; public var rootHelper: DiagnosticsPersistenceLevelV1; public init(daemon: DiagnosticsPersistenceLevelV1, containment: DiagnosticsPersistenceLevelV1, rootHelper: DiagnosticsPersistenceLevelV1) { self.daemon = daemon; self.containment = containment; self.rootHelper = rootHelper } }
public struct DiagnosticsPersistenceSignatureV1: Codable, Equatable, Sendable { public var epoch: UInt64; public var signature: String; public init(epoch: UInt64, signature: String) { self.epoch = epoch; self.signature = signature } }
public struct DiagnosticsPersistenceDirectiveV1: Codable, Equatable, Sendable { public var schemaId: String; public var protocolVersion: UInt64; public var instanceId: String; public var deviceId: String; public var baselineRevision: UInt64; public var effectiveRevision: UInt64; public var signingKeyEpoch: UInt64; public var issuedAt: UInt64; public var expiresAt: UInt64; public var levels: DiagnosticsPersistenceLevelsV1; public var canonicalDirectiveSha256: String; public var canonicalDirectiveLength: UInt64; public var signatures: [DiagnosticsPersistenceSignatureV1]; public init(schemaId: String = DiagnosticsPersistenceDirectiveV1Constants.schemaId, protocolVersion: UInt64 = DiagnosticsPersistenceDirectiveV1Constants.protocolVersion, instanceId: String, deviceId: String, baselineRevision: UInt64, effectiveRevision: UInt64, signingKeyEpoch: UInt64, issuedAt: UInt64, expiresAt: UInt64, levels: DiagnosticsPersistenceLevelsV1, canonicalDirectiveSha256: String, canonicalDirectiveLength: UInt64, signatures: [DiagnosticsPersistenceSignatureV1]) { self.schemaId = schemaId; self.protocolVersion = protocolVersion; self.instanceId = instanceId; self.deviceId = deviceId; self.baselineRevision = baselineRevision; self.effectiveRevision = effectiveRevision; self.signingKeyEpoch = signingKeyEpoch; self.issuedAt = issuedAt; self.expiresAt = expiresAt; self.levels = levels; self.canonicalDirectiveSha256 = canonicalDirectiveSha256; self.canonicalDirectiveLength = canonicalDirectiveLength; self.signatures = signatures } }
`;

const diagnosticsGo = `// Code generated by typescript/scripts/generate-wave33-contracts.mts. DO NOT EDIT.
// source-fingerprint: ${diagnosticsFingerprint}

package diagnosticspersistence

${diagnosticsLimitBindings.go}
const DirectiveSchemaIDV1 = "urn:brewmdm:protocol:diagnostics-persistence-directive:v1"
type LevelV1 string
const ( LevelV1Error LevelV1 = "error"; LevelV1Info LevelV1 = "info"; LevelV1Debug LevelV1 = "debug" )
type LevelsV1 struct { Daemon LevelV1 \`json:"daemon"\`; Containment LevelV1 \`json:"containment"\`; RootHelper LevelV1 \`json:"rootHelper"\` }
type SignatureV1 struct { Epoch uint64 \`json:"epoch"\`; Signature string \`json:"signature"\` }
type DirectiveV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint64 \`json:"protocolVersion"\`; InstanceID string \`json:"instanceId"\`; DeviceID string \`json:"deviceId"\`; BaselineRevision uint64 \`json:"baselineRevision"\`; EffectiveRevision uint64 \`json:"effectiveRevision"\`; SigningKeyEpoch uint64 \`json:"signingKeyEpoch"\`; IssuedAt uint64 \`json:"issuedAt"\`; ExpiresAt uint64 \`json:"expiresAt"\`; Levels LevelsV1 \`json:"levels"\`; CanonicalDirectiveSHA256 string \`json:"canonicalDirectiveSha256"\`; CanonicalDirectiveLength uint64 \`json:"canonicalDirectiveLength"\`; Signatures []SignatureV1 \`json:"signatures"\` }
`;

const outputs: Record<string, string> = {
  [resolve(typescriptRoot, "src/endpoint-log-stream-generated.ts")]: endpointTypescript,
  [resolve(repositoryRoot, "swift/Sources/BrewMDMProtocol/Generated/EndpointLogStreamV1.swift")]:
    endpointSwift,
  [resolve(repositoryRoot, "go/endpointlogstream/generated.go")]: execFileSync("gofmt", [], {
    input: endpointGo,
  }).toString(),
  [resolve(typescriptRoot, "src/diagnostics-persistence-directive-generated.ts")]:
    diagnosticsTypescript,
  [resolve(
    repositoryRoot,
    "swift/Sources/BrewMDMProtocol/Generated/DiagnosticsPersistenceDirectiveV1.swift",
  )]: diagnosticsSwift,
  [resolve(repositoryRoot, "go/diagnosticspersistence/generated.go")]: execFileSync("gofmt", [], {
    input: diagnosticsGo,
  }).toString(),
  [resolve(typescriptRoot, "vectors/endpoint-log-stream-configuration-v1.json")]: readFileSync(
    resolve(repositoryRoot, "vectors/valid/endpoint-log-stream-configuration-v1.json"),
    "utf8",
  ),
  [resolve(typescriptRoot, "vectors/endpoint-log-stream-configuration-disabled-v1.json")]:
    readFileSync(
      resolve(repositoryRoot, "vectors/valid/endpoint-log-stream-configuration-disabled-v1.json"),
      "utf8",
    ),
  [resolve(typescriptRoot, "vectors/endpoint-log-batch-v1.json")]: readFileSync(
    resolve(repositoryRoot, "vectors/valid/endpoint-log-batch-v1.json"),
    "utf8",
  ),
  [resolve(typescriptRoot, "vectors/endpoint-log-batch-receipt-v1.json")]: readFileSync(
    resolve(repositoryRoot, "vectors/valid/endpoint-log-batch-receipt-v1.json"),
    "utf8",
  ),
  [resolve(typescriptRoot, "vectors/endpoint-log-batch-refused-receipt-v1.json")]: readFileSync(
    resolve(repositoryRoot, "vectors/valid/endpoint-log-batch-refused-receipt-v1.json"),
    "utf8",
  ),
  [resolve(typescriptRoot, "vectors/diagnostics-persistence-directive-v1.json")]: readFileSync(
    resolve(repositoryRoot, "vectors/valid/diagnostics-persistence-directive-v1.json"),
    "utf8",
  ),
};

const check = process.argv.includes("--check");
for (const [path, expected] of Object.entries(outputs)) {
  if (check) {
    if (readFileSync(path, "utf8") !== expected)
      throw new Error(`generated Wave 33 contract output is stale: ${path}`);
  } else {
    mkdirSync(dirname(path), { recursive: true });
    writeFileSync(path, expected);
  }
}
