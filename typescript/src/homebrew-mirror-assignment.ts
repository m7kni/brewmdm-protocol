import { createHash } from "node:crypto";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  type HomebrewMirrorAssignmentReceiptV1,
  type HomebrewMirrorAssignmentV1,
  type HomebrewMirrorEffectiveReportV1,
  homebrewMirrorAssignmentFieldsV1,
  homebrewMirrorAssignmentLimitsV1,
  homebrewMirrorAssignmentPatternsV1,
  homebrewMirrorAssignmentReceiptFieldsV1,
  homebrewMirrorAssignmentSchemaIdsV1,
  homebrewMirrorEffectiveReportFieldsV1,
  homebrewMirrorEffectiveStatesV1,
} from "./homebrew-mirror-assignment-generated.js";
import {
  decodeHomebrewMirrorConfigurationV1,
  encodeHomebrewMirrorConfigurationV1,
  type HomebrewMirrorConfigurationV1,
} from "./homebrew-mirror-configuration.js";
import { homebrewMirrorConfigurationFieldsV1 } from "./homebrew-mirror-configuration-generated.js";

export * from "./homebrew-mirror-assignment-generated.js";

export class HomebrewMirrorAssignmentProtocolError extends Error {
  constructor(readonly code: "invalid-transport" | "invalid-envelope") {
    super(code);
    this.name = "HomebrewMirrorAssignmentProtocolError";
  }
}

type HomebrewMirrorAssignmentPartialIdentityV1 = Readonly<{
  readonly instanceId: string;
  readonly assignmentId: string;
  readonly assignmentRevision: number;
  readonly materialisationPlanId: string;
  readonly materialisationPlanDigest: string;
  readonly assignmentDigest: string;
}>;

const encoder = new TextEncoder();
const uuidPattern = new RegExp(homebrewMirrorAssignmentPatternsV1.uuid, "u");
const digestPattern = new RegExp(homebrewMirrorAssignmentPatternsV1.sha256Base64URL, "u");
const timestampPattern =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|([+-])(\d{2}):(\d{2}))$/u;

function fail(code: HomebrewMirrorAssignmentProtocolError["code"]): never {
  throw new HomebrewMirrorAssignmentProtocolError(code);
}

function object(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exact(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  return (
    object(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function text(value: unknown): value is string {
  return typeof value === "string";
}

function boundedText(value: unknown, maximumBytes: number): value is string {
  return text(value) && encoder.encode(value).byteLength <= maximumBytes;
}

function uuid(value: unknown): value is string {
  return (
    boundedText(value, homebrewMirrorAssignmentLimitsV1.uuidUTF8Bytes) && uuidPattern.test(value)
  );
}

function digest(value: unknown): value is string {
  if (
    !boundedText(value, homebrewMirrorAssignmentLimitsV1.sha256Base64URLUTF8Bytes) ||
    !digestPattern.test(value)
  ) {
    return false;
  }
  const decoded = Buffer.from(value, "base64url");
  return decoded.byteLength === 32 && decoded.toString("base64url") === value;
}

function revision(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= homebrewMirrorAssignmentLimitsV1.maximumSafeInteger
  );
}

function validRFC3339(value: unknown): value is string {
  if (typeof value !== "string") return false;
  const match = timestampPattern.exec(value);
  if (match === null) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const offsetHour = Number(match[8] ?? "0");
  const offsetMinute = Number(match[9] ?? "0");
  if (
    month < 1 ||
    month > 12 ||
    hour > 23 ||
    minute > 59 ||
    second > 59 ||
    offsetHour > 23 ||
    offsetMinute > 59
  ) {
    return false;
  }
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day >= 1 && day <= (days[month - 1] ?? 0);
}

function validConfiguration(value: unknown): value is HomebrewMirrorConfigurationV1 {
  if (!exact(value, homebrewMirrorConfigurationFieldsV1)) return false;
  try {
    // The outer strict parser has already rejected duplicate nested members. Running the
    // established Cut 1 encoder and decoder here keeps the nested record on that decoder's
    // canonical URL, bound and closed-member contract as well.
    decodeHomebrewMirrorConfigurationV1(
      encodeHomebrewMirrorConfigurationV1(value as unknown as HomebrewMirrorConfigurationV1),
    );
    return true;
  } catch {
    return false;
  }
}

function validAssignment(value: unknown): value is HomebrewMirrorAssignmentV1 {
  if (!exact(value, homebrewMirrorAssignmentFieldsV1)) return false;
  return (
    value.schemaId === homebrewMirrorAssignmentSchemaIdsV1.assignment &&
    value.protocolVersion === homebrewMirrorAssignmentLimitsV1.protocolVersion &&
    uuid(value.instanceId) &&
    uuid(value.assignmentId) &&
    revision(value.assignmentRevision) &&
    uuid(value.materialisationPlanId) &&
    digest(value.materialisationPlanDigest) &&
    validConfiguration(value.configuration)
  );
}

function validReceipt(value: unknown): value is HomebrewMirrorAssignmentReceiptV1 {
  if (!exact(value, homebrewMirrorAssignmentReceiptFieldsV1)) return false;
  return (
    value.schemaId === homebrewMirrorAssignmentSchemaIdsV1.receipt &&
    value.protocolVersion === homebrewMirrorAssignmentLimitsV1.protocolVersion &&
    uuid(value.receiptId) &&
    uuid(value.instanceId) &&
    uuid(value.deviceId) &&
    uuid(value.assignmentId) &&
    revision(value.assignmentRevision) &&
    uuid(value.materialisationPlanId) &&
    digest(value.materialisationPlanDigest) &&
    digest(value.assignmentDigest) &&
    validRFC3339(value.retainedAt)
  );
}

function validReport(value: unknown): value is HomebrewMirrorEffectiveReportV1 {
  if (!exact(value, homebrewMirrorEffectiveReportFieldsV1)) return false;
  return (
    value.schemaId === homebrewMirrorAssignmentSchemaIdsV1.effectiveReport &&
    value.protocolVersion === homebrewMirrorAssignmentLimitsV1.protocolVersion &&
    uuid(value.reportId) &&
    uuid(value.instanceId) &&
    uuid(value.deviceId) &&
    (homebrewMirrorEffectiveStatesV1 as readonly unknown[]).includes(value.effectiveState) &&
    uuid(value.assignmentId) &&
    revision(value.assignmentRevision) &&
    uuid(value.materialisationPlanId) &&
    digest(value.materialisationPlanDigest) &&
    digest(value.assignmentDigest) &&
    validRFC3339(value.transitionedAt)
  );
}

function parse(
  bytes: Uint8Array,
  maximumBytes: number,
  aggregateJsonNodes: number,
): Record<string, unknown> {
  return decodeStrictProtocolJSONObject(
    bytes,
    maximumBytes,
    homebrewMirrorAssignmentLimitsV1.nestingDepth,
    aggregateJsonNodes,
    new Set(["protocolVersion", "assignmentRevision"]),
  );
}

function decodeAssignmentConfiguration(value: unknown): HomebrewMirrorConfigurationV1 {
  if (!validConfiguration(value)) fail("invalid-envelope");
  return value;
}

export function validHomebrewMirrorAssignmentV1(
  value: unknown,
): value is HomebrewMirrorAssignmentV1 {
  return validAssignment(value);
}

export function validHomebrewMirrorAssignmentReceiptV1(
  value: unknown,
): value is HomebrewMirrorAssignmentReceiptV1 {
  return validReceipt(value);
}

export function validHomebrewMirrorEffectiveReportV1(
  value: unknown,
): value is HomebrewMirrorEffectiveReportV1 {
  return validReport(value);
}

export function decodeHomebrewMirrorAssignmentV1(bytes: Uint8Array): HomebrewMirrorAssignmentV1 {
  let value: Record<string, unknown>;
  try {
    value = parse(
      bytes,
      homebrewMirrorAssignmentLimitsV1.assignmentIngressBytes,
      homebrewMirrorAssignmentLimitsV1.assignmentAggregateJsonNodes,
    );
  } catch {
    fail("invalid-transport");
  }
  if (!validAssignment(value)) fail("invalid-envelope");
  decodeAssignmentConfiguration(value.configuration);
  return value;
}

export function decodeHomebrewMirrorAssignmentReceiptV1(
  bytes: Uint8Array,
): HomebrewMirrorAssignmentReceiptV1 {
  let value: Record<string, unknown>;
  try {
    value = parse(
      bytes,
      homebrewMirrorAssignmentLimitsV1.reportIngressBytes,
      homebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes,
    );
  } catch {
    fail("invalid-transport");
  }
  if (!validReceipt(value)) fail("invalid-envelope");
  return value;
}

export function decodeHomebrewMirrorEffectiveReportV1(
  bytes: Uint8Array,
): HomebrewMirrorEffectiveReportV1 {
  let value: Record<string, unknown>;
  try {
    value = parse(
      bytes,
      homebrewMirrorAssignmentLimitsV1.reportIngressBytes,
      homebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes,
    );
  } catch {
    fail("invalid-transport");
  }
  if (!validReport(value)) fail("invalid-envelope");
  return value;
}

function configurationObject(value: HomebrewMirrorConfigurationV1): HomebrewMirrorConfigurationV1 {
  return {
    schemaId: value.schemaId,
    protocolVersion: value.protocolVersion,
    apiBaseURL: value.apiBaseURL,
    artifactBaseURL: value.artifactBaseURL,
    packageKind: value.packageKind,
    artifactDomainNoFallback: value.artifactDomainNoFallback,
    publicAPIFallback: value.publicAPIFallback,
    publicEgress: value.publicEgress,
    sourceBuildFallback: value.sourceBuildFallback,
  };
}

function assignmentObject(value: HomebrewMirrorAssignmentV1): object {
  return {
    schemaId: value.schemaId,
    protocolVersion: value.protocolVersion,
    instanceId: value.instanceId,
    assignmentId: value.assignmentId,
    assignmentRevision: value.assignmentRevision,
    materialisationPlanId: value.materialisationPlanId,
    materialisationPlanDigest: value.materialisationPlanDigest,
    configuration: configurationObject(value.configuration),
  };
}

export function encodeHomebrewMirrorAssignmentV1(value: HomebrewMirrorAssignmentV1): Uint8Array {
  if (!validAssignment(value)) fail("invalid-envelope");
  const bytes = encoder.encode(JSON.stringify(assignmentObject(value)));
  if (bytes.byteLength > homebrewMirrorAssignmentLimitsV1.assignmentIngressBytes) {
    fail("invalid-transport");
  }
  return bytes;
}

export function encodeHomebrewMirrorAssignmentReceiptV1(
  value: HomebrewMirrorAssignmentReceiptV1,
): Uint8Array {
  if (!validReceipt(value)) fail("invalid-envelope");
  const bytes = encoder.encode(
    JSON.stringify({
      schemaId: value.schemaId,
      protocolVersion: value.protocolVersion,
      receiptId: value.receiptId,
      instanceId: value.instanceId,
      deviceId: value.deviceId,
      assignmentId: value.assignmentId,
      assignmentRevision: value.assignmentRevision,
      materialisationPlanId: value.materialisationPlanId,
      materialisationPlanDigest: value.materialisationPlanDigest,
      assignmentDigest: value.assignmentDigest,
      retainedAt: value.retainedAt,
    }),
  );
  if (bytes.byteLength > homebrewMirrorAssignmentLimitsV1.reportIngressBytes) {
    fail("invalid-transport");
  }
  return bytes;
}

export function encodeHomebrewMirrorEffectiveReportV1(
  value: HomebrewMirrorEffectiveReportV1,
): Uint8Array {
  if (!validReport(value)) fail("invalid-envelope");
  const bytes = encoder.encode(
    JSON.stringify({
      schemaId: value.schemaId,
      protocolVersion: value.protocolVersion,
      reportId: value.reportId,
      instanceId: value.instanceId,
      deviceId: value.deviceId,
      effectiveState: value.effectiveState,
      assignmentId: value.assignmentId,
      assignmentRevision: value.assignmentRevision,
      materialisationPlanId: value.materialisationPlanId,
      materialisationPlanDigest: value.materialisationPlanDigest,
      assignmentDigest: value.assignmentDigest,
      transitionedAt: value.transitionedAt,
    }),
  );
  if (bytes.byteLength > homebrewMirrorAssignmentLimitsV1.reportIngressBytes) {
    fail("invalid-transport");
  }
  return bytes;
}

export function computeAssignmentDigestV1(bytes: Uint8Array): string {
  if (bytes.byteLength > homebrewMirrorAssignmentLimitsV1.assignmentIngressBytes) {
    fail("invalid-transport");
  }
  return createHash("sha256").update(bytes).digest("base64url");
}

export function verifyAssignmentDigestV1(bytes: Uint8Array, digestValue: string): boolean {
  return (
    bytes.byteLength <= homebrewMirrorAssignmentLimitsV1.assignmentIngressBytes &&
    digest(digestValue) &&
    computeAssignmentDigestV1(bytes) === digestValue
  );
}

function homebrewMirrorAssignmentPartialIdentityV1(
  value: HomebrewMirrorAssignmentV1,
  assignmentDigest: string,
): HomebrewMirrorAssignmentPartialIdentityV1;
function homebrewMirrorAssignmentPartialIdentityV1(
  value: HomebrewMirrorAssignmentReceiptV1 | HomebrewMirrorEffectiveReportV1,
): HomebrewMirrorAssignmentPartialIdentityV1;
function homebrewMirrorAssignmentPartialIdentityV1(
  value:
    | HomebrewMirrorAssignmentV1
    | HomebrewMirrorAssignmentReceiptV1
    | HomebrewMirrorEffectiveReportV1,
  assignmentDigest?: string,
): HomebrewMirrorAssignmentPartialIdentityV1 {
  const resolvedDigest = "assignmentDigest" in value ? value.assignmentDigest : assignmentDigest;
  if (!digest(resolvedDigest)) fail("invalid-envelope");
  return {
    instanceId: value.instanceId,
    assignmentId: value.assignmentId,
    assignmentRevision: value.assignmentRevision,
    materialisationPlanId: value.materialisationPlanId,
    materialisationPlanDigest: value.materialisationPlanDigest,
    assignmentDigest: resolvedDigest,
  };
}

function sameHomebrewMirrorAssignmentPartialIdentityV1(
  left: HomebrewMirrorAssignmentPartialIdentityV1,
  right: HomebrewMirrorAssignmentPartialIdentityV1,
): boolean {
  return (
    left.instanceId === right.instanceId &&
    left.assignmentId === right.assignmentId &&
    left.assignmentRevision === right.assignmentRevision &&
    left.materialisationPlanId === right.materialisationPlanId &&
    left.materialisationPlanDigest === right.materialisationPlanDigest &&
    left.assignmentDigest === right.assignmentDigest
  );
}

export function matchesHomebrewMirrorAssignmentIdentityV1(
  assignment: HomebrewMirrorAssignmentV1,
  assignmentDigest: string,
  value: HomebrewMirrorAssignmentReceiptV1 | HomebrewMirrorEffectiveReportV1,
  expectedDeviceId: string,
): boolean {
  return (
    validAssignment(assignment) &&
    ("retainedAt" in value ? validReceipt(value) : validReport(value)) &&
    digest(assignmentDigest) &&
    uuid(expectedDeviceId) &&
    value.deviceId === expectedDeviceId &&
    sameHomebrewMirrorAssignmentPartialIdentityV1(
      homebrewMirrorAssignmentPartialIdentityV1(assignment, assignmentDigest),
      homebrewMirrorAssignmentPartialIdentityV1(value),
    )
  );
}
