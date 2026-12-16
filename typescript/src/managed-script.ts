import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "./device-authentication.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { EffectivePolicyProtocolError, effectivePolicyDomainV2 } from "./effective-policy.js";
import { effectivePolicyProtocolLimitsV2 as policyLimits } from "./effective-policy-generated.js";
import {
  bundleShape,
  canonical,
  canonicalizeEffectivePolicyPayloadV4,
  decodeEffectivePolicyTransportV4,
  parse,
  payloadShape,
  type Shape,
  shape,
} from "./effective-policy-v4.js";
import {
  effectivePolicyPayloadSchemaRevisionV6,
  effectivePolicyProtocolVersionV6,
  effectivePolicySchemaIdV6,
  type ManagedScriptAttributeValueTypeV1,
  type ManagedScriptExecutionContextV1,
  type ManagedScriptExecutionContextV2,
  type ManagedScriptInterpreterV1,
  type ManagedScriptPurposeV1,
  type ManagedScriptResultAttributeUnavailableV1,
  type ManagedScriptResultOutcomeV1,
  type ManagedScriptResultRefusalV1,
  type ManagedScriptScheduleV1,
  managedScriptAttributeValueTypeBooleanV1,
  managedScriptAttributeValueTypeDateTimeV1,
  managedScriptAttributeValueTypeIntegerV1,
  managedScriptAttributeValueTypeStringV1,
  managedScriptAttributeValueTypeValuesV1,
  managedScriptBodyPatternSourceV1,
  managedScriptExecutionContextValuesV1,
  managedScriptExecutionContextValuesV2,
  managedScriptInterpreterValuesV1,
  managedScriptLimitsV1 as limits,
  managedScriptPurposeAdminV1,
  managedScriptPurposeAttributeV1,
  managedScriptResultAttributeUnavailableValuesV1,
  managedScriptResultDateTimeValuePatternSourceV1,
  managedScriptResultOutcomeCancelledV1,
  managedScriptResultOutcomeExitedV1,
  managedScriptResultOutcomeOutputUnavailableV1,
  managedScriptResultOutcomeRefusedV1,
  managedScriptResultOutcomeSignalledV1,
  managedScriptResultOutcomeTimedOutV1,
  managedScriptResultRefusalValuesV1,
  managedScriptResultSchemaIdV1,
  managedScriptResultStringValuePatternSourceV1,
  managedScriptScheduleOnceV1,
  managedScriptScheduleRecurringV1,
} from "./managed-script-generated.js";
import {
  type EffectivePolicyBundleV4,
  type EffectivePolicyPayloadV4,
  effectivePolicySchemaIdV4,
  versionCeilingsEnforcementCapabilityV1,
} from "./package-version-order-generated.js";

import { type ManagedScriptV3, managedScriptTriggersV3 } from "./script-authority-generated.js";
export * from "./managed-script-generated.js";

/** A run schedule: once per device and script revision, or recurring with a minimum interval. */
export type ManagedScriptRunScheduleV1 = Readonly<{
  kind: ManagedScriptScheduleV1;
  intervalSeconds?: number;
}>;
/** The signed per-run limits. */
export type ManagedScriptRunLimitsV1 = Readonly<{
  timeoutMilliseconds: number;
  outputBytesPerStream: number;
}>;
/** The custom attribute an attribute script feeds. */
export type ManagedScriptAttributeBindingV1 = Readonly<{
  definitionId: string;
  valueType: ManagedScriptAttributeValueTypeV1;
}>;
/**
 * One effective-policy v6 managedScripts entry. An administrator entry carries a
 * coordinator-root or signed-in-user context and no attribute; an attribute entry keeps the
 * daemon-non-root context and names its attribute. A reader never fills in or changes either.
 */
export type ManagedScriptV2 = Readonly<{
  scriptId: string;
  scriptRevision: number;
  purpose: ManagedScriptPurposeV1;
  interpreter: ManagedScriptInterpreterV1;
  executionContext: ManagedScriptExecutionContextV1 | ManagedScriptExecutionContextV2;
  body: string;
  schedule: ManagedScriptRunScheduleV1;
  runLimits: ManagedScriptRunLimitsV1;
  attribute?: ManagedScriptAttributeBindingV1;
}>;
export type EffectivePolicyPayloadV6 = Omit<EffectivePolicyPayloadV4, "schemaRevision"> & {
  readonly schemaRevision: typeof effectivePolicyPayloadSchemaRevisionV6;
  readonly managedScripts?: readonly ManagedScriptV2[];
};
/** The signed effective-policy v6 transport. */
export type EffectivePolicyBundleV6 = Omit<
  EffectivePolicyBundleV4,
  "schemaId" | "protocolVersion" | "payload"
> & {
  readonly schemaId: typeof effectivePolicySchemaIdV6;
  readonly protocolVersion: typeof effectivePolicyProtocolVersionV6;
  readonly payload: EffectivePolicyPayloadV6;
};

/** One captured stream, already masked by sensitive key on the device. */
export type ManagedScriptStreamV1 = Readonly<{ maskedText: string; truncated: boolean }>;
/** How a run ended: exitCode only for exited, signal only for signalled, reason only for refused. */
export type ManagedScriptOutcomeV1 = Readonly<{
  kind: ManagedScriptResultOutcomeV1;
  exitCode?: number;
  signal?: number;
  reason?: ManagedScriptResultRefusalV1;
}>;
/** Either a typed value (definitionId, valueType and value) or an unavailableReason. */
export type ManagedScriptResultAttributeV1 = Readonly<{
  definitionId?: string;
  valueType?: ManagedScriptAttributeValueTypeV1;
  value?: boolean | number | string;
  unavailableReason?: ManagedScriptResultAttributeUnavailableV1;
}>;
/** Evidence of one run from an authenticated device; it grants no authority until it is bound. */
export type ManagedScriptResultV1 = Readonly<{
  schemaId: typeof managedScriptResultSchemaIdV1;
  instanceId: string;
  deviceId: string;
  effectiveRevision: number;
  scriptId: string;
  scriptRevision: number;
  runId: string;
  purpose: ManagedScriptPurposeV1;
  startedAt: number;
  durationMilliseconds: number;
  outcome: ManagedScriptOutcomeV1;
  stdout: ManagedScriptStreamV1 | null;
  stderr: ManagedScriptStreamV1 | null;
  attribute?: ManagedScriptResultAttributeV1;
}>;

export class ManagedScriptProtocolError extends Error {
  constructor() {
    super("invalid managed script");
  }
}

const encoder = new TextEncoder();
const textDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const bodyPattern = new RegExp(managedScriptBodyPatternSourceV1, "u");
const stringValuePattern = new RegExp(managedScriptResultStringValuePatternSourceV1, "u");
const dateTimeValuePattern = new RegExp(managedScriptResultDateTimeValuePatternSourceV1, "u");
function fail(): never {
  throw new ManagedScriptProtocolError();
}
function failPolicy(): never {
  throw new EffectivePolicyProtocolError("invalid-transport");
}

type PurposeBounds = Readonly<{
  bodyMinimum: number;
  bodyMaximum: number;
  timeoutMinimum: number;
  timeoutMaximum: number;
  outputMinimum: number;
  outputMaximum: number;
  intervalMinimum: number;
  intervalMaximum: number;
  outputText: number;
  resultIngress: number;
}>;
const boundsByPurpose: Readonly<Record<string, PurposeBounds>> = {
  [managedScriptPurposeAdminV1]: {
    bodyMinimum: limits.adminBodyMinimumBytes,
    bodyMaximum: limits.adminBodyUTF8Bytes,
    timeoutMinimum: limits.adminTimeoutMillisecondsMinimum,
    timeoutMaximum: limits.adminTimeoutMillisecondsMaximum,
    outputMinimum: limits.adminOutputBytesPerStreamMinimum,
    outputMaximum: limits.adminOutputBytesPerStreamMaximum,
    intervalMinimum: limits.adminIntervalSecondsMinimum,
    intervalMaximum: limits.adminIntervalSecondsMaximum,
    outputText: limits.adminOutputTextUTF8Bytes,
    resultIngress: limits.adminResultIngressBytes,
  },
  [managedScriptPurposeAttributeV1]: {
    bodyMinimum: limits.attributeBodyMinimumBytes,
    bodyMaximum: limits.attributeBodyUTF8Bytes,
    timeoutMinimum: limits.attributeTimeoutMillisecondsMinimum,
    timeoutMaximum: limits.attributeTimeoutMillisecondsMaximum,
    outputMinimum: limits.attributeOutputBytesPerStreamMinimum,
    outputMaximum: limits.attributeOutputBytesPerStreamMaximum,
    intervalMinimum: limits.attributeIntervalSecondsMinimum,
    intervalMaximum: limits.attributeIntervalSecondsMaximum,
    outputText: limits.attributeOutputTextUTF8Bytes,
    resultIngress: limits.attributeResultIngressBytes,
  },
};
const within = (value: number, minimum: number, maximum: number): boolean =>
  value >= minimum && value <= maximum;
const oneOf = (values: readonly string[], value: unknown): boolean =>
  typeof value === "string" && values.includes(value);

const scriptShape: Shape = {
  required: {
    scriptId: "text",
    scriptRevision: "integer",
    purpose: "text",
    interpreter: "text",
    executionContext: "text",
    body: "text",
    schedule: { required: { kind: "text" }, optional: { intervalSeconds: "integer" } },
    runLimits: { required: { timeoutMilliseconds: "integer", outputBytesPerStream: "integer" } },
  },
  optional: { attribute: { required: { definitionId: "text", valueType: "text" } } },
};
type ObjectShape = Extract<Shape, { required: Record<string, Shape> }>;
const payloadShapeV6: Shape = {
  required: (payloadShape as ObjectShape).required,
  optional: { ...(payloadShape as ObjectShape).optional, managedScripts: { array: scriptShape } },
};
const bundleShapeV6: Shape = {
  required: { ...(bundleShape as ObjectShape).required, payload: payloadShapeV6 },
};

/**
 * Checks a managedScripts list as a v6 reader must: non-empty, ascending bytewise script ID with
 * no repeat, within the per-purpose counts, and every entry valid for its purpose. It never
 * reorders or repairs the list, and a valid list grants nothing outside a verified policy.
 */
export function validateManagedScriptsV2(entries: readonly ManagedScriptV2[]): void {
  try {
    shape(entries, { array: scriptShape });
    if (entries.length === 0) fail();
    const counts: Record<string, number> = {};
    let previous: string | undefined;
    for (const entry of entries) {
      if ((previous !== undefined && previous >= entry.scriptId) || !validScript(entry)) fail();
      previous = entry.scriptId;
      counts[entry.purpose] = (counts[entry.purpose] ?? 0) + 1;
    }
    if (
      (counts[managedScriptPurposeAdminV1] ?? 0) > limits.adminScriptsPerPolicy ||
      (counts[managedScriptPurposeAttributeV1] ?? 0) > limits.attributeScriptsPerPolicy
    )
      fail();
  } catch {
    fail();
  }
}

const scriptShapeV3: Shape = {
  required: {
    ...(scriptShape as ObjectShape).required,
    sourceId: "text",
    trigger: "text",
    expiresAt: "integer",
  },
  optional: { ...(scriptShape as ObjectShape).optional },
};
/** Validate one head without granting authority or inferring an execution context. */
export function validateManagedScriptsV3(entries: readonly ManagedScriptV3[]): void {
  shape(entries, { array: scriptShapeV3 });
  if (
    !entries.length ||
    entries.length > limits.adminScriptsPerPolicy + limits.attributeScriptsPerPolicy
  )
    fail();
  const zero = "00000000-0000-0000-0000-000000000000";
  let previous = "";
  let admin = 0;
  let attribute = 0;
  const sources = new Map<string, string>();
  for (const e of entries) {
    if (
      e.scriptId <= previous ||
      e.scriptId === zero ||
      e.sourceId === zero ||
      !uuid.test(e.sourceId) ||
      e.expiresAt === 0 ||
      e.body.startsWith("\ufeff") ||
      !managedScriptTriggersV3.includes(e.trigger) ||
      (e.trigger === "assignment") !== (e.scriptId === e.sourceId) ||
      !validScript(e, managedScriptExecutionContextValuesV1)
    )
      fail();
    if (e.purpose === managedScriptPurposeAdminV1) {
      admin++;
      if (e.trigger !== "assignment" && e.schedule.kind !== managedScriptScheduleOnceV1) fail();
    } else if (e.purpose === managedScriptPurposeAttributeV1) {
      attribute++;
      if (
        e.trigger !== "assignment" ||
        e.schedule.kind !== managedScriptScheduleRecurringV1 ||
        e.attribute?.definitionId === zero
      )
        fail();
    } else fail();
    const content = canonical([
      e.scriptRevision,
      e.purpose,
      e.interpreter,
      e.executionContext,
      e.body,
      e.runLimits,
      e.attribute ?? null,
    ]);
    if (sources.has(e.sourceId) && sources.get(e.sourceId) !== content) fail();
    sources.set(e.sourceId, content);
    previous = e.scriptId;
  }
  if (admin > limits.adminScriptsPerPolicy || attribute > limits.attributeScriptsPerPolicy) fail();
}

function validScript(
  entry: ManagedScriptV2,
  adminContexts: readonly string[] = managedScriptExecutionContextValuesV2,
): boolean {
  const bounds = boundsByPurpose[entry.purpose];
  if (
    bounds === undefined ||
    !uuid.test(entry.scriptId) ||
    entry.scriptRevision < 1 ||
    !oneOf(managedScriptInterpreterValuesV1, entry.interpreter)
  )
    return false;
  if (entry.purpose === managedScriptPurposeAdminV1) {
    if (entry.attribute !== undefined || !oneOf(adminContexts, entry.executionContext))
      return false;
  } else {
    if (
      entry.attribute === undefined ||
      !oneOf(managedScriptExecutionContextValuesV1, entry.executionContext) ||
      !oneOf(managedScriptAttributeValueTypeValuesV1, entry.attribute.valueType) ||
      !uuid.test(entry.attribute.definitionId)
    )
      return false;
  }
  const body = encoder.encode(entry.body).length;
  if (
    !entry.body.isWellFormed() ||
    !within(body, bounds.bodyMinimum, bounds.bodyMaximum) ||
    !bodyPattern.test(entry.body) ||
    !within(entry.runLimits.timeoutMilliseconds, bounds.timeoutMinimum, bounds.timeoutMaximum) ||
    !within(entry.runLimits.outputBytesPerStream, bounds.outputMinimum, bounds.outputMaximum)
  )
    return false;
  const interval = entry.schedule.intervalSeconds;
  if (entry.schedule.kind === managedScriptScheduleOnceV1) return interval === undefined;
  if (entry.schedule.kind === managedScriptScheduleRecurringV1)
    return (
      interval !== undefined && within(interval, bounds.intervalMinimum, bounds.intervalMaximum)
    );
  return false;
}

function inheritedPayload(payload: EffectivePolicyPayloadV6): EffectivePolicyPayloadV4 {
  const { managedScripts: _scripts, ...rest } = payload;
  return { ...rest, schemaRevision: "brewmdm.effective-policy/v4" };
}

/**
 * Renders the canonical payload bytes. This is a data transformation, not actor or reader
 * authority. The script list keeps its validated order.
 */
export function canonicalizeEffectivePolicyPayloadV6(
  payload: EffectivePolicyPayloadV6,
): Uint8Array {
  shape(payload, payloadShapeV6);
  if (payload.schemaRevision !== effectivePolicyPayloadSchemaRevisionV6) failPolicy();
  // The inherited terms are exactly the v4 payload terms.
  canonicalizeEffectivePolicyPayloadV4(inheritedPayload(payload));
  if (payload.managedScripts !== undefined) {
    try {
      validateManagedScriptsV2(payload.managedScripts);
    } catch {
      failPolicy();
    }
  }
  const bytes = encoder.encode(canonical(payload));
  if (bytes.length > policyLimits.canonicalPayloadBytes) failPolicy();
  return bytes;
}

function validateBundle(value: EffectivePolicyBundleV6, capabilities: readonly string[]): void {
  shape(value, bundleShapeV6);
  if (
    value.schemaId !== effectivePolicySchemaIdV6 ||
    value.protocolVersion !== effectivePolicyProtocolVersionV6 ||
    !capabilities.includes("managed-scripts-reader/v2")
  )
    failPolicy();
  const payload = canonicalizeEffectivePolicyPayloadV6(value.payload);
  if (
    payload.length !== value.canonicalPayloadLength ||
    createHash("sha256").update(payload).digest("base64url") !== value.canonicalPayloadSha256
  )
    failPolicy();
  // Budget the complete final envelope, as the producer renders it.
  parse(encoder.encode(canonical(value)));
  // Inherited envelope, signature and version lock checks reuse the v4 reader on the v4 terms.
  const inherited = inheritedPayload(value.payload);
  const inheritedBytes = canonicalizeEffectivePolicyPayloadV4(inherited);
  const semantic: EffectivePolicyBundleV4 = {
    ...value,
    schemaId: effectivePolicySchemaIdV4,
    protocolVersion: 4,
    payload: inherited,
    canonicalPayloadLength: inheritedBytes.length,
    canonicalPayloadSha256: createHash("sha256").update(inheritedBytes).digest("base64url"),
  };
  decodeEffectivePolicyTransportV4(encoder.encode(JSON.stringify(semantic)), [
    ...capabilities,
    versionCeilingsEnforcementCapabilityV1,
  ]);
}

/**
 * Checks budgets on the complete original wire bytes before interpreting fields, and requires
 * managed-scripts-reader/v2 among the authenticated capabilities even when managedScripts is
 * absent. It checks the payload binding and signature encoding; call
 * verifyEffectivePolicySignatureV6 with the pinned key for authority.
 */
export function decodeEffectivePolicyTransportV6(
  raw: Uint8Array,
  capabilities: readonly string[],
): EffectivePolicyBundleV6 {
  const original = parse(raw);
  shape(original, bundleShapeV6);
  const value = original as unknown as EffectivePolicyBundleV6;
  validateBundle(value, capabilities);
  return value;
}

const bundleMembers = [
  "schemaId",
  "protocolVersion",
  "instanceId",
  "deviceId",
  "baselineRevision",
  "effectiveRevision",
  "signingKeyEpoch",
  "issuedAt",
  "payload",
  "canonicalPayloadSha256",
  "canonicalPayloadLength",
  "signatures",
] as const;

/** Renders a valid bundle with its exact canonical payload, so present empty arrays survive. */
export function encodeEffectivePolicyTransportV6(
  value: EffectivePolicyBundleV6,
  capabilities: readonly string[],
): Uint8Array {
  validateBundle(value, capabilities);
  const rendered = `{${bundleMembers.map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`).join(",")}}`;
  const raw = encoder.encode(rendered);
  parse(raw);
  return raw;
}

/** The inherited signature preimage with the version 6 frame. */
export function buildEffectivePolicySignedBytesV6(
  value: EffectivePolicyBundleV6,
  capabilities: readonly string[],
): Uint8Array {
  validateBundle(value, capabilities);
  const uuidBytes = (s: string) => Buffer.from(s.replaceAll("-", ""), "hex");
  const u64 = (n: number) => {
    const b = Buffer.alloc(policyLimits.unsignedIntegerFrameBytes);
    b.writeBigUInt64BE(BigInt(n));
    return b;
  };
  const parts = [
    encoder.encode(effectivePolicyDomainV2),
    Uint8Array.of(effectivePolicyProtocolVersionV6),
    uuidBytes(value.instanceId),
    uuidBytes(value.deviceId),
    u64(value.baselineRevision),
    u64(value.effectiveRevision),
    u64(value.signingKeyEpoch),
    u64(value.issuedAt),
    decodeCanonicalBase64urlV1(value.canonicalPayloadSha256, policyLimits.payloadDigestBytes),
    u64(value.canonicalPayloadLength),
  ];
  return Buffer.concat(
    parts.map((p) => {
      const header = Buffer.alloc(policyLimits.frameLengthBytes);
      header.writeUInt16BE(p.length);
      return Buffer.concat([header, p]);
    }),
  );
}

/** Verifies the selected (last) signature over the v6 preimage. */
export function verifyEffectivePolicySignatureV6(
  publicKey: string,
  signature: string,
  value: EffectivePolicyBundleV6,
  capabilities: readonly string[],
): boolean {
  const signed = buildEffectivePolicySignedBytesV6(value, capabilities);
  const selected = value.signatures.at(-1);
  if (!selected || selected.epoch !== value.signingKeyEpoch || selected.signature !== signature)
    failPolicy();
  const point = validateP256PublicKeyV1(publicKey);
  const signatureBytes = validateP1363SignatureV1(signature);
  const key = createPublicKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-256",
      x: Buffer.from(point.slice(1, 33)).toString("base64url"),
      y: Buffer.from(point.slice(33)).toString("base64url"),
    },
  });
  return verify("sha256", signed, { key, dsaEncoding: "ieee-p1363" }, signatureBytes);
}

// --- Result records ---------------------------------------------------------------------------

const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : fail();
const exact = (
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
): void => {
  for (const key of required) if (!Object.hasOwn(value, key)) fail();
  for (const key of Object.keys(value))
    if (!required.includes(key) && !optional.includes(key)) fail();
};
const text = (value: unknown): string =>
  typeof value === "string" && value.isWellFormed() ? value : fail();
const safeInteger = (value: unknown): number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && !Object.is(value, -0)
    ? value
    : fail();
const unsignedMembers = new Set([
  "effectiveRevision",
  "scriptRevision",
  "startedAt",
  "durationMilliseconds",
  "exitCode",
  "signal",
]);

function calendarTime(value: string): boolean {
  const match = /^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})Z$/u.exec(value);
  if (match === null) return false;
  const part = (index: number) => Number(match[index]);
  const date = new Date(0);
  date.setUTCFullYear(part(1), part(2) - 1, part(3));
  date.setUTCHours(part(4), part(5), part(6), 0);
  return (
    date.getUTCFullYear() === part(1) &&
    date.getUTCMonth() === part(2) - 1 &&
    date.getUTCDate() === part(3) &&
    date.getUTCHours() === part(4) &&
    date.getUTCMinutes() === part(5) &&
    date.getUTCSeconds() === part(6)
  );
}

function checkStream(value: unknown, captured: boolean, bounds: PurposeBounds): void {
  if (!captured) {
    if (value !== null) fail();
    return;
  }
  const stream = record(value);
  exact(stream, ["maskedText", "truncated"]);
  if (
    encoder.encode(text(stream.maskedText)).length > bounds.outputText ||
    typeof stream.truncated !== "boolean"
  )
    fail();
}

function checkAttribute(value: unknown): void {
  const attribute = record(value);
  if (Object.hasOwn(attribute, "unavailableReason")) {
    exact(attribute, ["unavailableReason"]);
    if (!oneOf(managedScriptResultAttributeUnavailableValuesV1, attribute.unavailableReason))
      fail();
    return;
  }
  exact(attribute, ["definitionId", "valueType", "value"]);
  if (!uuid.test(text(attribute.definitionId))) fail();
  const item = attribute.value;
  switch (attribute.valueType) {
    case managedScriptAttributeValueTypeBooleanV1:
      if (typeof item !== "boolean") fail();
      return;
    case managedScriptAttributeValueTypeIntegerV1:
      if (
        typeof item !== "number" ||
        !Number.isSafeInteger(item) ||
        Object.is(item, -0) ||
        !within(item, limits.attributeIntegerMinimum, limits.attributeIntegerMaximum)
      )
        fail();
      return;
    case managedScriptAttributeValueTypeStringV1:
      if (
        encoder.encode(text(item)).length > limits.attributeStringUTF8Bytes ||
        !stringValuePattern.test(text(item))
      )
        fail();
      return;
    case managedScriptAttributeValueTypeDateTimeV1:
      // The UTC spelling check, then a real calendar time.
      if (!dateTimeValuePattern.test(text(item)) || !calendarTime(text(item))) fail();
      return;
    default:
      fail();
  }
}

/** Checks a result on its own terms; every member, stream and attribute rule of the schema. */
function checkResult(value: unknown): PurposeBounds {
  const root = record(value);
  exact(
    root,
    [
      "schemaId",
      "instanceId",
      "deviceId",
      "effectiveRevision",
      "scriptId",
      "scriptRevision",
      "runId",
      "purpose",
      "startedAt",
      "durationMilliseconds",
      "outcome",
      "stdout",
      "stderr",
    ],
    ["attribute"],
  );
  const bounds = boundsByPurpose[text(root.purpose)] ?? fail();
  safeInteger(root.effectiveRevision);
  safeInteger(root.startedAt);
  if (
    root.schemaId !== managedScriptResultSchemaIdV1 ||
    safeInteger(root.scriptRevision) < 1 ||
    !within(
      safeInteger(root.durationMilliseconds),
      limits.durationMillisecondsMinimum,
      limits.durationMillisecondsMaximum,
    )
  )
    fail();
  for (const key of ["instanceId", "deviceId", "scriptId", "runId"])
    if (!uuid.test(text(root[key]))) fail();

  const outcome = record(root.outcome);
  const kind = text(outcome.kind);
  let complete = false;
  switch (kind) {
    case managedScriptResultOutcomeExitedV1:
      exact(outcome, ["kind", "exitCode"]);
      if (!within(safeInteger(outcome.exitCode), limits.exitCodeMinimum, limits.exitCodeMaximum))
        fail();
      complete = outcome.exitCode === 0;
      break;
    case managedScriptResultOutcomeSignalledV1:
      exact(outcome, ["kind", "signal"]);
      if (!within(safeInteger(outcome.signal), limits.signalMinimum, limits.signalMaximum)) fail();
      break;
    case managedScriptResultOutcomeRefusedV1:
      exact(outcome, ["kind", "reason"]);
      if (!oneOf(managedScriptResultRefusalValuesV1, outcome.reason)) fail();
      break;
    case managedScriptResultOutcomeTimedOutV1:
    case managedScriptResultOutcomeCancelledV1:
    case managedScriptResultOutcomeOutputUnavailableV1:
      exact(outcome, ["kind"]);
      break;
    default:
      fail();
  }
  // Streams are absent exactly for a refusal or unavailable output.
  const captured =
    kind !== managedScriptResultOutcomeRefusedV1 &&
    kind !== managedScriptResultOutcomeOutputUnavailableV1;
  checkStream(root.stdout, captured, bounds);
  checkStream(root.stderr, captured, bounds);
  if (!Object.hasOwn(root, "attribute")) return bounds;
  // An attribute needs a complete zero-exit attribute run: both streams present and untruncated.
  if (
    root.purpose !== managedScriptPurposeAttributeV1 ||
    !complete ||
    (root.stdout as ManagedScriptStreamV1).truncated ||
    (root.stderr as ManagedScriptStreamV1).truncated
  )
    fail();
  checkAttribute(root.attribute);
  return bounds;
}

/**
 * Validates a result: identifiers, safe integers, the duration bound, one outcome form, streams
 * absent exactly for a refusal or unavailable output and within the purpose's UTF-8 byte cap,
 * and an attribute only after a complete zero-exit attribute run.
 */
export function validateManagedScriptResultV1(value: ManagedScriptResultV1): void {
  try {
    checkResult(value);
  } catch {
    fail();
  }
}

/**
 * Strictly decodes a result from its original bytes. It applies the larger purpose ingress
 * budget before parsing and the reported purpose's budget after, refuses unknown, differently
 * cased or duplicate members and members that do not belong to the outcome kind or attribute
 * form, and applies every rule of validateManagedScriptResultV1. It does not bind the result to
 * an issued policy.
 */
export function decodeManagedScriptResultV1(raw: Uint8Array): ManagedScriptResultV1 {
  try {
    const largest = Math.max(limits.adminResultIngressBytes, limits.attributeResultIngressBytes);
    const object = decodeStrictProtocolJSONObject(
      raw,
      largest,
      policyLimits.nestingDepth,
      policyLimits.aggregateJsonNodes,
      unsignedMembers,
      false,
      true,
    );
    const bounds = checkResult(object);
    if (raw.byteLength > bounds.resultIngress) fail();
    const attribute = object.attribute as Record<string, unknown> | undefined;
    if (attribute?.valueType === managedScriptAttributeValueTypeIntegerV1) {
      // A parsed number cannot tell 1.0, 1e3 or -0 from 1: check the original spelling.
      const token = /"value"\s*:\s*([^\s,}]+)/u.exec(textDecoder.decode(raw))?.[1];
      if (token === undefined || !/^(?:0|-?[1-9][0-9]*)$/u.test(token)) fail();
    }
    return object as unknown as ManagedScriptResultV1;
  } catch {
    return fail();
  }
}

/** Validates and encodes a result, and refuses one whose encoding exceeds its purpose budget. */
export function encodeManagedScriptResultV1(value: ManagedScriptResultV1): Uint8Array {
  validateManagedScriptResultV1(value);
  const raw = encoder.encode(JSON.stringify(value));
  decodeManagedScriptResultV1(raw);
  return raw;
}

/**
 * Accepts a result only as evidence for the issued policy: the same instance and device as both
 * the authenticated request and the issued policy, the issued effective revision, an issued
 * entry with the same script ID, script revision and purpose, streams within that entry's signed
 * output cap and an attribute value naming that entry's definition and value type. A late result
 * never binds to a newer revision.
 */
export function verifyManagedScriptResultBindingV1(
  result: ManagedScriptResultV1,
  authenticatedInstanceId: string,
  authenticatedDeviceId: string,
  issued: EffectivePolicyBundleV6,
): void {
  const scripts = issued.payload.managedScripts;
  validateManagedScriptResultV1(result);
  if (scripts === undefined) fail();
  validateManagedScriptsV2(scripts);
  if (
    result.instanceId !== authenticatedInstanceId ||
    result.deviceId !== authenticatedDeviceId ||
    result.instanceId !== issued.instanceId ||
    result.deviceId !== issued.deviceId ||
    result.effectiveRevision !== issued.effectiveRevision
  )
    fail();
  const entry = scripts.find((candidate) => candidate.scriptId === result.scriptId);
  if (
    entry === undefined ||
    entry.scriptRevision !== result.scriptRevision ||
    entry.purpose !== result.purpose
  )
    fail();
  for (const stream of [result.stdout, result.stderr])
    if (
      stream !== null &&
      encoder.encode(stream.maskedText).length > entry.runLimits.outputBytesPerStream
    )
      fail();
  const attribute = result.attribute;
  if (
    attribute !== undefined &&
    attribute.unavailableReason === undefined &&
    (entry.attribute === undefined ||
      attribute.definitionId !== entry.attribute.definitionId ||
      attribute.valueType !== entry.attribute.valueType)
  )
    fail();
}
