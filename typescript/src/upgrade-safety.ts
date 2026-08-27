import { createHash } from "node:crypto";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  type UpgradeSafetyObservedBlockingProcessV1,
  type UpgradeSafetyReceiptV1,
  type UpgradeSafetyStateV1,
  type UpgradeSafetyStatusV1,
  upgradeSafetyLimitsV1,
  upgradeSafetyPolicyLimitsV2,
  upgradeSafetyReceiptSchemaIdV1,
  upgradeSafetyStatesV1,
  upgradeSafetyStatusSchemaIdV1,
  upgradeSafetyTransitionsV1,
} from "./upgrade-safety-generated.js";
export * from "./upgrade-safety-generated.js";

export class UpgradeSafetyProtocolError extends Error {
  constructor() {
    super("invalid upgrade-safety record");
  }
}

const encoder = new TextEncoder();
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const digest = /^[A-Za-z0-9_-]{43}$/u;
const identity =
  /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}\/[a-z0-9][a-z0-9+@._-]{0,127}$/u;
const blocker = /^[A-Za-z0-9][A-Za-z0-9.-]{0,254}$/u;
const statusFields = [
  "schemaId",
  "protocolVersion",
  "deferralId",
  "sequence",
  "previousStatusDigest",
  "instanceId",
  "deviceId",
  "operationId",
  "deliveryAttemptId",
  "offerDigest",
  "policyIdentity",
  "package",
  "targetVersion",
  "upgradeRequirementId",
  "deadlineAt",
  "deadlineDisposition",
  "state",
  "deferralCount",
  "observedBlockingProcesses",
  "observedBlockingProcessCount",
  "observedAt",
  "nextEvaluationAt",
  "notificationGraceStartedAt",
  "operationStartReceiptAcceptedAt",
  "statusDigest",
] as const;
const receiptFields = [
  "schemaId",
  "protocolVersion",
  "deferralId",
  "sequence",
  "statusDigest",
  "acceptedState",
  "acceptedAt",
  "receiptDigest",
] as const;
const exact = (value: unknown, fields: readonly string[]): value is Record<string, unknown> =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Object.keys(value).length === fields.length &&
  fields.every((field) => Object.hasOwn(value, field));
const uint = (
  value: unknown,
  maximum: number = upgradeSafetyLimitsV1.maximumSafeInteger,
): value is number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 && value <= maximum;
const unix = (value: unknown): value is number =>
  uint(value, upgradeSafetyLimitsV1.maximumUnixSeconds);
const state = (value: unknown): value is UpgradeSafetyStateV1 =>
  typeof value === "string" && (upgradeSafetyStatesV1 as readonly string[]).includes(value);

function canonical(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string")
    return JSON.stringify(value);
  if (typeof value === "number" && Number.isSafeInteger(value) && value >= 0) return String(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (typeof value === "object")
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical((value as Record<string, unknown>)[key])}`)
      .join(",")}}`;
  throw new UpgradeSafetyProtocolError();
}
function digestWithout(
  value: Record<string, unknown>,
  field: string,
): { readonly preimage: Uint8Array; readonly digest: string } {
  const copy = { ...value };
  delete copy[field];
  const preimage = encoder.encode(canonical(copy));
  return { preimage, digest: createHash("sha256").update(preimage).digest("base64url") };
}
function validBlockers(value: unknown): value is readonly UpgradeSafetyObservedBlockingProcessV1[] {
  if (!Array.isArray(value) || value.length > 32) return false;
  let previous = "";
  for (const item of value) {
    if (
      !exact(item, ["kind", "value"]) ||
      item.kind !== "bundle-identifier" ||
      typeof item.value !== "string" ||
      encoder.encode(item.value).byteLength > 255 ||
      !blocker.test(item.value) ||
      item.value <= previous
    )
      return false;
    previous = item.value;
  }
  return true;
}
export function validUpgradeSafetyStatusV1(value: unknown): value is UpgradeSafetyStatusV1 {
  if (
    !exact(value, statusFields) ||
    value.schemaId !== upgradeSafetyStatusSchemaIdV1 ||
    value.protocolVersion !== upgradeSafetyLimitsV1.protocolVersion ||
    typeof value.deferralId !== "string" ||
    !uuid.test(value.deferralId) ||
    !uint(value.sequence, upgradeSafetyLimitsV1.maximumStatusSequence) ||
    (value.sequence === 0
      ? value.previousStatusDigest !== null || value.state !== "evaluating"
      : typeof value.previousStatusDigest !== "string" ||
        !digest.test(value.previousStatusDigest)) ||
    typeof value.instanceId !== "string" ||
    !uuid.test(value.instanceId) ||
    typeof value.deviceId !== "string" ||
    !uuid.test(value.deviceId) ||
    typeof value.operationId !== "string" ||
    !uuid.test(value.operationId) ||
    typeof value.deliveryAttemptId !== "string" ||
    !uuid.test(value.deliveryAttemptId) ||
    typeof value.offerDigest !== "string" ||
    !digest.test(value.offerDigest) ||
    !exact(value.policyIdentity, ["effectiveRevision", "authenticatedEnvelopeDigest"]) ||
    !uint(value.policyIdentity.effectiveRevision) ||
    typeof value.policyIdentity.authenticatedEnvelopeDigest !== "string" ||
    !digest.test(value.policyIdentity.authenticatedEnvelopeDigest) ||
    !exact(value.package, ["kind", "identity"]) ||
    (value.package.kind !== "formula" && value.package.kind !== "cask") ||
    typeof value.package.identity !== "string" ||
    encoder.encode(value.package.identity).byteLength > 229 ||
    !identity.test(value.package.identity) ||
    typeof value.targetVersion !== "string" ||
    encoder.encode(value.targetVersion).byteLength === 0 ||
    encoder.encode(value.targetVersion).byteLength > 8192 ||
    typeof value.upgradeRequirementId !== "string" ||
    !uuid.test(value.upgradeRequirementId) ||
    (value.deadlineAt !== null && !unix(value.deadlineAt)) ||
    !["not-reached", "blocked-detection-unavailable", "forced"].includes(
      String(value.deadlineDisposition),
    ) ||
    !state(value.state) ||
    !uint(value.deferralCount, upgradeSafetyLimitsV1.maximumDeferralCount) ||
    !unix(value.observedAt) ||
    (value.nextEvaluationAt !== null && !unix(value.nextEvaluationAt)) ||
    (value.notificationGraceStartedAt !== null && !unix(value.notificationGraceStartedAt)) ||
    (value.operationStartReceiptAcceptedAt !== null &&
      !unix(value.operationStartReceiptAcceptedAt)) ||
    typeof value.statusDigest !== "string" ||
    !digest.test(value.statusDigest)
  )
    return false;
  if (
    value.deadlineAt === null &&
    (value.deadlineDisposition !== "not-reached" ||
      value.state === "deadline-forced" ||
      value.state === "deadline-blocked-detection-unavailable")
  )
    return false;
  const noObservation = [
    "evaluating",
    "detection-unavailable",
    "deadline-blocked-detection-unavailable",
    "superseded-policy-changed",
    "cancelled-requirement-removed",
    "superseded-operation-invalidated",
  ].includes(value.state);
  if (
    noObservation
      ? value.observedBlockingProcesses !== null || value.observedBlockingProcessCount !== null
      : !validBlockers(value.observedBlockingProcesses) ||
        value.observedBlockingProcessCount !== value.observedBlockingProcesses.length
  )
    return false;
  if (
    (value.state === "deferred-blocking-process" || value.state === "notification-grace") &&
    ((value.observedBlockingProcesses as readonly unknown[] | null)?.length ?? 0) === 0
  )
    return false;
  const needsNext = [
    "deferred-blocking-process",
    "notification-grace",
    "detection-unavailable",
    "deadline-blocked-detection-unavailable",
  ].includes(value.state);
  if (
    needsNext
      ? value.nextEvaluationAt === null || value.nextEvaluationAt <= value.observedAt
      : value.nextEvaluationAt !== null
  )
    return false;
  if (
    value.state === "notification-grace" &&
    (value.notificationGraceStartedAt === null ||
      value.notificationGraceStartedAt !== value.observedAt ||
      value.nextEvaluationAt !==
        value.notificationGraceStartedAt +
          upgradeSafetyPolicyLimitsV2.notifyThenProceedGraceSeconds)
  )
    return false;
  if (
    (value.state === "deferred-blocking-process" && value.notificationGraceStartedAt !== null) ||
    (value.state === "deadline-forced" && value.deadlineDisposition !== "forced") ||
    (value.state === "deadline-blocked-detection-unavailable" &&
      value.deadlineDisposition === "not-reached")
  )
    return false;
  if (
    value.state === "started"
      ? value.operationStartReceiptAcceptedAt === null
      : value.operationStartReceiptAcceptedAt !== null
  )
    return false;
  return digestWithout(value, "statusDigest").digest === value.statusDigest;
}
export function validUpgradeSafetyReceiptV1(value: unknown): value is UpgradeSafetyReceiptV1 {
  return (
    exact(value, receiptFields) &&
    value.schemaId === upgradeSafetyReceiptSchemaIdV1 &&
    value.protocolVersion === upgradeSafetyLimitsV1.protocolVersion &&
    typeof value.deferralId === "string" &&
    uuid.test(value.deferralId) &&
    uint(value.sequence, upgradeSafetyLimitsV1.maximumStatusSequence) &&
    typeof value.statusDigest === "string" &&
    digest.test(value.statusDigest) &&
    state(value.acceptedState) &&
    unix(value.acceptedAt) &&
    typeof value.receiptDigest === "string" &&
    digest.test(value.receiptDigest) &&
    digestWithout(value, "receiptDigest").digest === value.receiptDigest
  );
}
export function decodeUpgradeSafetyStatusV1(bytes: Uint8Array): UpgradeSafetyStatusV1 {
  try {
    const value = decodeStrictProtocolJSONObject(
      bytes,
      upgradeSafetyLimitsV1.statusIngressBytes,
      upgradeSafetyLimitsV1.nestingDepth,
      upgradeSafetyLimitsV1.aggregateJsonNodes,
      new Set(["protocolVersion", "sequence", "effectiveRevision", "deferralCount", "observedAt"]),
    );
    if (!validUpgradeSafetyStatusV1(value)) throw new Error();
    return value;
  } catch {
    throw new UpgradeSafetyProtocolError();
  }
}
export function decodeUpgradeSafetyReceiptV1(bytes: Uint8Array): UpgradeSafetyReceiptV1 {
  try {
    const value = decodeStrictProtocolJSONObject(
      bytes,
      upgradeSafetyLimitsV1.receiptIngressBytes,
      upgradeSafetyLimitsV1.nestingDepth,
      upgradeSafetyLimitsV1.aggregateJsonNodes,
      new Set(["protocolVersion", "sequence", "acceptedAt"]),
    );
    if (!validUpgradeSafetyReceiptV1(value)) throw new Error();
    return value;
  } catch {
    throw new UpgradeSafetyProtocolError();
  }
}
export function upgradeSafetyStatusDigestV1(value: Omit<UpgradeSafetyStatusV1, "statusDigest">): {
  readonly preimage: Uint8Array;
  readonly digest: string;
} {
  return digestWithout(value as Record<string, unknown>, "statusDigest");
}
export function upgradeSafetyReceiptDigestV1(
  value: Omit<UpgradeSafetyReceiptV1, "receiptDigest">,
): { readonly preimage: Uint8Array; readonly digest: string } {
  return digestWithout(value as Record<string, unknown>, "receiptDigest");
}
export function validUpgradeSafetyTransitionV1(
  from: UpgradeSafetyStateV1,
  to: UpgradeSafetyStateV1,
): boolean {
  return upgradeSafetyTransitionsV1[from].includes(to as never);
}
