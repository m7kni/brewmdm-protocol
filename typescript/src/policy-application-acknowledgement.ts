import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  policyApplicationAcknowledgementLimitsV1,
  policyApplicationAcknowledgementSchemaIdV1,
  type PolicyApplicationAcknowledgementV1,
} from "./policy-application-acknowledgement-generated.js";
export * from "./policy-application-acknowledgement-generated.js";
export class PolicyApplicationAcknowledgementProtocolError extends Error {
  constructor() {
    super("invalid policy application acknowledgement");
  }
}
const fields = [
  "schemaId",
  "protocolVersion",
  "acknowledgementId",
  "effectiveRevision",
  "outcome",
  "occurredAt",
] as const;
const reasonFields = [...fields, "reason"] as const;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const timestamp =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-](\d{2}):(\d{2}))$/u;
const validTimestamp = (value: string): boolean => {
  const match = timestamp.exec(value);
  if (match === null) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const offsetHour = Number(match[7] ?? "0");
  const offsetMinute = Number(match[8] ?? "0");
  if (
    month < 1 ||
    month > 12 ||
    hour > 23 ||
    minute > 59 ||
    second > 59 ||
    offsetHour > 23 ||
    offsetMinute > 59
  )
    return false;
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return day >= 1 && day <= (days[month - 1] ?? 0);
};
const exact = (value: unknown, keys: readonly string[]): value is Record<string, unknown> =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Object.keys(value).length === keys.length &&
  keys.every((key) => Object.hasOwn(value, key));
export function validPolicyApplicationAcknowledgementV1(
  value: unknown,
): value is PolicyApplicationAcknowledgementV1 {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const item = value as Record<string, unknown>;
  const requiresReason = item.outcome === "refused" || item.outcome === "failed";
  if (
    !exact(item, requiresReason ? reasonFields : fields) ||
    item.schemaId !== policyApplicationAcknowledgementSchemaIdV1 ||
    item.protocolVersion !== policyApplicationAcknowledgementLimitsV1.protocolVersion ||
    typeof item.acknowledgementId !== "string" ||
    !uuid.test(item.acknowledgementId) ||
    typeof item.effectiveRevision !== "number" ||
    !Number.isSafeInteger(item.effectiveRevision) ||
    item.effectiveRevision < 0 ||
    item.effectiveRevision > policyApplicationAcknowledgementLimitsV1.maximumSafeInteger ||
    !["applied", "refused", "failed"].includes(String(item.outcome)) ||
    typeof item.occurredAt !== "string" ||
    !validTimestamp(item.occurredAt)
  )
    return false;
  return (
    !requiresReason ||
    (typeof item.reason === "string" &&
      new TextEncoder().encode(item.reason).byteLength > 0 &&
      new TextEncoder().encode(item.reason).byteLength <=
        policyApplicationAcknowledgementLimitsV1.reasonUTF8Bytes)
  );
}
export function decodePolicyApplicationAcknowledgementV1(
  bytes: Uint8Array,
): PolicyApplicationAcknowledgementV1 {
  try {
    const value = decodeStrictProtocolJSONObject(
      bytes,
      policyApplicationAcknowledgementLimitsV1.outerIngressBytes,
      policyApplicationAcknowledgementLimitsV1.nestingDepth,
      policyApplicationAcknowledgementLimitsV1.aggregateJsonNodes,
      new Set(["protocolVersion", "effectiveRevision"]),
    );
    if (!validPolicyApplicationAcknowledgementV1(value)) throw new Error();
    return value;
  } catch {
    throw new PolicyApplicationAcknowledgementProtocolError();
  }
}
export function encodePolicyApplicationAcknowledgementV1(
  value: PolicyApplicationAcknowledgementV1,
): Uint8Array {
  if (!validPolicyApplicationAcknowledgementV1(value))
    throw new PolicyApplicationAcknowledgementProtocolError();
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  if (bytes.byteLength > policyApplicationAcknowledgementLimitsV1.outerIngressBytes)
    throw new PolicyApplicationAcknowledgementProtocolError();
  return bytes;
}
