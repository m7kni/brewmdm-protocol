import { createHash } from "node:crypto";
import { decodeCanonicalBase64urlV1 } from "./device-authentication.js";
import { decodeStrictProtocolJSONValue } from "./device-authentication-v2.js";
import { effectivePolicyProtocolLimitsV2 as policyLimits } from "./effective-policy-generated.js";
import {
  type TapTrustApplicationReportV2,
  tapTrustApplicationReportProtocolVersionV2,
  tapTrustApplicationReportSchemaIdV2,
  tapTrustApplicationReportStateUnavailableV2,
  tapTrustApplicationReportStateVerifiedV2,
  type TapTrustPairV2,
} from "./tap-and-lock-readers-generated.js";
import { isCanonicalPublicTapRemoteV1 } from "./tap-operation.js";
import { tapOperationLimitsV1 } from "./tap-operation-generated.js";
import {
  type TapTrustApplicationReportStateV1,
  type TapTrustSourcesV1,
  tapTrustApplicationReportProtocolVersionV1,
  tapTrustApplicationReportSchemaIdV1,
  tapTrustApplicationReportStateUnavailableV1,
  tapTrustApplicationReportStateVerifiedV1,
  tapTrustLimitsV1,
  tapTrustSourceSetsV1,
} from "./tap-trust-generated.js";

export * from "./tap-trust-generated.js";

/** One effective-policy v8 tapTrust entry. */
export type TapTrustEntryV1 = Readonly<{
  identity: string;
  remote: string;
  sources: TapTrustSourcesV1;
}>;
/** One applied pair in a tap trust application report. */
export type TapTrustPairV1 = Readonly<{ identity: string; remote: string }>;
export type TapTrustPolicyIdentityV1 = Readonly<{
  effectiveRevision: number;
  authenticatedEnvelopeDigest: string;
}>;
/** Evidence for one exact issued v8 policy; appliedTaps is present exactly when verified. */
export type TapTrustApplicationReportV1 = Readonly<{
  schemaId: typeof tapTrustApplicationReportSchemaIdV1;
  protocolVersion: typeof tapTrustApplicationReportProtocolVersionV1;
  instanceId: string;
  deviceId: string;
  policyIdentity: TapTrustPolicyIdentityV1;
  observedAt: number;
  state: TapTrustApplicationReportStateV1;
  appliedTaps?: readonly TapTrustPairV1[];
}>;
export type TapTrustBindingContextV1 = Readonly<{
  instanceId: string;
  deviceId: string;
  issuedPolicyIdentity: TapTrustPolicyIdentityV1;
  tapTrust: readonly TapTrustEntryV1[];
}>;

export class TapTrustProtocolError extends Error {
  constructor() {
    super("invalid managed tap trust");
  }
}

const encoder = new TextEncoder();
const tapName = /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}$/u;
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const fail = (): never => {
  throw new TapTrustProtocolError();
};
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : fail();
const list = (value: unknown): readonly unknown[] => (Array.isArray(value) ? value : fail());
const exact = (
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[] = [],
): void => {
  for (const key of required) if (!Object.hasOwn(value, key)) fail();
  for (const key of Object.keys(value))
    if (!required.includes(key) && !optional.includes(key)) fail();
};
const text = (value: unknown): string => (typeof value === "string" ? value : fail());
const safeInteger = (value: unknown): number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : fail();
const parse = (bytes: Uint8Array): unknown => {
  try {
    return decodeStrictProtocolJSONValue(
      bytes,
      policyLimits.outerIngressBytes,
      policyLimits.nestingDepth,
      policyLimits.aggregateJsonNodes,
      new Set(),
      true,
      true,
    );
  } catch {
    return fail();
  }
};

function pair(value: unknown, keys: readonly string[]): Record<string, unknown> {
  const row = record(value);
  exact(row, keys);
  const identity = text(row.identity);
  const remote = text(row.remote);
  if (
    encoder.encode(identity).byteLength > tapOperationLimitsV1.tapNameUTF8Bytes ||
    !tapName.test(identity) ||
    encoder.encode(remote).byteLength > tapOperationLimitsV1.gitRemoteURLUTF8Bytes ||
    !isCanonicalPublicTapRemoteV1(remote)
  )
    fail();
  return row;
}

// Identities are validated ASCII first, so code-unit order equals bytewise order.
function ordered(rows: readonly unknown[]): void {
  if (rows.length > tapTrustLimitsV1.maximumTaps) fail();
  for (let i = 1; i < rows.length; i++)
    if (
      (rows[i - 1] as { identity: string }).identity >= (rows[i] as { identity: string }).identity
    )
      fail();
}

/**
 * Checks a tapTrust list: the tap-trust-limits count, ascending bytewise identity with no
 * repeat, a valid identity and canonical public remote, and an admitted sources array.
 */
export function validateTapTrustV1(value: unknown): asserts value is readonly TapTrustEntryV1[] {
  const rows = list(value);
  for (const item of rows) {
    const row = pair(item, ["identity", "remote", "sources"]);
    const sources = list(row.sources);
    if (
      !tapTrustSourceSetsV1.some(
        (set: readonly string[]) =>
          set.length === sources.length && set.every((source, i) => source === sources[i]),
      )
    )
      fail();
  }
  ordered(rows);
}

/** Strictly decodes the original bytes of an effective-policy v8 tapTrust array. */
export function decodeTapTrustV1(bytes: Uint8Array): readonly TapTrustEntryV1[] {
  const value = parse(bytes);
  validateTapTrustV1(value);
  return value;
}

export function validateTapTrustApplicationReportV1(
  value: unknown,
): asserts value is TapTrustApplicationReportV1 {
  const report = record(value);
  exact(
    report,
    [
      "schemaId",
      "protocolVersion",
      "instanceId",
      "deviceId",
      "policyIdentity",
      "observedAt",
      "state",
    ],
    ["appliedTaps"],
  );
  if (
    report.schemaId !== tapTrustApplicationReportSchemaIdV1 ||
    report.protocolVersion !== tapTrustApplicationReportProtocolVersionV1 ||
    !uuid.test(text(report.instanceId)) ||
    !uuid.test(text(report.deviceId))
  )
    fail();
  safeInteger(report.observedAt);
  const identity = record(report.policyIdentity);
  exact(identity, ["effectiveRevision", "authenticatedEnvelopeDigest"]);
  safeInteger(identity.effectiveRevision);
  const digest = text(identity.authenticatedEnvelopeDigest);
  const digestBytes = Buffer.from(digest, "base64url");
  if (digestBytes.byteLength !== 32 || digestBytes.toString("base64url") !== digest) fail();
  if (report.state === tapTrustApplicationReportStateVerifiedV1) {
    const rows = list(report.appliedTaps);
    for (const row of rows) pair(row, ["identity", "remote"]);
    ordered(rows);
  } else if (report.state === tapTrustApplicationReportStateUnavailableV1) {
    if (Object.hasOwn(report, "appliedTaps")) fail();
  } else fail();
}

/** Strictly decodes a report under the effective-policy ingress, depth and node limits. */
export function decodeTapTrustApplicationReportV1(bytes: Uint8Array): TapTrustApplicationReportV1 {
  const value = parse(bytes);
  validateTapTrustApplicationReportV1(value);
  return value;
}

/** Validates and encodes a report; an empty verified readback stays an explicit []. */
export function encodeTapTrustApplicationReportV1(value: TapTrustApplicationReportV1): Uint8Array {
  validateTapTrustApplicationReportV1(value);
  return encoder.encode(JSON.stringify(value));
}

/**
 * Accepts a report only as evidence for the exact issued policy: the same instance and device,
 * the issued policy identity, and every applied pair present in that policy's tapTrust list.
 */
export function verifyTapTrustApplicationReportBindingV1(
  report: TapTrustApplicationReportV1,
  context: TapTrustBindingContextV1,
): void {
  validateTapTrustApplicationReportV1(report);
  validateTapTrustV1(context.tapTrust);
  if (
    report.instanceId !== context.instanceId ||
    report.deviceId !== context.deviceId ||
    report.policyIdentity.effectiveRevision !== context.issuedPolicyIdentity.effectiveRevision ||
    report.policyIdentity.authenticatedEnvelopeDigest !==
      context.issuedPolicyIdentity.authenticatedEnvelopeDigest
  )
    fail();
  for (const applied of report.appliedTaps ?? [])
    if (
      !context.tapTrust.some(
        (entry) => entry.identity === applied.identity && entry.remote === applied.remote,
      )
    )
      fail();
}

/** Context for one currently eligible, authenticated and delivered v8 policy. */
export type TapTrustBindingContextV2 = TapTrustBindingContextV1 &
  Readonly<{
    issuedAt: number;
    receivedAt: number;
  }>;

const repairDomainV2 = "brewmdm.tap-trust-repair.v2\0";

function digestV2(value: unknown): Uint8Array {
  const encoded = text(value);
  if (encoded.length !== policyLimits.base64url32TextBytes) fail();
  try {
    return decodeCanonicalBase64urlV1(encoded, policyLimits.payloadDigestBytes);
  } catch {
    return fail();
  }
}

function secondsV2(value: unknown): number {
  if (Object.is(value, -0)) fail();
  return safeInteger(value);
}

function validateReportV2(value: unknown): asserts value is TapTrustApplicationReportV2 {
  const report = record(value);
  exact(
    report,
    [
      "schemaId",
      "protocolVersion",
      "instanceId",
      "deviceId",
      "policyIdentity",
      "observedAt",
      "state",
    ],
    ["appliedTaps"],
  );
  if (
    report.schemaId !== tapTrustApplicationReportSchemaIdV2 ||
    report.protocolVersion !== tapTrustApplicationReportProtocolVersionV2 ||
    !uuid.test(text(report.instanceId)) ||
    !uuid.test(text(report.deviceId))
  )
    fail();
  secondsV2(report.observedAt);
  const identity = record(report.policyIdentity);
  exact(identity, ["effectiveRevision", "authenticatedEnvelopeDigest"]);
  secondsV2(identity.effectiveRevision);
  digestV2(identity.authenticatedEnvelopeDigest);
  if (report.state === tapTrustApplicationReportStateUnavailableV2) {
    if (Object.hasOwn(report, "appliedTaps")) fail();
    return;
  }
  if (
    report.state !== tapTrustApplicationReportStateVerifiedV2 ||
    !Object.hasOwn(report, "appliedTaps")
  )
    fail();
  const rows = list(report.appliedTaps);
  if (rows.length > tapTrustLimitsV1.maximumTaps) fail();
  const keys = new Set<string>();
  for (const item of rows) {
    const row = record(item);
    exact(row, ["repairKey", "remote"]);
    const repairKey = text(row.repairKey);
    digestV2(repairKey);
    const remote = text(row.remote);
    if (
      keys.has(repairKey) ||
      encoder.encode(remote).byteLength > tapOperationLimitsV1.gitRemoteURLUTF8Bytes ||
      !isCanonicalPublicTapRemoteV1(remote)
    )
      fail();
    keys.add(repairKey);
  }
}

function renderReportV2(value: TapTrustApplicationReportV2): Uint8Array {
  const { schemaId, protocolVersion, instanceId, deviceId, observedAt, state } = value;
  const { effectiveRevision, authenticatedEnvelopeDigest } = value.policyIdentity;
  return encoder.encode(
    JSON.stringify({
      schemaId,
      protocolVersion,
      instanceId,
      deviceId,
      policyIdentity: { effectiveRevision, authenticatedEnvelopeDigest },
      observedAt,
      state,
      ...(value.state === tapTrustApplicationReportStateVerifiedV2
        ? { appliedTaps: value.appliedTaps.map(({ repairKey, remote }) => ({ repairKey, remote })) }
        : {}),
    }),
  );
}

/** Decode closed private historical evidence, without authorising its admission. */
export function decodeTapTrustApplicationReportV2(bytes: Uint8Array): TapTrustApplicationReportV2 {
  const value = parse(bytes);
  validateReportV2(value);
  if (renderReportV2(value).length > policyLimits.canonicalPayloadBytes) fail();
  return value;
}

/** Encode a bounded receipt, keeping an explicit empty verified observation. */
export function encodeTapTrustApplicationReportV2(value: TapTrustApplicationReportV2): Uint8Array {
  validateReportV2(value);
  const bytes = renderReportV2(value);
  if (bytes.length > policyLimits.canonicalPayloadBytes) fail();
  parse(bytes);
  return bytes;
}

/**
 * Map the exact already authenticated v8 intent to policy-specific evidence rows.
 * The caller supplies the verified identity; this cannot authenticate a policy.
 */
export function deriveTapTrustRepairRowsV2(
  identity: TapTrustPolicyIdentityV1,
  tapTrust: readonly TapTrustEntryV1[],
): readonly TapTrustPairV2[] {
  if (!Array.isArray(tapTrust) || tapTrust.length > tapTrustLimitsV1.maximumTaps) fail();
  validateTapTrustV1(tapTrust);
  secondsV2(identity.effectiveRevision);
  const digest = digestV2(identity.authenticatedEnvelopeDigest);
  const keys = new Set<string>();
  return tapTrust.map(({ identity: tapIdentity, remote }) => {
    const repairKey = createHash("sha256")
      .update(repairDomainV2, "ascii")
      .update(digest)
      .update(tapIdentity, "ascii")
      .digest("base64url");
    if (keys.has(repairKey)) fail();
    keys.add(repairKey);
    return { repairKey, remote };
  });
}

/** Check the exact issued identity, observation window and signed-order subset, not live trust. */
export function verifyTapTrustApplicationReportBindingV2(
  report: TapTrustApplicationReportV2,
  context: TapTrustBindingContextV2,
): void {
  encodeTapTrustApplicationReportV2(report);
  if (
    report.instanceId !== context.instanceId ||
    report.deviceId !== context.deviceId ||
    report.policyIdentity.effectiveRevision !== context.issuedPolicyIdentity.effectiveRevision ||
    report.policyIdentity.authenticatedEnvelopeDigest !==
      context.issuedPolicyIdentity.authenticatedEnvelopeDigest ||
    report.observedAt < secondsV2(context.issuedAt) ||
    report.observedAt > secondsV2(context.receivedAt)
  )
    fail();
  // Check collisions across the whole signed intent, including unobserved rows.
  const eligible = deriveTapTrustRepairRowsV2(context.issuedPolicyIdentity, context.tapTrust);
  let next = 0;
  for (const row of report.appliedTaps ?? []) {
    while (next < eligible.length && eligible[next]?.repairKey !== row.repairKey) next++;
    if (eligible[next]?.remote !== row.remote) fail();
    next++;
  }
}
