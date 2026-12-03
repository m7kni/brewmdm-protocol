import {
  type PatcherProgressReceiptV1,
  type PendingAppReceiptV1,
  appObservationReceiptsLimitsV1 as limits,
  patcherProgressReceiptSchemaIdV1,
  pendingAppReceiptSchemaIdV1,
} from "./app-observation-receipts-generated.js";
import { deviceAuthenticationLimitsV2 as auth } from "./device-authentication-v2-generated.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";

// Require the actual end of each decoded string, with no trimming or normalisation.
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}(?![\s\S])/;
const nilUuid = "00000000-0000-0000-0000-000000000000";
const bundlePattern = /^[A-Za-z0-9][A-Za-z0-9.-]*(?![\s\S])/;
const releasePattern = /^[A-Za-z0-9][A-Za-z0-9.+-]*(?![\s\S])/;
const commonKeys = [
  "schemaId",
  "protocolVersion",
  "scopeId",
  "bundleIdentifier",
  "sampledAt",
  "evidence",
] as const;

/** Decode only patcher progress. A receipt is not proof of installation or of an authorised scope. */
export function decodePatcherProgressReceiptV1(raw: Uint8Array): PatcherProgressReceiptV1 {
  const row = exact(packet(raw), [...commonKeys, "expectedPatcherRelease"]);
  const schemaId = patcherProgressReceiptSchemaIdV1;
  const common = commonFields(row, schemaId);
  const expectedPatcherRelease = ascii(
    row.expectedPatcherRelease,
    limits.patcherReleaseAsciiBytes,
    releasePattern,
  );
  const evidence = readEvidence(row.evidence, common.sampledAt, "stage");
  return {
    schemaId,
    ...common,
    expectedPatcherRelease,
    evidence:
      evidence.result === "observed"
        ? {
            result: evidence.result,
            observedAt: evidence.observedAt,
            stage: member(evidence.fact, ["detected", "staged", "deferred", "attempted", "failed"]),
          }
        : evidence,
  };
}

/** Decode only a pending app observation. A known state describes one sample, not a current guarantee. */
export function decodePendingAppReceiptV1(raw: Uint8Array): PendingAppReceiptV1 {
  const row = exact(packet(raw), commonKeys);
  const schemaId = pendingAppReceiptSchemaIdV1;
  const common = commonFields(row, schemaId);
  const evidence = readEvidence(row.evidence, common.sampledAt, "runningState");
  if (evidence.result === "observed" && evidence.observedAt !== common.sampledAt) {
    invalid("process observation must match sample time");
  }
  return {
    schemaId,
    ...common,
    evidence:
      evidence.result === "observed"
        ? {
            result: evidence.result,
            observedAt: evidence.observedAt,
            runningState: member(evidence.fact, ["running", "not-running"]),
          }
        : evidence,
  };
}

function packet(raw: Uint8Array): Record<string, unknown> {
  // The only numeric members are canonical unsigned integers (version and Unix seconds).
  return decodeStrictProtocolJSONObject(
    raw,
    auth.authenticationIngressBytes,
    auth.nestingDepth,
    auth.aggregateJsonNodes,
    new Set(),
    true,
  );
}

function commonFields(row: Record<(typeof commonKeys)[number], unknown>, schemaId: string) {
  if (row.schemaId !== schemaId || row.protocolVersion !== limits.formatVersion) {
    invalid("schema or version");
  }
  const { scopeId } = row;
  if (typeof scopeId !== "string" || scopeId === nilUuid || !uuidPattern.test(scopeId)) {
    invalid("scope identifier");
  }
  return {
    protocolVersion: limits.formatVersion,
    scopeId,
    bundleIdentifier: ascii(row.bundleIdentifier, limits.bundleIdentifierUtf8Bytes, bundlePattern),
    sampledAt: unixSeconds(row.sampledAt),
  } as const;
}

type ReceiptEvidence =
  | { result: "unknown" }
  | { result: "stale"; observedAt: number }
  | { result: "observed"; observedAt: number; fact: unknown };

function readEvidence(
  value: unknown,
  sampledAt: number,
  factKey: "stage" | "runningState",
): ReceiptEvidence {
  const row = object(value);
  switch (row.result) {
    case "unknown":
      exact(row, ["result"]);
      return { result: "unknown" };
    case "stale": {
      const stale = exact(row, ["result", "observedAt"]);
      return { result: "stale", observedAt: observationTime(stale.observedAt, sampledAt) };
    }
    case "observed": {
      const observed = exact(row, ["result", "observedAt", factKey]);
      return {
        result: "observed",
        observedAt: observationTime(observed.observedAt, sampledAt),
        fact: observed[factKey],
      };
    }
    default:
      return invalid("evidence result");
  }
}

function observationTime(value: unknown, sampledAt: number): number {
  const observedAt = unixSeconds(value);
  if (observedAt > sampledAt) invalid("observation after sample");
  return observedAt;
}

function unixSeconds(value: unknown): number {
  if (
    typeof value !== "number" ||
    !Number.isSafeInteger(value) ||
    value < 0 ||
    value > auth.maximumUnixSeconds
  ) {
    invalid("Unix seconds");
  }
  return value;
}

function ascii(value: unknown, cap: number, pattern: RegExp): string {
  // After applying the ASCII grammar, code unit length is also UTF-8 byte length.
  if (typeof value !== "string" || value.length > cap || !pattern.test(value)) {
    invalid("bounded ASCII text");
  }
  return value;
}

function object(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) invalid("object");
  return value as Record<string, unknown>;
}

function exact<K extends string>(value: unknown, keys: readonly K[]): Record<K, unknown> {
  const row = object(value);
  if (Object.keys(row).length !== keys.length || !keys.every((key) => Object.hasOwn(row, key))) {
    invalid("object members");
  }
  return row as Record<K, unknown>;
}

function member<T extends string>(value: unknown, choices: readonly T[]): T {
  const match = choices.find((choice) => choice === value);
  if (match === undefined) invalid("evidence vocabulary");
  return match;
}

function invalid(reason: string): never {
  throw new TypeError(`invalid app observation receipt: ${reason}`);
}
