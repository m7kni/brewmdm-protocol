import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  encodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "./device-authentication.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  type UbuntuSecurityUpdateBlockReasonV1,
  type UbuntuSecurityUpdateComponentV1,
  type UbuntuSecurityUpdateEligibilityV1,
  type UbuntuSecurityUpdateOutcomeV1,
  type UbuntuSecurityUpdatePackageOutcomeStatusV1,
  type UbuntuSecurityUpdatePlanStatusV1,
  type UbuntuSecurityUpdateRefusalReasonV1,
  type UbuntuSecurityUpdateSelectionV1,
  type UbuntuSecurityUpdateSwitchStateV1,
  type UbuntuSecurityUpdateTrustStateV1,
  ubuntuSecurityUpdateBlockReasonValuesV1,
  ubuntuSecurityUpdateComponentValuesV1,
  ubuntuSecurityUpdateDistributionV1,
  ubuntuSecurityUpdateEligibilityValuesV1,
  ubuntuSecurityUpdateLimitsV1 as limits,
  ubuntuSecurityUpdateOriginV1,
  ubuntuSecurityUpdateOutcomeValuesV1,
  ubuntuSecurityUpdatePackageOutcomeStatusValuesV1,
  ubuntuSecurityUpdatePlanStatusValuesV1,
  ubuntuSecurityUpdateRefusalReasonValuesV1,
  ubuntuSecurityUpdateReleaseV1,
  ubuntuSecurityUpdateSelectionValuesV1,
  ubuntuSecurityUpdateSignatureDomainV1,
  ubuntuSecurityUpdateSuiteV1,
  ubuntuSecurityUpdateSwitchStateValuesV1,
  ubuntuSecurityUpdateTrustStateValuesV1,
} from "./ubuntu-security-update-generated.js";

export type UbuntuSecurityUpdateEnvelopeV1 = {
  schemaVersion: 1;
  payload: string;
  signature: string;
};

export type UbuntuSecurityUpdatePlanPackageV1 = {
  name: string;
  architecture: string;
  installed: string;
  candidate: string;
  component: UbuntuSecurityUpdateComponentV1;
  sha256: string;
  selection: UbuntuSecurityUpdateSelectionV1;
};

export type UbuntuSecurityUpdatePayloadV1 = {
  instanceId: string;
  signingKeyEpoch: number;
  deviceId: string;
  deviceKeySha256: string;
  runId: string;
  observationId: string;
  indexExpiresAt: string;
  distribution: typeof ubuntuSecurityUpdateDistributionV1;
  release: typeof ubuntuSecurityUpdateReleaseV1;
  suite: typeof ubuntuSecurityUpdateSuiteV1;
  origin: typeof ubuntuSecurityUpdateOriginV1;
  issuedAt: number;
  expiresAt: number;
  packages: UbuntuSecurityUpdatePlanPackageV1[];
};

export type UbuntuSecurityUpdatePackageRefV1 = {
  name: string;
  architecture: string;
};

export type UbuntuSecurityUpdateCandidateV1 = {
  name: string;
  architecture: string;
  installed: string;
  candidate: string;
  component: UbuntuSecurityUpdateComponentV1;
  sha256: string;
  eligibility: UbuntuSecurityUpdateEligibilityV1;
  planStatus: UbuntuSecurityUpdatePlanStatusV1;
  requiredUpgrades: UbuntuSecurityUpdatePackageRefV1[];
  blockReason?: UbuntuSecurityUpdateBlockReasonV1;
};

export type UbuntuSecurityUpdateAssessmentV1 =
  | { state: "stale" | "unavailable" }
  | {
      state: "complete";
      observationId: string;
      observedAt: string;
      indexDate: string;
      indexExpiresAt: string;
      updates: UbuntuSecurityUpdateCandidateV1[];
    };

export type UbuntuSecurityUpdateStatusV1 = {
  schemaVersion: 1;
  runnerVersion: string;
  switchState: UbuntuSecurityUpdateSwitchStateV1;
  trustState: UbuntuSecurityUpdateTrustStateV1;
  keyEpoch?: number;
  keyFingerprint?: string;
  lastRefusal?: UbuntuSecurityUpdateRefusalReasonV1;
  rebootRequired: boolean | null;
  assessment: UbuntuSecurityUpdateAssessmentV1;
};

export type UbuntuSecurityUpdatePackageOutcomeV1 = {
  name: string;
  architecture: string;
  expectedInstalled: string;
  expectedCandidate: string;
  observedBefore: string | null;
  observedAfter: string | null;
  status: UbuntuSecurityUpdatePackageOutcomeStatusV1;
};

export type UbuntuSecurityUpdateResultV1 = {
  schemaVersion: 1;
  runId: string;
  instanceId: string;
  deviceId: string;
  deviceKeySha256: string;
  requestDigest: string;
  outcome: UbuntuSecurityUpdateOutcomeV1;
  refusalReason?: UbuntuSecurityUpdateRefusalReasonV1;
  startedAt?: number;
  finishedAt: number;
  rebootRequiredBefore: boolean | null;
  rebootRequiredAfter: boolean | null;
  dpkgExitCode?: number;
  packages: UbuntuSecurityUpdatePackageOutcomeV1[];
};

export type UbuntuSecurityUpdateTrustV1 = {
  instanceId: string;
  signingKeyEpoch: number;
  publicKey: string;
  deviceId: string;
  deviceKeySha256: string;
};

export type AuthenticatedUbuntuSecurityUpdateV1 = {
  payload: UbuntuSecurityUpdatePayloadV1;
  requestDigest: string;
};

export class UbuntuSecurityUpdateProtocolError extends Error {
  readonly code: UbuntuSecurityUpdateRefusalReasonV1;
  constructor(code: UbuntuSecurityUpdateRefusalReasonV1) {
    super(`ubuntu security update refused: ${code}`);
    this.name = "UbuntuSecurityUpdateProtocolError";
    this.code = code;
  }
}

type Json = Record<string, unknown>;
const encoder = new TextEncoder();
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const nilUuid = "00000000-0000-0000-0000-000000000000";
const sha256HexPattern = /^[0-9a-f]{64}$/u;
const utcSecondPattern = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/u;
const packageNamePattern = /^[a-z0-9][a-z0-9+.-]+$/u;
const packageArchitecturePattern = /^[a-z0-9-]+$/u;
const packageVersionPattern = /^[A-Za-z0-9.+:~-]+$/u;
const runnerVersionPattern = /^[0-9A-Za-z][0-9A-Za-z.+-]*$/u;

function fail(code: UbuntuSecurityUpdateRefusalReasonV1 = "malformed"): never {
  throw new UbuntuSecurityUpdateProtocolError(code);
}
function check(accepted: boolean): asserts accepted {
  if (!accepted) fail();
}
function members(value: unknown, required: readonly string[], optional: readonly string[] = []) {
  check(value !== null && typeof value === "object" && !Array.isArray(value));
  const object = value as Json;
  const keys = Object.keys(object);
  check(keys.every((key) => required.includes(key) || optional.includes(key)));
  check(required.every((key) => Object.hasOwn(object, key)));
  return object;
}
function text(value: unknown, maximumBytes = Number.POSITIVE_INFINITY): string {
  check(typeof value === "string" && encoder.encode(value).length <= maximumBytes);
  return value;
}
function integer(value: unknown, minimum = 0, maximum: number = limits.maximumInteger): number {
  check(Number.isSafeInteger(value) && !Object.is(value, -0));
  const result = value as number;
  check(result >= minimum && result <= maximum);
  return result;
}
function uuid(value: unknown): string {
  const result = text(value);
  check(uuidPattern.test(result) && result !== nilUuid);
  return result;
}
function digest(value: unknown): void {
  decodeCanonicalBase64urlV1(text(value), 32);
}
function oneOf<T extends string>(values: readonly T[], value: unknown): T {
  check(values.includes(value as T));
  return value as T;
}
function nullableBool(value: unknown): boolean | null {
  check(value === null || typeof value === "boolean");
  return value as boolean | null;
}
function parseUtcSecond(value: unknown): number {
  const s = text(value);
  check(utcSecondPattern.test(s) && !s.startsWith("0000-"));
  const ms = Date.parse(s);
  check(Number.isFinite(ms) && new Date(ms).toISOString() === s.replace("Z", ".000Z"));
  return ms;
}
function checkPackageId(
  name: unknown,
  architecture: unknown,
): { name: string; architecture: string } {
  const n = text(name, limits.packageNameUtf8Bytes);
  const a = text(architecture, limits.packageArchitectureUtf8Bytes);
  check(packageNamePattern.test(n) && packageArchitecturePattern.test(a));
  return { name: n, architecture: a };
}
function checkVersion(value: unknown): string {
  const v = text(value, limits.packageVersionUtf8Bytes);
  check(packageVersionPattern.test(v));
  return v;
}
function checkComponent(value: unknown): UbuntuSecurityUpdateComponentV1 {
  const c = text(value, limits.componentUtf8Bytes);
  return oneOf(ubuntuSecurityUpdateComponentValuesV1, c);
}
function checkReason<T extends string>(values: readonly T[], value: unknown): T {
  const r = text(value, limits.reasonUtf8Bytes);
  return oneOf(values, r);
}
function packageIdentityLess(
  leftName: string,
  leftArch: string,
  rightName: string,
  rightArch: string,
): boolean {
  return leftName < rightName || (leftName === rightName && leftArch < rightArch);
}

function decode(raw: Uint8Array, bytes: number, body: (object: Json) => void): Json {
  try {
    const object = decodeStrictProtocolJSONObject(
      raw,
      bytes,
      limits.nestingDepth,
      limits.aggregateJsonNodes,
      new Set(),
      true,
      true,
    );
    body(object);
    return object;
  } catch {
    return fail();
  }
}

/** Frames the domain string and exact payload bytes, each after its 4-byte big-endian length. */
export function buildUbuntuSecurityUpdateSignedBytesV1(payload: Uint8Array): Uint8Array {
  check(payload.byteLength > 0 && payload.byteLength <= limits.payloadBytes);
  const domain = encoder.encode(ubuntuSecurityUpdateSignatureDomainV1);
  const output = new Uint8Array(8 + domain.byteLength + payload.byteLength);
  const view = new DataView(output.buffer);
  view.setUint32(0, domain.byteLength);
  output.set(domain, 4);
  view.setUint32(4 + domain.byteLength, payload.byteLength);
  output.set(payload, 8 + domain.byteLength);
  return output;
}

function verifySignature(publicKey: string, signature: string, signed: Uint8Array): boolean {
  try {
    const point = validateP256PublicKeyV1(publicKey);
    const key = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: encodeCanonicalBase64urlV1(point.subarray(1, 33)),
        y: encodeCanonicalBase64urlV1(point.subarray(33)),
      },
      format: "jwk",
    });
    const bytes = validateP1363SignatureV1(signature);
    return verify("sha256", signed, { key, dsaEncoding: "ieee-p1363" }, bytes);
  } catch {
    return false;
  }
}

/**
 * Verifies the low-S ECDSA P-256 signature over the framed raw payload bytes BEFORE parsing
 * payload as JSON, then checks server binding, host binding and time bounds.
 */
export function authenticateUbuntuSecurityUpdateV1(
  raw: Uint8Array,
  trust: UbuntuSecurityUpdateTrustV1,
  nowMilliseconds: number,
): AuthenticatedUbuntuSecurityUpdateV1 {
  let payload = new Uint8Array();
  const envelope = decode(raw, limits.envelopeBytes, (object) => {
    members(object, ["schemaVersion", "payload", "signature"]);
    check(object.schemaVersion === limits.formatVersion);
    const encoded = text(object.payload);
    payload = new Uint8Array(
      decodeCanonicalBase64urlV1(encoded, Math.floor((encoded.length * 3) / 4)),
    );
    check(payload.byteLength > 0 && payload.byteLength <= limits.payloadBytes);
    decodeCanonicalBase64urlV1(text(object.signature), 64);
  });
  const signed = buildUbuntuSecurityUpdateSignedBytesV1(payload);
  if (!verifySignature(trust.publicKey, envelope.signature as string, signed)) {
    fail("signature-invalid");
  }
  const value = decodeUbuntuSecurityUpdatePayloadV1(payload);
  if (value.instanceId !== trust.instanceId || value.signingKeyEpoch !== trust.signingKeyEpoch) {
    fail("wrong-server");
  }
  if (value.deviceId !== trust.deviceId || value.deviceKeySha256 !== trust.deviceKeySha256) {
    fail("wrong-host");
  }
  if (value.issuedAt - nowMilliseconds > limits.futureSkewMilliseconds) {
    fail("issued-in-future");
  }
  if (!(nowMilliseconds < value.expiresAt)) {
    fail("expired");
  }
  return {
    payload: value,
    requestDigest: createHash("sha256").update(payload).digest("base64url"),
  };
}

/** Strictly validates a decoded payload without verifying any signature. */
export function decodeUbuntuSecurityUpdatePayloadV1(
  raw: Uint8Array,
): UbuntuSecurityUpdatePayloadV1 {
  return decode(raw, limits.payloadBytes, (object) => {
    members(object, [
      "instanceId",
      "signingKeyEpoch",
      "deviceId",
      "deviceKeySha256",
      "runId",
      "observationId",
      "indexExpiresAt",
      "distribution",
      "release",
      "suite",
      "origin",
      "issuedAt",
      "expiresAt",
      "packages",
    ]);
    uuid(object.instanceId);
    integer(object.signingKeyEpoch, 1);
    uuid(object.deviceId);
    digest(object.deviceKeySha256);
    uuid(object.runId);
    uuid(object.observationId);
    parseUtcSecond(object.indexExpiresAt);
    check(object.distribution === ubuntuSecurityUpdateDistributionV1);
    check(object.release === ubuntuSecurityUpdateReleaseV1);
    check(object.suite === ubuntuSecurityUpdateSuiteV1);
    check(object.origin === ubuntuSecurityUpdateOriginV1);
    const issuedAt = integer(object.issuedAt);
    const expiresAt = integer(object.expiresAt);
    check(
      expiresAt > issuedAt && expiresAt - issuedAt <= limits.maximumRequestLifetimeMilliseconds,
    );
    check(
      Array.isArray(object.packages) &&
        object.packages.length >= 1 &&
        object.packages.length <= limits.maximumPackagesPerPlan,
    );
    let prev: { name: string; architecture: string } | undefined;
    for (const row of object.packages as unknown[]) {
      const pkg = members(row, [
        "name",
        "architecture",
        "installed",
        "candidate",
        "component",
        "sha256",
        "selection",
      ]);
      const id = checkPackageId(pkg.name, pkg.architecture);
      const installed = checkVersion(pkg.installed);
      const candidate = checkVersion(pkg.candidate);
      check(installed !== candidate);
      checkComponent(pkg.component);
      check(sha256HexPattern.test(text(pkg.sha256)));
      oneOf(ubuntuSecurityUpdateSelectionValuesV1, pkg.selection);
      if (prev !== undefined) {
        check(packageIdentityLess(prev.name, prev.architecture, id.name, id.architecture));
      }
      prev = id;
    }
  }) as UbuntuSecurityUpdatePayloadV1;
}

/** Strictly validates one host status report. */
export function decodeUbuntuSecurityUpdateStatusV1(raw: Uint8Array): UbuntuSecurityUpdateStatusV1 {
  return decode(raw, limits.statusBytes, (status) => {
    members(
      status,
      [
        "schemaVersion",
        "runnerVersion",
        "switchState",
        "trustState",
        "rebootRequired",
        "assessment",
      ],
      ["keyEpoch", "keyFingerprint", "lastRefusal"],
    );
    check(status.schemaVersion === limits.formatVersion);
    check(runnerVersionPattern.test(text(status.runnerVersion, limits.runnerVersionUtf8Bytes)));
    oneOf(ubuntuSecurityUpdateSwitchStateValuesV1, status.switchState);
    const trustState = oneOf(ubuntuSecurityUpdateTrustStateValuesV1, status.trustState);
    const ready = trustState === "ready";
    check(Object.hasOwn(status, "keyEpoch") === ready);
    check(Object.hasOwn(status, "keyFingerprint") === ready);
    if (ready) {
      integer(status.keyEpoch, 1);
      digest(status.keyFingerprint);
    }
    if (Object.hasOwn(status, "lastRefusal")) {
      checkReason(ubuntuSecurityUpdateRefusalReasonValuesV1, status.lastRefusal);
    }
    nullableBool(status.rebootRequired);

    check(
      status.assessment !== null &&
        typeof status.assessment === "object" &&
        !Array.isArray(status.assessment),
    );
    const assessment = status.assessment as Json;
    if (assessment.state === "stale" || assessment.state === "unavailable") {
      members(assessment, ["state"]);
      return;
    }
    check(assessment.state === "complete");
    members(assessment, [
      "state",
      "observationId",
      "observedAt",
      "indexDate",
      "indexExpiresAt",
      "updates",
    ]);
    uuid(assessment.observationId);
    const observedAt = parseUtcSecond(assessment.observedAt);
    const indexDate = parseUtcSecond(assessment.indexDate);
    const indexExpiresAt = parseUtcSecond(assessment.indexExpiresAt);
    check(indexDate <= observedAt && observedAt < indexExpiresAt);
    check(
      Array.isArray(assessment.updates) &&
        assessment.updates.length <= limits.maximumUpdatesInStatus,
    );
    const eligibilityByKey = new Map<string, UbuntuSecurityUpdateEligibilityV1>();
    const parsedRows: {
      name: string;
      architecture: string;
      eligibility: UbuntuSecurityUpdateEligibilityV1;
      planStatus: UbuntuSecurityUpdatePlanStatusV1;
      requiredUpgrades: unknown;
      hasBlockReason: boolean;
      blockReason: unknown;
    }[] = [];
    for (const row of assessment.updates as unknown[]) {
      const candidate = members(
        row,
        [
          "name",
          "architecture",
          "installed",
          "candidate",
          "component",
          "sha256",
          "eligibility",
          "planStatus",
          "requiredUpgrades",
        ],
        ["blockReason"],
      );
      const id = checkPackageId(candidate.name, candidate.architecture);
      const key = `${id.name}\0${id.architecture}`;
      check(!eligibilityByKey.has(key));
      const installed = checkVersion(candidate.installed);
      const target = checkVersion(candidate.candidate);
      check(installed !== target);
      checkComponent(candidate.component);
      check(sha256HexPattern.test(text(candidate.sha256)));
      const eligibility = oneOf(ubuntuSecurityUpdateEligibilityValuesV1, candidate.eligibility);
      const planStatus = oneOf(ubuntuSecurityUpdatePlanStatusValuesV1, candidate.planStatus);
      eligibilityByKey.set(key, eligibility);
      parsedRows.push({
        name: id.name,
        architecture: id.architecture,
        eligibility,
        planStatus,
        requiredUpgrades: candidate.requiredUpgrades,
        hasBlockReason: Object.hasOwn(candidate, "blockReason"),
        blockReason: candidate.blockReason,
      });
    }
    for (const row of parsedRows) {
      check(Array.isArray(row.requiredUpgrades));
      const reqs = row.requiredUpgrades as unknown[];
      if (row.planStatus === "ready") {
        check(
          row.eligibility === "eligible" &&
            !row.hasBlockReason &&
            reqs.length <= limits.maximumRequiredUpgradesPerPackage,
        );
        let prev: { name: string; architecture: string } | undefined;
        for (const item of reqs) {
          const refObj = members(item, ["name", "architecture"]);
          const ref = checkPackageId(refObj.name, refObj.architecture);
          check(!(ref.name === row.name && ref.architecture === row.architecture));
          if (prev !== undefined) {
            check(packageIdentityLess(prev.name, prev.architecture, ref.name, ref.architecture));
          }
          check(eligibilityByKey.get(`${ref.name}\0${ref.architecture}`) === "eligible");
          prev = ref;
        }
      } else {
        check(reqs.length === 0);
        if (row.hasBlockReason) {
          checkReason(ubuntuSecurityUpdateBlockReasonValuesV1, row.blockReason);
        }
      }
    }
  }) as UbuntuSecurityUpdateStatusV1;
}

/** Strictly validates one execution result. */
export function decodeUbuntuSecurityUpdateResultV1(raw: Uint8Array): UbuntuSecurityUpdateResultV1 {
  return decode(raw, limits.resultBytes, (result) => {
    members(
      result,
      [
        "schemaVersion",
        "runId",
        "instanceId",
        "deviceId",
        "deviceKeySha256",
        "requestDigest",
        "outcome",
        "finishedAt",
        "rebootRequiredBefore",
        "rebootRequiredAfter",
        "packages",
      ],
      ["refusalReason", "startedAt", "dpkgExitCode"],
    );
    check(result.schemaVersion === limits.formatVersion);
    uuid(result.runId);
    uuid(result.instanceId);
    uuid(result.deviceId);
    digest(result.deviceKeySha256);
    digest(result.requestDigest);
    const outcome = oneOf(ubuntuSecurityUpdateOutcomeValuesV1, result.outcome);
    const finishedAt = integer(result.finishedAt);
    nullableBool(result.rebootRequiredBefore);
    nullableBool(result.rebootRequiredAfter);

    const needsRefusal = outcome === "refused" || outcome === "unavailable";
    check(Object.hasOwn(result, "refusalReason") === needsRefusal);
    if (needsRefusal) {
      checkReason(ubuntuSecurityUpdateRefusalReasonValuesV1, result.refusalReason);
    }
    const started =
      outcome === "succeeded" || outcome === "failed" || outcome === "outcome-unknown";
    check(Object.hasOwn(result, "startedAt") === started);
    if (started) {
      integer(result.startedAt, 0, finishedAt);
      if (Object.hasOwn(result, "dpkgExitCode")) {
        integer(result.dpkgExitCode, 0, limits.dpkgExitCode);
      }
    } else {
      check(!Object.hasOwn(result, "dpkgExitCode"));
    }

    check(
      Array.isArray(result.packages) &&
        result.packages.length >= 1 &&
        result.packages.length <= limits.maximumPackagesPerPlan,
    );
    let prev: { name: string; architecture: string } | undefined;
    for (const row of result.packages as unknown[]) {
      const pkg = members(row, [
        "name",
        "architecture",
        "expectedInstalled",
        "expectedCandidate",
        "observedBefore",
        "observedAfter",
        "status",
      ]);
      const id = checkPackageId(pkg.name, pkg.architecture);
      const expectedInstalled = checkVersion(pkg.expectedInstalled);
      const expectedCandidate = checkVersion(pkg.expectedCandidate);
      check(expectedInstalled !== expectedCandidate);
      if (pkg.observedBefore !== null) checkVersion(pkg.observedBefore);
      if (pkg.observedAfter !== null) checkVersion(pkg.observedAfter);
      oneOf(ubuntuSecurityUpdatePackageOutcomeStatusValuesV1, pkg.status);
      if (prev !== undefined) {
        check(packageIdentityLess(prev.name, prev.architecture, id.name, id.architecture));
      }
      prev = id;
    }
  }) as UbuntuSecurityUpdateResultV1;
}
