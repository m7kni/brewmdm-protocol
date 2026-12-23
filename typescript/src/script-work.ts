import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  encodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "./device-authentication.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { isCanonicalHttpsOriginV2 } from "./effective-policy.js";
import {
  managedScriptResultDateTimeValuePatternSourceV1,
  managedScriptResultStringValuePatternSourceV1,
} from "./managed-script-generated.js";
import {
  type ScriptWorkInterpreterV1,
  type ScriptWorkOutcomeV1,
  type ScriptWorkPackageStageV1,
  type ScriptWorkPurposeV1,
  type ScriptWorkRefusalV1,
  type ScriptWorkRunAsV1,
  type ScriptWorkTriggerV1,
  type ScriptWorkTrustStateV1,
  type ScriptWorkUnavailableReasonV1,
  type ScriptWorkValueTypeV1,
  type ScriptWorkWaitingReasonV1,
  scriptWorkLimitsV1 as limits,
  scriptWorkInterpreterValuesV1,
  scriptWorkOutcomeValuesV1,
  scriptWorkPackageParameterValuesV1,
  scriptWorkPackageStageValuesV1,
  scriptWorkPurposeValuesV1,
  scriptWorkRefusalValuesV1,
  scriptWorkRunAsValuesV1,
  scriptWorkSignatureDomainV1,
  scriptWorkTriggerValuesV1,
  scriptWorkTrustStateValuesV1,
  scriptWorkUnavailableReasonValuesV1,
  scriptWorkValueTypeValuesV1,
  scriptWorkWaitingReasonValuesV1,
} from "./script-work-generated.js";

export type ScriptWorkParameterV1 = { name: string; value: string };
export type ScriptWorkScheduleV1 =
  { kind: "once" } | { kind: "recurring"; intervalSeconds: number };

/** One approved script. The entry ID is the script ID for an assignment, else the request ID. */
export type ScriptWorkEntryV1 = {
  entryId: string;
  scriptId: string;
  revision: number;
  purpose: ScriptWorkPurposeV1;
  trigger: ScriptWorkTriggerV1;
  runAs: ScriptWorkRunAsV1;
  interpreter: ScriptWorkInterpreterV1;
  body: string;
  parameters: ScriptWorkParameterV1[];
  schedule: ScriptWorkScheduleV1;
  notAfter: number;
  timeoutMilliseconds: number;
  outputBytesPerStream: number;
  attribute?: { definitionId: string; valueType: ScriptWorkValueTypeV1 };
  package?: { stage: ScriptWorkPackageStageV1 };
};

/** Everything one Mac may run now. An entry missing from the newest document may not start. */
export type ScriptWorkPayloadV1 = {
  instanceId: string;
  signingKeyEpoch: number;
  deviceKeySha256: string;
  issuedAt: number;
  expiresAt: number;
  entries: ScriptWorkEntryV1[];
};

export type ScriptWorkRunAttributeV1 =
  | { definitionId: string; valueType: ScriptWorkValueTypeV1; value: string | number | boolean }
  | { definitionId: string; unavailableReason: ScriptWorkUnavailableReasonV1 };

/** Unsigned evidence of one run, or of one that never started. */
export type ScriptWorkRunV1 = {
  schemaVersion: 1;
  runId: string;
  instanceId: string;
  deviceKeySha256: string;
  issuedAt: number;
  entryId: string;
  scriptId: string;
  revision: number;
  purpose: ScriptWorkPurposeV1;
  trigger: ScriptWorkTriggerV1;
  runAs: ScriptWorkRunAsV1;
  startedAt?: number;
  finishedAt?: number;
  outcome: ScriptWorkOutcomeV1;
  exitCode?: number;
  signal?: number;
  mayStillBeRunning: boolean;
  stdout: string;
  stderr: string;
  stdoutTruncated: boolean;
  stderrTruncated: boolean;
  attribute?: ScriptWorkRunAttributeV1;
};

/**
 * What the runner last recorded about itself. The key members name the policy key it trusts and
 * whether a pin set it. They are present together, or all absent when it trusts none. A ready
 * runner always names its key.
 */
export type ScriptWorkStatusV1 = {
  schemaVersion: 1;
  runnerVersion: string;
  trustState: ScriptWorkTrustStateV1;
  issuedAtFloor: number;
  waiting: { entryId: string; reason: ScriptWorkWaitingReasonV1 }[];
  droppedResults: number;
  lastRefusal?: ScriptWorkRefusalV1;
} & (
  | { keyEpoch: number; keyFingerprint: string; pinned: boolean }
  | { keyEpoch?: never; keyFingerprint?: never; pinned?: never }
);

/**
 * The unsigned public policy key. Its only authority is the TLS connection it came over. It cannot
 * carry a signed key change: those will use a separate record.
 */
export type PolicyRootV1 = {
  schemaVersion: 1;
  instanceId: string;
  origin: string;
  signingKeyEpoch: number;
  publicKey: string;
};

/** What a reader already holds and never takes from the document. */
export type ScriptWorkTrustV1 = {
  instanceId: string;
  signingKeyEpoch: number;
  publicKey: string;
  deviceKeySha256: string;
};

/**
 * A document that passed every check. The digest is the unpadded base64url SHA-256 of the payload
 * bytes that were signed, so a runner can tell a repeated document from a different one issued at
 * the same time.
 */
export type AuthenticatedScriptWorkV1 = { payload: ScriptWorkPayloadV1; payloadSha256: string };

export class ScriptWorkProtocolError extends Error {
  readonly code: ScriptWorkRefusalV1;
  constructor(code: ScriptWorkRefusalV1) {
    super(`script work refused: ${code}`);
    this.name = "ScriptWorkProtocolError";
    this.code = code;
  }
}

type Json = Record<string, unknown>;
const encoder = new TextEncoder();
const utf8 = new TextDecoder("utf-8", { fatal: true });
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const nilUuid = "00000000-0000-0000-0000-000000000000";
const parameterNamePattern = /^PARAM_[A-Za-z0-9_]+$/;
const runnerVersionPattern = /^[0-9A-Za-z][0-9A-Za-z.+-]*$/;
const stringValuePattern = new RegExp(managedScriptResultStringValuePatternSourceV1, "u");
const dateTimeValuePattern = new RegExp(managedScriptResultDateTimeValuePatternSourceV1, "u");
const runUnsignedMembers: ReadonlySet<string> = new Set([
  "schemaVersion",
  "issuedAt",
  "revision",
  "startedAt",
  "finishedAt",
  "exitCode",
  "signal",
]);

function fail(code: ScriptWorkRefusalV1 = "malformed"): never {
  throw new ScriptWorkProtocolError(code);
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
function plain(value: unknown, maximumBytes: number): string {
  const result = text(value, maximumBytes);
  check(!result.includes("\0"));
  return result;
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
function flag(value: unknown): boolean {
  check(typeof value === "boolean");
  return value;
}
function list(value: unknown, maximum: number): unknown[] {
  check(Array.isArray(value) && value.length <= maximum);
  return value;
}
function distinct(values: readonly unknown[]): void {
  check(new Set(values).size === values.length);
}

/** The limits that depend on what an entry is for. */
function boundsFor(purpose: ScriptWorkPurposeV1) {
  return purpose === "attribute"
    ? {
        body: limits.attributeBodyBytes,
        timeout: limits.attributeTimeoutMilliseconds,
        output: limits.attributeOutputBytesPerStream,
        interval: limits.attributeMinimumIntervalSeconds,
      }
    : {
        body: limits.libraryBodyBytes,
        timeout: limits.libraryTimeoutMilliseconds,
        output: limits.libraryOutputBytesPerStream,
        interval: limits.libraryMinimumIntervalSeconds,
      };
}

/** Checks the members that a signed entry and its run record share. */
function identity(object: Json): { purpose: ScriptWorkPurposeV1; trigger: ScriptWorkTriggerV1 } {
  const purpose = oneOf(scriptWorkPurposeValuesV1, object.purpose);
  const trigger = oneOf(scriptWorkTriggerValuesV1, object.trigger);
  check(
    purpose === "library"
      ? trigger !== "package"
      : trigger === (purpose === "attribute" ? "assignment" : "package"),
  );
  const entryId = uuid(object.entryId);
  check(entryId === uuid(object.scriptId) || trigger !== "assignment");
  integer(object.revision, 1);
  oneOf(scriptWorkRunAsValuesV1, object.runAs);
  return { purpose, trigger };
}

function checkEntry(value: unknown, issuedAt: number, expiresAt: number): ScriptWorkPurposeV1 {
  const entry = members(
    value,
    [
      "entryId",
      "scriptId",
      "revision",
      "purpose",
      "trigger",
      "runAs",
      "interpreter",
      "body",
      "parameters",
      "schedule",
      "notAfter",
      "timeoutMilliseconds",
      "outputBytesPerStream",
    ],
    ["attribute", "package"],
  );
  const { purpose, trigger } = identity(entry);
  const bounds = boundsFor(purpose);
  oneOf(scriptWorkInterpreterValuesV1, entry.interpreter);
  const body = plain(entry.body, bounds.body);
  check(body !== "" && !body.startsWith("\ufeff"));
  integer(entry.timeoutMilliseconds, 1, bounds.timeout);
  integer(entry.outputBytesPerStream, 1, bounds.output);
  integer(entry.notAfter, issuedAt + 1, expiresAt);
  distinct(
    list(entry.parameters, limits.parametersPerEntry).map((row) => {
      const parameter = members(row, ["name", "value"]);
      const name = text(parameter.name, limits.parameterNameBytes);
      check(
        parameterNamePattern.test(name) ||
          (purpose === "package" &&
            (scriptWorkPackageParameterValuesV1 as readonly string[]).includes(name)),
      );
      plain(parameter.value, limits.parameterValueBytes);
      return name;
    }),
  );
  const schedule = members(entry.schedule, ["kind"], ["intervalSeconds"]);
  if (oneOf(["once", "recurring"], schedule.kind) === "once") {
    check(!Object.hasOwn(schedule, "intervalSeconds") && purpose !== "attribute");
  } else {
    check(trigger === "assignment");
    integer(schedule.intervalSeconds, bounds.interval, limits.maximumIntervalSeconds);
  }
  check(Object.hasOwn(entry, "attribute") === (purpose === "attribute"));
  check(Object.hasOwn(entry, "package") === (purpose === "package"));
  if (purpose === "attribute") {
    const attribute = members(entry.attribute, ["definitionId", "valueType"]);
    uuid(attribute.definitionId);
    oneOf(scriptWorkValueTypeValuesV1, attribute.valueType);
  }
  if (purpose === "package")
    oneOf(scriptWorkPackageStageValuesV1, members(entry.package, ["stage"]).stage);
  return purpose;
}

/** Runs one decode and reports any failure inside it, of whatever kind, as a refusal. */
function decode(
  raw: Uint8Array,
  bytes: number,
  body: (object: Json) => void,
  unsigned?: typeof runUnsignedMembers,
): Json {
  try {
    const object = decodeStrictProtocolJSONObject(
      raw,
      bytes,
      limits.nestingDepth,
      limits.aggregateJsonNodes,
      unsigned ?? new Set(),
      unsigned === undefined,
      true,
    );
    body(object);
    return object;
  } catch {
    return fail();
  }
}

/** Frames the domain and the exact payload bytes, each after its four-byte big-endian length. */
export function buildScriptWorkSignedBytesV1(payload: Uint8Array): Uint8Array {
  check(payload.byteLength > 0 && payload.byteLength <= limits.payloadBytes);
  const domain = encoder.encode(scriptWorkSignatureDomainV1);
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
 * Checks the signature over the received payload bytes before it parses them, then the server,
 * this Mac's key and the document's time. A refusal is a ScriptWorkProtocolError. The caller still
 * owns replay: it must refuse a document older than the newest it has accepted.
 */
export function authenticateScriptWorkV1(
  raw: Uint8Array,
  trust: ScriptWorkTrustV1,
  nowMilliseconds: number,
): AuthenticatedScriptWorkV1 {
  let payload = new Uint8Array();
  const envelope = decode(raw, limits.envelopeBytes, (object) => {
    members(object, ["schemaVersion", "payload", "signature"]);
    check(object.schemaVersion === limits.formatVersion);
    const encoded = text(object.payload);
    payload = new Uint8Array(
      decodeCanonicalBase64urlV1(encoded, Math.floor((encoded.length * 3) / 4)),
    );
    decodeCanonicalBase64urlV1(text(object.signature), 64);
  });
  const signed = buildScriptWorkSignedBytesV1(payload);
  if (!verifySignature(trust.publicKey, envelope.signature as string, signed))
    fail("signature-invalid");
  const value = decodeScriptWorkPayloadV1(payload);
  if (value.instanceId !== trust.instanceId || value.signingKeyEpoch !== trust.signingKeyEpoch)
    fail("wrong-server");
  if (value.deviceKeySha256 !== trust.deviceKeySha256) fail("wrong-device");
  if (value.issuedAt - nowMilliseconds > limits.futureSkewMilliseconds) fail("issued-in-future");
  if (!(nowMilliseconds < value.expiresAt)) fail("expired");
  return {
    payload: value,
    payloadSha256: createHash("sha256").update(payload).digest("base64url"),
  };
}

/** Checks one payload on its own terms. It is not authority: use authenticateScriptWorkV1. */
export function decodeScriptWorkPayloadV1(raw: Uint8Array): ScriptWorkPayloadV1 {
  return decode(raw, limits.payloadBytes, (object) => {
    members(object, [
      "instanceId",
      "signingKeyEpoch",
      "deviceKeySha256",
      "issuedAt",
      "expiresAt",
      "entries",
    ]);
    uuid(object.instanceId);
    integer(object.signingKeyEpoch);
    digest(object.deviceKeySha256);
    const issuedAt = integer(object.issuedAt);
    const expiresAt = integer(object.expiresAt);
    check(expiresAt - issuedAt === limits.lifetimeMilliseconds);
    const entries = list(object.entries, limits.libraryEntries + limits.attributeEntries);
    const purposes = entries.map((entry) => checkEntry(entry, issuedAt, expiresAt));
    const attributes = purposes.filter((purpose) => purpose === "attribute").length;
    check(attributes <= limits.attributeEntries);
    check(purposes.length - attributes <= limits.libraryEntries);
    distinct((entries as ScriptWorkEntryV1[]).map((entry) => entry.entryId));
  }) as ScriptWorkPayloadV1;
}

function checkRunAttribute(value: unknown, raw: Uint8Array): void {
  const attribute = members(value, ["definitionId"], ["valueType", "value", "unavailableReason"]);
  uuid(attribute.definitionId);
  if (Object.hasOwn(attribute, "unavailableReason")) {
    members(attribute, ["definitionId", "unavailableReason"]);
    oneOf(scriptWorkUnavailableReasonValuesV1, attribute.unavailableReason);
    return;
  }
  members(attribute, ["definitionId", "valueType", "value"]);
  switch (oneOf(scriptWorkValueTypeValuesV1, attribute.valueType)) {
    case "boolean":
      flag(attribute.value);
      return;
    case "integer": {
      integer(attribute.value, -limits.attributeIntegerMagnitude, limits.attributeIntegerMagnitude);
      // A parsed number cannot tell 1.0 or 1e3 from 1, so check the original spelling.
      const token = /"value"\s*:\s*([^\s,}]+)/u.exec(utf8.decode(raw))?.[1];
      check(token !== undefined && /^(?:0|-?[1-9][0-9]*)$/u.test(token));
      return;
    }
    case "string":
      check(stringValuePattern.test(text(attribute.value, limits.attributeStringBytes)));
      return;
    case "date-time": {
      // The UTC spelling, then a real calendar time: an unreal one normalises to another value.
      const time = text(attribute.value);
      check(dateTimeValuePattern.test(time));
      check(new Date(time).toISOString() === time.replace("Z", ".000Z"));
    }
  }
}

/** Checks one run record on its own terms. */
export function decodeScriptWorkRunV1(raw: Uint8Array): ScriptWorkRunV1 {
  return decode(
    raw,
    limits.runBytes,
    (run) => {
      members(
        run,
        [
          "schemaVersion",
          "runId",
          "instanceId",
          "deviceKeySha256",
          "issuedAt",
          "entryId",
          "scriptId",
          "revision",
          "purpose",
          "trigger",
          "runAs",
          "outcome",
          "mayStillBeRunning",
          "stdout",
          "stderr",
          "stdoutTruncated",
          "stderrTruncated",
        ],
        ["startedAt", "finishedAt", "exitCode", "signal", "attribute"],
      );
      check(run.schemaVersion === limits.formatVersion);
      uuid(run.runId);
      uuid(run.instanceId);
      digest(run.deviceKeySha256);
      integer(run.issuedAt);
      const { purpose } = identity(run);
      const outcome = oneOf(scriptWorkOutcomeValuesV1, run.outcome);
      const { output } = boundsFor(purpose);
      const captured = text(run.stdout, output) + text(run.stderr, output);
      const truncated = [run.stdoutTruncated, run.stderrTruncated].map(flag).includes(true);
      const left = flag(run.mayStillBeRunning);
      const present = (key: string) => Object.hasOwn(run, key);
      const started = outcome !== "not-started";
      check(present("startedAt") === started && present("finishedAt") === started);
      if (started) integer(run.finishedAt, integer(run.startedAt));
      check(present("exitCode") === (outcome === "exited"));
      if (present("exitCode")) integer(run.exitCode, 0, limits.exitCode);
      check(present("signal") === (outcome === "signalled"));
      if (present("signal")) integer(run.signal, 1, limits.signal);
      // No process existed, so there is nothing to capture and nothing left behind.
      if (!started || outcome === "interpreter-unavailable" || outcome === "start-failed")
        check(captured === "" && !truncated && !left);
      if (present("attribute")) {
        check(purpose === "attribute" && run.exitCode === 0 && !truncated);
        checkRunAttribute(run.attribute, raw);
      }
    },
    runUnsignedMembers,
  ) as ScriptWorkRunV1;
}

/** Checks one runner status. */
export function decodeScriptWorkStatusV1(raw: Uint8Array): ScriptWorkStatusV1 {
  return decode(raw, limits.statusBytes, (status) => {
    members(
      status,
      [
        "schemaVersion",
        "runnerVersion",
        "trustState",
        "issuedAtFloor",
        "waiting",
        "droppedResults",
      ],
      ["keyEpoch", "keyFingerprint", "pinned", "lastRefusal"],
    );
    check(status.schemaVersion === limits.formatVersion);
    check(runnerVersionPattern.test(text(status.runnerVersion, limits.runnerVersionBytes)));
    const trustState = oneOf(scriptWorkTrustStateValuesV1, status.trustState);
    if (
      trustState === "ready" ||
      ["keyEpoch", "keyFingerprint", "pinned"].some((key) => Object.hasOwn(status, key))
    ) {
      integer(status.keyEpoch);
      digest(status.keyFingerprint);
      flag(status.pinned);
    }
    integer(status.issuedAtFloor);
    integer(status.droppedResults);
    distinct(
      list(status.waiting, limits.waitingEntries).map((row) => {
        const waiting = members(row, ["entryId", "reason"]);
        oneOf(scriptWorkWaitingReasonValuesV1, waiting.reason);
        return uuid(waiting.entryId);
      }),
    );
    if (Object.hasOwn(status, "lastRefusal")) oneOf(scriptWorkRefusalValuesV1, status.lastRefusal);
  }) as ScriptWorkStatusV1;
}

/** Checks one policy root answer. The caller must compare the origin with the address it asked. */
export function decodePolicyRootV1(raw: Uint8Array): PolicyRootV1 {
  return decode(raw, limits.policyRootBytes, (root) => {
    members(root, ["schemaVersion", "instanceId", "origin", "signingKeyEpoch", "publicKey"]);
    check(root.schemaVersion === limits.formatVersion);
    uuid(root.instanceId);
    check(isCanonicalHttpsOriginV2(text(root.origin)));
    integer(root.signingKeyEpoch);
    validateP256PublicKeyV1(text(root.publicKey));
  }) as PolicyRootV1;
}
