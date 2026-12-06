import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { effectivePolicyProtocolLimitsV2 } from "./effective-policy-generated.js";
import {
  type AdminScriptResultV1,
  type AdminScriptV1,
  adminScriptKeyPatternV1,
  adminScriptResultSchemaIdV1,
  adminScriptRunAsV1,
  type EffectivePolicyBundleV4,
  adminScriptLimitsV1 as limits,
} from "./package-version-order-generated.js";

const encoder = new TextEncoder();
const keyPattern = new RegExp(adminScriptKeyPatternV1);
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$(?![\s\S])/u;
const uuid = (value: unknown): value is string =>
  typeof value === "string" && uuidPattern.test(value);
const bytes = (value: string) => encoder.encode(value).byteLength;
const text = (value: unknown, max: number): value is string =>
  typeof value === "string" && value.isWellFormed() && bytes(value) <= max;
const integer = (value: unknown, min: number, max: number): value is number =>
  typeof value === "number" &&
  Number.isSafeInteger(value) &&
  !Object.is(value, -0) &&
  value >= min &&
  value <= max;

// Effective policy checks the original closed shape before this semantic check.
export function validAdminScriptsV1(scripts: readonly AdminScriptV1[]): boolean {
  if (!scripts.length || scripts.length > limits.maximumScripts) return false;
  let previous = "";
  for (const script of scripts) {
    const { schedule, redactOutputKeys: keys } = script;
    if (
      !uuid(script.scriptId) ||
      !uuid(script.revisionId) ||
      previous >= script.scriptId ||
      script.runAs !== adminScriptRunAsV1 ||
      !text(script.source, limits.sourceUtf8Bytes) ||
      script.source === "" ||
      script.source.includes("\0") ||
      (script.attributeDefinitionId !== undefined && !uuid(script.attributeDefinitionId)) ||
      !integer(
        script.limits.timeoutMillis,
        limits.minimumTimeoutMillis,
        limits.maximumTimeoutMillis,
      ) ||
      !integer(script.limits.outputBytes, 0, limits.maximumOutputUtf8Bytes) ||
      keys.length > limits.maximumRedactionKeys
    )
      return false;
    if (schedule.kind === "once") {
      if (schedule.intervalSeconds !== undefined) return false;
    } else if (
      schedule.kind !== "recurring" ||
      !integer(
        schedule.intervalSeconds,
        limits.minimumIntervalSeconds,
        limits.maximumIntervalSeconds,
      )
    ) {
      return false;
    }
    let previousKey = "";
    for (const key of keys) {
      if (!keyPattern.test(key) || key.length > limits.redactionKeyAsciiBytes || previousKey >= key)
        return false;
      previousKey = key;
    }
    previous = script.scriptId;
  }
  return true;
}

function fail(): never {
  throw new Error("invalid administrator script result");
}
function exact(
  value: unknown,
  required: readonly string[],
  optional?: string,
): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    required.every((key) => Object.hasOwn(value, key)) &&
    Object.keys(value).every((key) => required.includes(key) || key === optional)
  );
}
function validate(value: unknown): asserts value is AdminScriptResultV1 {
  if (
    !exact(
      value,
      [
        "schemaId",
        "instanceId",
        "deviceId",
        "effectiveRevision",
        "scriptId",
        "revisionId",
        "runId",
        "exitCode",
        "durationMillis",
        "stdout",
        "stderr",
      ],
      "attribute",
    ) ||
    value.schemaId !== adminScriptResultSchemaIdV1 ||
    !uuid(value.instanceId) ||
    !uuid(value.deviceId) ||
    !uuid(value.scriptId) ||
    !uuid(value.revisionId) ||
    !uuid(value.runId) ||
    !integer(value.effectiveRevision, 0, effectivePolicyProtocolLimitsV2.maximumSafeInteger) ||
    !integer(value.exitCode, 0, limits.maximumExitCode) ||
    !integer(value.durationMillis, 0, limits.maximumTimeoutMillis) ||
    !text(value.stdout, limits.maximumOutputUtf8Bytes) ||
    !text(value.stderr, limits.maximumOutputUtf8Bytes) ||
    bytes(value.stdout) + bytes(value.stderr) > limits.maximumOutputUtf8Bytes
  )
    fail();
  if (Object.hasOwn(value, "attribute")) {
    const a = value.attribute;
    if (
      value.exitCode !== 0 ||
      !exact(a, ["definitionId", "value"]) ||
      !uuid(a.definitionId) ||
      !text(a.value, limits.maximumAttributeUtf8Bytes)
    )
      fail();
  }
}

/** Decode closed result data. This does not authenticate the sender or policy. */
export function decodeAdminScriptResultV1(raw: Uint8Array): AdminScriptResultV1 {
  const value = decodeStrictProtocolJSONObject(
    raw,
    limits.resultOuterIngressBytes,
    limits.resultNestingDepth,
    limits.resultAggregateJsonNodes,
    new Set(),
    true,
  );
  validate(value);
  return value;
}

function masked(value: string, keys: readonly string[]): boolean {
  return value.split(/[\r\n]/u).every((line) => {
    const index = line.indexOf("=");
    if (index < 0 || !keys.includes(line.slice(0, index))) return true;
    const payload = line.slice(index + 1);
    return payload === "[REDACTED]";
  });
}

/** Bind a result to the authenticated sender's exact, previously verified policy. */
export function validateAdminScriptResultContextV1(
  value: AdminScriptResultV1,
  policy: EffectivePolicyBundleV4,
): void {
  validate(value);
  if (
    value.instanceId !== policy.instanceId ||
    value.deviceId !== policy.deviceId ||
    value.effectiveRevision !== policy.effectiveRevision
  )
    fail();
  const scripts = policy.payload.adminScripts;
  if (!scripts || !validAdminScriptsV1(scripts)) fail();
  const script = scripts.find((entry) => entry.scriptId === value.scriptId);
  if (
    !script ||
    script.revisionId !== value.revisionId ||
    value.durationMillis > script.limits.timeoutMillis ||
    bytes(value.stdout) + bytes(value.stderr) > script.limits.outputBytes ||
    !masked(value.stdout, script.redactOutputKeys) ||
    !masked(value.stderr, script.redactOutputKeys)
  )
    fail();
  if (
    value.attribute &&
    (value.attribute.definitionId !== script.attributeDefinitionId ||
      !masked(value.attribute.value, script.redactOutputKeys))
  )
    fail();
}
