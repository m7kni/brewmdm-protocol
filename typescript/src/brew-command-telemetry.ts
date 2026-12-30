import {
  brewArgumentShapesV1,
  brewCommandTelemetryHashRevisionV1,
  brewCommandTelemetryLimitsV1,
  brewSubcommandsV1,
  type BrewCommandTelemetryV1,
} from "./brew-command-telemetry-generated.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
export * from "./brew-command-telemetry-generated.js";
export class BrewCommandTelemetryProtocolError extends Error {
  constructor() {
    super("invalid brew command telemetry");
  }
}
const fields = [
  "hashRevision",
  "windowStartedAt",
  "windowEndedAt",
  "truncated",
  "counters",
] as const;
const counterFields = ["subcommand", "argumentShape", "invocationCount", "lastRunAt"] as const;
const timestamp = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/u;
const object = (value: unknown, keys: readonly string[]): value is Record<string, unknown> =>
  typeof value === "object" &&
  value !== null &&
  !Array.isArray(value) &&
  Object.keys(value).length === keys.length &&
  keys.every((key) => Object.hasOwn(value, key));
const date = (value: unknown): value is string =>
  typeof value === "string" && timestamp.test(value) && Number.isFinite(Date.parse(value));
export function validBrewCommandTelemetryV1(value: unknown): value is BrewCommandTelemetryV1 {
  if (
    !object(value, fields) ||
    value.hashRevision !== brewCommandTelemetryHashRevisionV1 ||
    !date(value.windowStartedAt) ||
    !date(value.windowEndedAt) ||
    typeof value.truncated !== "boolean" ||
    !Array.isArray(value.counters) ||
    value.counters.length > brewCommandTelemetryLimitsV1.maximumCounterRecords
  )
    return false;
  const started = Date.parse(value.windowStartedAt);
  const ended = Date.parse(value.windowEndedAt);
  const seconds = (ended - started) / 1000;
  return (
    ended > started &&
    seconds >= brewCommandTelemetryLimitsV1.minimumWindowSeconds &&
    seconds <= brewCommandTelemetryLimitsV1.maximumWindowSeconds &&
    value.counters.every(
      (counter) =>
        object(counter, counterFields) &&
        typeof counter.subcommand === "string" &&
        (brewSubcommandsV1 as readonly string[]).includes(counter.subcommand) &&
        typeof counter.argumentShape === "string" &&
        (brewArgumentShapesV1 as readonly string[]).includes(counter.argumentShape) &&
        typeof counter.invocationCount === "number" &&
        Number.isInteger(counter.invocationCount) &&
        counter.invocationCount >= 1 &&
        counter.invocationCount <= brewCommandTelemetryLimitsV1.maximumInvocationCount &&
        date(counter.lastRunAt),
    )
  );
}
export function decodeBrewCommandTelemetryV1(bytes: Uint8Array): BrewCommandTelemetryV1 {
  let value: unknown;
  try {
    value = decodeStrictProtocolJSONObject(
      bytes,
      brewCommandTelemetryLimitsV1.outerIngressBytes,
      brewCommandTelemetryLimitsV1.nestingDepth,
      brewCommandTelemetryLimitsV1.aggregateJsonNodes,
    );
  } catch {
    throw new BrewCommandTelemetryProtocolError();
  }
  if (!validBrewCommandTelemetryV1(value)) throw new BrewCommandTelemetryProtocolError();
  return value;
}
export function encodeBrewCommandTelemetryV1(value: BrewCommandTelemetryV1): Uint8Array {
  if (!validBrewCommandTelemetryV1(value)) throw new BrewCommandTelemetryProtocolError();
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  if (bytes.byteLength > brewCommandTelemetryLimitsV1.outerIngressBytes)
    throw new BrewCommandTelemetryProtocolError();
  return bytes;
}
