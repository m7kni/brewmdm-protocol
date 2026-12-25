import {
  runtimeSurfaceStatusLimitsV1,
  runtimeSurfaceStatusProtocolVersionV1,
  runtimeSurfaceStatusSchemaIdV1,
  type RuntimeSurfaceStatusV1,
  type RuntimeSurfaceStatusStateV1,
} from "./runtime-surface-status-generated.js";
import { decodeStrictJSONValue } from "./strict-json-preflight.js";

export type {
  RuntimeSurfaceStatusV1,
  RuntimeSurfaceStatusStateV1,
} from "./runtime-surface-status-generated.js";
export {
  runtimeSurfaceStatusLimitsV1,
  runtimeSurfaceStatusProtocolVersionV1,
  runtimeSurfaceStatusSchemaIdV1,
} from "./runtime-surface-status-generated.js";

export class RuntimeSurfaceStatusProtocolError extends Error {
  constructor(readonly code: "invalid-transport" | "invalid-envelope") {
    super(code);
    this.name = "RuntimeSurfaceStatusProtocolError";
  }
}

const fields = ["schemaId", "protocolVersion", "state", "reportedAtUnixMilliseconds"] as const;
const states = new Set<RuntimeSurfaceStatusStateV1>(["startup-retrying", "surfaces-ready"]);
const canonicalUnsignedIntegerFields = new Set(["protocolVersion", "reportedAtUnixMilliseconds"]);

function fail(code: RuntimeSurfaceStatusProtocolError["code"]): never {
  throw new RuntimeSurfaceStatusProtocolError(code);
}

function exactObject(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function safeTimestamp(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= runtimeSurfaceStatusLimitsV1.maximumUnixMilliseconds
  );
}

export function validateRuntimeSurfaceStatusV1(value: unknown): value is RuntimeSurfaceStatusV1 {
  if (!exactObject(value)) return false;
  return (
    value.schemaId === runtimeSurfaceStatusSchemaIdV1 &&
    value.protocolVersion === runtimeSurfaceStatusProtocolVersionV1 &&
    typeof value.state === "string" &&
    states.has(value.state as RuntimeSurfaceStatusStateV1) &&
    safeTimestamp(value.reportedAtUnixMilliseconds)
  );
}

/**
 * Decode strict JSON bytes. The token preflight runs before JSON.parse so a
 * duplicate member cannot be erased by the parser.
 */
export function decodeRuntimeSurfaceStatusV1(bytes: Uint8Array): RuntimeSurfaceStatusV1 {
  let value: unknown;
  try {
    value = decodeStrictJSONValue(bytes, {
      maximumBytes: runtimeSurfaceStatusLimitsV1.maximumDocumentBytes,
      canonicalUnsignedIntegerFields,
      rejectUnpairedSurrogates: true,
    });
  } catch {
    fail("invalid-transport");
  }
  if (!validateRuntimeSurfaceStatusV1(value)) fail("invalid-envelope");
  return value;
}
