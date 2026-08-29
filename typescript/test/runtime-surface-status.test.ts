import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  decodeRuntimeSurfaceStatusV1,
  runtimeSurfaceStatusLimitsV1,
  runtimeSurfaceStatusSchemaIdV1,
  validateRuntimeSurfaceStatusV1,
} from "../src/runtime-surface-status.js";

const repositoryRoot = resolve(new URL("../../", import.meta.url).pathname);
const valid = JSON.parse(
  readFileSync(resolve(repositoryRoot, "vectors/valid/runtime-surface-status-v1.json"), "utf8"),
) as Record<string, unknown>;
const invalid = JSON.parse(
  readFileSync(resolve(repositoryRoot, "vectors/invalid/runtime-surface-status-v1.json"), "utf8"),
) as { cases: readonly Record<string, unknown>[] };
const encoder = new TextEncoder();

function validRaw(state: "startup-retrying" | "surfaces-ready", timestamp: number): Uint8Array {
  return encoder.encode(
    JSON.stringify({
      schemaId: runtimeSurfaceStatusSchemaIdV1,
      protocolVersion: 1,
      state,
      reportedAtUnixMilliseconds: timestamp,
    }),
  );
}

describe("runtime-surface status v1", () => {
  it("accepts the shared vector, both closed states, and the timestamp ceiling", () => {
    expect(decodeRuntimeSurfaceStatusV1(encoder.encode(JSON.stringify(valid))).state).toBe(
      "surfaces-ready",
    );
    expect(decodeRuntimeSurfaceStatusV1(validRaw("startup-retrying", 0)).state).toBe(
      "startup-retrying",
    );
    expect(
      decodeRuntimeSurfaceStatusV1(
        validRaw("surfaces-ready", runtimeSurfaceStatusLimitsV1.maximumUnixMilliseconds),
      ).reportedAtUnixMilliseconds,
    ).toBe(runtimeSurfaceStatusLimitsV1.maximumUnixMilliseconds);
  });

  it("validates the closed in-memory shape", () => {
    expect(
      validateRuntimeSurfaceStatusV1({
        schemaId: runtimeSurfaceStatusSchemaIdV1,
        protocolVersion: 1,
        state: "surfaces-ready",
        reportedAtUnixMilliseconds: 0,
      }),
    ).toBe(true);
    expect(
      validateRuntimeSurfaceStatusV1({
        schemaId: runtimeSurfaceStatusSchemaIdV1,
        protocolVersion: 1,
        state: "surfaces-ready",
        reportedAtUnixMilliseconds: 0,
        extra: true,
      }),
    ).toBe(false);
  });

  it("rejects every shared invalid raw vector before typed decoding", () => {
    for (const testCase of invalid.cases) {
      let bytes: Uint8Array;
      if (typeof testCase.hex === "string") {
        bytes = Uint8Array.from(Buffer.from(testCase.hex, "hex"));
      } else if (testCase.generator === "valid-plus-spaces") {
        const source = validRaw("surfaces-ready", 1);
        bytes = encoder.encode(
          `${new TextDecoder().decode(source)}${" ".repeat(Number(testCase.minimumBytes) - source.length)}`,
        );
      } else if (typeof testCase.raw === "string") {
        bytes = encoder.encode(testCase.raw);
      } else {
        throw new Error(`unknown runtime-surface vector ${String(testCase.id)}`);
      }
      expect(() => decodeRuntimeSurfaceStatusV1(bytes), String(testCase.id)).toThrow();
    }
  });
});
