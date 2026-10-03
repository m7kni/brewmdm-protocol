import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import * as protocol from "../src/index.js";

const source = JSON.parse(
  readFileSync(new URL("../../schema/account-driven-limits.v1.json", import.meta.url), "utf8"),
) as Record<string, number>;

// Expectations derive from the batch's inclusive/exact/minimum enforcement contract.
const minimums = new Set([
  "authenticationStartGlobalRefillSeconds",
  "authenticationStartAccountRefillSeconds",
]);
const zeroAllowed = new Set(["globalActiveCeremonies", "accountActiveCeremonies"]);

describe("account-driven numeric authority at the public package boundary", () => {
  it("exports exactly the source limits", () => {
    expect(protocol.accountDrivenLimitsV1).toEqual(source);
  });

  it("actually applies every bound from the limits file", () => {
    for (const [key, limit] of Object.entries(source)) {
      if (key === "formatVersion") continue;
      expect(() => protocol.validateAccountDrivenBoundV1(key, limit)).not.toThrow();
      expect(() => protocol.validateAccountDrivenBoundV1(key, -1)).toThrow();
      if (minimums.has(key)) {
        expect(() => protocol.validateAccountDrivenBoundV1(key, limit - 1)).toThrow();
        expect(() => protocol.validateAccountDrivenBoundV1(key, limit + 1)).not.toThrow();
      } else {
        expect(() => protocol.validateAccountDrivenBoundV1(key, limit + 1)).toThrow();
        if (key === "tokenBytes") {
          expect(() => protocol.validateAccountDrivenBoundV1(key, limit - 1)).toThrow();
        } else if (limit > 1) {
          expect(() => protocol.validateAccountDrivenBoundV1(key, limit - 1)).not.toThrow();
        }
      }
      if (zeroAllowed.has(key)) {
        expect(() => protocol.validateAccountDrivenBoundV1(key, 0)).not.toThrow();
      } else {
        expect(() => protocol.validateAccountDrivenBoundV1(key, 0)).toThrow();
      }
    }
  });

  it("refuses unknown metadata keys and noninteger measurements", () => {
    for (const key of ["formatVersion", "unknown", "constructor", "toString", "__proto__"]) {
      expect(() => protocol.validateAccountDrivenBoundV1(key, 1)).toThrow();
    }
    for (const value of [Number.NaN, Number.POSITIVE_INFINITY, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      expect(() => protocol.validateAccountDrivenBoundV1("requestBodyBytes", value)).toThrow();
    }
  });
});
