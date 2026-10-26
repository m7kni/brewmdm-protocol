import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import * as protocol from "../src/index.js";

const readRepositoryJson = (path: string): unknown =>
  JSON.parse(readFileSync(new URL(`../../${path}`, import.meta.url), "utf8"));

const source = readRepositoryJson("schema/access-control-limits.v1.json") as Record<string, number>;
const vectors = readRepositoryJson("vectors/access-control-limits-boundaries.v1.json") as {
  ceilings: { id: string; key: string; selector: string; accepted: boolean }[];
  refusedKeys: string[];
  burst: { id: string; selector: string; outcome: "quiet" | "reached" | "refused" }[];
};

const select = (selector: string, limit: number): number => {
  switch (selector) {
    case "limit":
    case "threshold":
      return limit;
    case "limit-1":
    case "threshold-1":
      return limit - 1;
    case "limit+1":
    case "threshold+1":
      return limit + 1;
    case "zero":
      return 0;
    case "negative":
      return -1;
    default:
      throw new Error(`Unknown selector ${selector}`);
  }
};

describe("access-control numeric authority at the public package boundary", () => {
  it("exports exactly the source limits", () => {
    expect(protocol.accessControlLimitsV1).toEqual(source);
  });

  it("applies every ceiling vector against the limits file", () => {
    expect(vectors.ceilings.length).toBeGreaterThan(0);
    for (const vector of vectors.ceilings) {
      const limit = source[vector.key];
      expect(limit, vector.id).toBeTypeOf("number");
      const value = select(vector.selector, limit as number);
      const check = () => protocol.validateAccessControlBoundV1(vector.key, value);
      if (vector.accepted) expect(check, vector.id).not.toThrow();
      else expect(check, vector.id).toThrow();
    }
    for (const key of vectors.refusedKeys) {
      expect(() => protocol.validateAccessControlBoundV1(key, 1), key).toThrow();
    }
  });

  it("applies every burst vector against the limits file", () => {
    expect(vectors.burst.length).toBeGreaterThan(0);
    const threshold = source.sensitiveRevealBurstThreshold as number;
    for (const vector of vectors.burst) {
      const count = select(vector.selector, threshold);
      let outcome: string;
      try {
        outcome = protocol.sensitiveRevealBurstReachedV1(count) ? "reached" : "quiet";
      } catch {
        outcome = "refused";
      }
      expect(outcome, vector.id).toBe(vector.outcome);
    }
  });

  it("refuses prototype keys and noninteger measurements", () => {
    for (const key of ["toString", "__proto__"]) {
      expect(() => protocol.validateAccessControlBoundV1(key, 1)).toThrow();
    }
    for (const value of [Number.NaN, Number.POSITIVE_INFINITY, 1.5, Number.MAX_SAFE_INTEGER + 1]) {
      expect(() =>
        protocol.validateAccessControlBoundV1("liveCustomRolesMaximum", value),
      ).toThrow();
      expect(() => protocol.sensitiveRevealBurstReachedV1(value)).toThrow();
    }
  });
});
