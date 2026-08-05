import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  deviceEnrollmentRuntimeLimitsV1,
  homebrewContainmentRuntimeLimitsV1,
  outboxRuntimeLimitsV1,
} from "../src/index.js";

describe("Homebrew containment runtime generated limits", () => {
  for (const [sourceFilename, generated] of [
    ["homebrew-containment-runtime-limits.v1.json", homebrewContainmentRuntimeLimitsV1],
    ["device-enrollment-runtime-limits.v1.json", deviceEnrollmentRuntimeLimitsV1],
    ["outbox-runtime-limits.v1.json", outboxRuntimeLimitsV1],
  ] as const) {
    it(`matches the authoritative ${sourceFilename}`, () => {
      const source = JSON.parse(
        readFileSync(new URL(`../../schema/${sourceFilename}`, import.meta.url), "utf8"),
      ) as unknown;
      expect(generated).toEqual(source);
    });
  }
});
