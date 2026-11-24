import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  companionAppRuntimeLimitsV1,
  daemonRuntimeLimitsV1,
  destructiveOSFactLimitsV1,
  deviceEnrollmentRuntimeLimitsV1,
  homebrewContainmentRuntimeLimitsV1,
  operationCampaignLimitsV1,
  outboxRuntimeLimitsV1,
} from "../src/index.js";

describe("Homebrew containment runtime generated limits", () => {
  for (const [sourceFilename, generated] of [
    ["homebrew-containment-runtime-limits.v1.json", homebrewContainmentRuntimeLimitsV1],
    ["companion-app-runtime-limits.v1.json", companionAppRuntimeLimitsV1],
    ["device-enrollment-runtime-limits.v1.json", deviceEnrollmentRuntimeLimitsV1],
    ["outbox-runtime-limits.v1.json", outboxRuntimeLimitsV1],
    ["daemon-runtime-limits.v1.json", daemonRuntimeLimitsV1],
    ["destructive-os-fact-limits.v1.json", destructiveOSFactLimitsV1],
    ["operation-campaign-limits.v1.json", operationCampaignLimitsV1],
  ] as const) {
    it(`matches the authoritative ${sourceFilename}`, () => {
      const source = JSON.parse(
        readFileSync(new URL(`../../schema/${sourceFilename}`, import.meta.url), "utf8"),
      ) as unknown;
      expect(generated).toEqual(source);
    });
  }

  it("uses the scheduled reconciliation cadence for companion status refreshes", () => {
    expect(companionAppRuntimeLimitsV1.statusRefreshIntervalSeconds).toBe(
      homebrewContainmentRuntimeLimitsV1.scheduledReconciliationCadenceSeconds,
    );
  });
});
