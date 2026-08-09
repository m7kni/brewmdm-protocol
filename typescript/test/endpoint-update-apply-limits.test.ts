import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { endpointUpdateApplyLimitsV1 } from "../src/index.js";

describe("Endpoint update apply generated limits", () => {
  it("matches the authoritative local endpoint apply runtime policy", () => {
    const source = JSON.parse(
      readFileSync(
        new URL("../../schema/endpoint-update-apply-limits.v1.json", import.meta.url),
        "utf8",
      ),
    ) as unknown;

    expect(source).toEqual({
      formatVersion: 1,
      applyIntervalSeconds: 300,
      maximumApplyAttemptsPerManifest: 3,
    });
    expect(endpointUpdateApplyLimitsV1).toEqual(source);
  });
});
