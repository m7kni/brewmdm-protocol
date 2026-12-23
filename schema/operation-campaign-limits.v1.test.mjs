import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { test } from "node:test";
import { fileURLToPath } from "node:url";

const limitsPath = fileURLToPath(new URL("operation-campaign-limits.v1.json", import.meta.url));

test("operation campaign bounds have one closed language-neutral source", () => {
  assert.equal(existsSync(limitsPath), true, "operation campaign limits source is missing");
  const limits = JSON.parse(readFileSync(limitsPath, "utf8"));

  assert.deepEqual(Object.keys(limits), [
    "formatVersion",
    "maximumStages",
    "stagedRatioBasisPointsDenominator",
    "automaticHaltFailureRatioBasisPoints",
  ]);
  assert.deepEqual(limits, {
    formatVersion: 1,
    maximumStages: 8,
    stagedRatioBasisPointsDenominator: 10000,
    automaticHaltFailureRatioBasisPoints: 1000,
  });
  assert.ok(limits.automaticHaltFailureRatioBasisPoints < limits.stagedRatioBasisPointsDenominator);
});
