import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  decodeUpgradeSafetyReceiptV1,
  decodeUpgradeSafetyStatusV1,
  upgradeSafetyReceiptDigestV1,
  upgradeSafetyStatusDigestV1,
  validUpgradeSafetyStatusV1,
  validUpgradeSafetyTransitionV1,
} from "../src/upgrade-safety.js";
const vector = JSON.parse(
  readFileSync(resolve(process.cwd(), "..", "vectors/valid/upgrade-safety-v1.json"), "utf8"),
);
describe("upgrade safety v1", () => {
  it("packages the root vector byte-for-byte", () => {
    expect(readFileSync(resolve(process.cwd(), "vectors/upgrade-safety-v1.json"), "utf8")).toBe(
      readFileSync(resolve(process.cwd(), "..", "vectors/valid/upgrade-safety-v1.json"), "utf8"),
    );
  });
  it("shares exact digest vectors", () => {
    const status = decodeUpgradeSafetyStatusV1(Buffer.from(JSON.stringify(vector.status)));
    const receipt = decodeUpgradeSafetyReceiptV1(Buffer.from(JSON.stringify(vector.receipt)));
    expect(Buffer.from(upgradeSafetyStatusDigestV1(status).preimage).toString()).toBe(
      vector.statusPreimage,
    );
    expect(upgradeSafetyStatusDigestV1(status).digest).toBe(status.statusDigest);
    expect(Buffer.from(upgradeSafetyReceiptDigestV1(receipt).preimage).toString()).toBe(
      vector.receiptPreimage,
    );
    const escapingStatus = decodeUpgradeSafetyStatusV1(
      Buffer.from(JSON.stringify(vector.escapingStatus)),
    );
    expect(Buffer.from(upgradeSafetyStatusDigestV1(escapingStatus).preimage).toString()).toBe(
      vector.escapingStatusPreimage,
    );
    expect(upgradeSafetyStatusDigestV1(escapingStatus).digest).toBe(escapingStatus.statusDigest);
  });
  it("refuses digest mismatch, impossible state, duplicate members and invalid edges", () => {
    expect(() =>
      decodeUpgradeSafetyStatusV1(
        Buffer.from(
          JSON.stringify({
            ...vector.status,
            statusDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          }),
        ),
      ),
    ).toThrow();
    expect(() =>
      decodeUpgradeSafetyStatusV1(
        Buffer.from(JSON.stringify({ ...vector.status, state: "applied" })),
      ),
    ).toThrow();
    const duplicate = JSON.stringify(vector.status).replace(
      '"sequence":0',
      '"sequence":0,"sequence":0',
    );
    expect(() => decodeUpgradeSafetyStatusV1(Buffer.from(duplicate))).toThrow();
    expect(validUpgradeSafetyTransitionV1("ready", "started")).toBe(true);
    expect(validUpgradeSafetyTransitionV1("evaluating", "started")).toBe(false);
  });
  it("enforces the notification, blocker, and deadline state fields", () => {
    const candidate = structuredClone(vector.status);
    candidate.sequence = 1;
    candidate.previousStatusDigest = vector.status.statusDigest;
    candidate.state = "notification-grace";
    candidate.observedBlockingProcesses = [{ kind: "bundle-identifier", value: "com.example.app" }];
    candidate.observedBlockingProcessCount = 1;
    candidate.nextEvaluationAt = candidate.observedAt + 900;
    candidate.notificationGraceStartedAt = null;
    candidate.statusDigest = upgradeSafetyStatusDigestV1(candidate).digest;
    expect(validUpgradeSafetyStatusV1(candidate)).toBe(false);
  });
});
