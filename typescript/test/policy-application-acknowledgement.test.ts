import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  decodePolicyApplicationAcknowledgementV1,
  encodePolicyApplicationAcknowledgementV1,
  policyApplicationAcknowledgementLimitsV1,
} from "../src/policy-application-acknowledgement.js";
const read = (name: string) =>
  JSON.parse(readFileSync(resolve(process.cwd(), "..", "vectors", name), "utf8"));
const valid = [
  read("valid/policy-application-acknowledgement-v1.json"),
  read("valid/policy-application-acknowledgement-refused-v1.json"),
  read("valid/policy-application-acknowledgement-failed-v1.json"),
];
const invalid = read("invalid/policy-application-acknowledgement-v1.json");
const raw = (name: string) =>
  readFileSync(resolve(process.cwd(), "..", "vectors", "invalid", name));
describe("policy application acknowledgement v1", () => {
  it("round trips each terminal outcome", () => {
    for (const item of valid)
      expect(
        decodePolicyApplicationAcknowledgementV1(encodePolicyApplicationAcknowledgementV1(item)),
      ).toEqual(item);
  });
  it("rejects conditional, closed, malformed, duplicate, and byte-boundary values", () => {
    for (const item of invalid.cases)
      expect(() =>
        decodePolicyApplicationAcknowledgementV1(Buffer.from(JSON.stringify(item.value))),
      ).toThrow();
    expect(() =>
      decodePolicyApplicationAcknowledgementV1(
        Buffer.from(JSON.stringify({ ...valid[0], reason: "x" })),
      ),
    ).toThrow();
    expect(() =>
      decodePolicyApplicationAcknowledgementV1(
        Buffer.from(
          JSON.stringify({
            ...valid[1],
            reason: "é".repeat(
              Math.floor(policyApplicationAcknowledgementLimitsV1.reasonUTF8Bytes / 2) + 1,
            ),
          }),
        ),
      ),
    ).toThrow();
    const duplicateRaw = JSON.stringify(valid[0]).replace(
      '"outcome":"applied"',
      '"outcome":"applied","outcome":"failed"',
    );
    expect(() => decodePolicyApplicationAcknowledgementV1(Buffer.from(duplicateRaw))).toThrow();
    expect(() =>
      decodePolicyApplicationAcknowledgementV1(
        Buffer.from(JSON.stringify({ ...valid[0], occurredAt: "not-a-time" })),
      ),
    ).toThrow();
    expect(() =>
      decodePolicyApplicationAcknowledgementV1(
        Buffer.from(JSON.stringify({ ...valid[0], occurredAt: "2026-02-30T10:15:30Z" })),
      ),
    ).toThrow();
    expect(() =>
      decodePolicyApplicationAcknowledgementV1(
        Buffer.from(JSON.stringify({ ...valid[0], occurredAt: "2026-08-12T10:15:30,123Z" })),
      ),
    ).toThrow();
    for (const name of [
      "policy-application-acknowledgement-fractional-integer.raw",
      "policy-application-acknowledgement-exponent-integer.raw",
    ])
      expect(() => decodePolicyApplicationAcknowledgementV1(raw(name))).toThrow();
  });
});
