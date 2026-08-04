import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import { buildHomebrewDependencyPlanBytesV1, hashHomebrewDependencyPlanV1 } from "../src/index.js";

describe("Homebrew dependency plan v1", () => {
  it("matches the repository byte and raw digest vector", async () => {
    const vector = JSON.parse(
      await readFile(
        new URL("../../vectors/valid/homebrew-dependency-plan-v1.json", import.meta.url),
        "utf8",
      ),
    ) as {
      operation: "install";
      target: string;
      identities: string[];
      framedHex: string;
      sha256Hex: string;
    };
    expect(
      Buffer.from(
        buildHomebrewDependencyPlanBytesV1(vector.operation, vector.target, vector.identities),
      ).toString("hex"),
    ).toBe(vector.framedHex);
    const digest = hashHomebrewDependencyPlanV1(vector.operation, vector.target, vector.identities);
    expect(digest).toBeInstanceOf(Promise);
    expect(Buffer.from(await digest).toString("hex")).toBe(vector.sha256Hex);
  });

  it("rejects invalid operations, identities, ordering, duplicates, and missing target", () => {
    const target = "homebrew/core/curl";
    for (const [operation, identities] of [
      ["remove", [target]],
      ["install", ["invalid"]],
      ["install", ["homebrew/core/libnghttp2", target]],
      ["install", [target, target]],
      ["install", ["homebrew/core/libnghttp2"]],
    ] as const) {
      expect(() =>
        buildHomebrewDependencyPlanBytesV1(operation as "install", target, identities),
      ).toThrow();
    }
  });
});
