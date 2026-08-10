import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { brewConfigurationLimitsV1, decodeBrewConfigurationV1 } from "../src/brew-configuration.js";
const root = resolve(import.meta.dirname, "../..");
const read = (path: string) => new Uint8Array(readFileSync(resolve(root, path)));
describe("brew configuration v1", () => {
  it("accepts the mixed and empty vectors", () => {
    for (const name of ["brew-configuration-v1.json", "brew-configuration-empty-v1.json"])
      expect(() => decodeBrewConfigurationV1(read(`vectors/valid/${name}`))).not.toThrow();
  });
  it("refuses every configuration refusal vector", () => {
    for (const name of [
      "brew-configuration-duplicate-name-v1.json",
      "brew-configuration-bool-for-integer-v1.json",
      "brew-configuration-out-of-bound-v1.json",
      "brew-configuration-unknown-name-v1.json",
      "brew-configuration-too-many-v1.json",
    ])
      expect(() => decodeBrewConfigurationV1(read(`vectors/invalid/${name}`))).toThrow();
  });
  it("refuses duplicate keys and structural-limit violations before typed decoding", () => {
    const valid = new TextDecoder().decode(read("vectors/valid/brew-configuration-v1.json"));
    expect(() =>
      decodeBrewConfigurationV1(
        new TextEncoder().encode(valid.replace('"revision": 1', '"revision": 1,"revision": 2')),
      ),
    ).toThrow();
    const nested = `{"hashRevision":"brewmdm.brew-configuration/v1","revision":1,"issuedAt":"2026-08-10T12:00:00Z","settings":[${"[".repeat(brewConfigurationLimitsV1.nestingDepth)}null${"]".repeat(brewConfigurationLimitsV1.nestingDepth)}]}`;
    expect(() => decodeBrewConfigurationV1(new TextEncoder().encode(nested))).toThrow();
  });
});
