import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import invalid from "../../vectors/invalid/homebrew-mirror-configuration-v1.json" with {
  type: "json",
};
import valid from "../../vectors/valid/homebrew-mirror-configuration-v1.json" with { type: "json" };
import {
  decodeHomebrewMirrorConfigurationV1,
  encodeHomebrewMirrorConfigurationV1,
  homebrewMirrorConfigurationLimitsV1,
  isCanonicalHomebrewMirrorURLV1,
  type HomebrewMirrorConfigurationV1,
} from "../src/index.js";

const value = valid as HomebrewMirrorConfigurationV1;

describe("homebrew mirror configuration v1", () => {
  it("round-trips the closed record and preserves exact coordinate bytes", () => {
    const decoded = decodeHomebrewMirrorConfigurationV1(encodeHomebrewMirrorConfigurationV1(value));
    expect(decoded).toEqual(value);
    expect(isCanonicalHomebrewMirrorURLV1(value.apiBaseURL)).toBe(true);
    expect(isCanonicalHomebrewMirrorURLV1(value.artifactBaseURL)).toBe(true);
    expect(isCanonicalHomebrewMirrorURLV1("https://[2001:db8::1]:9443/homebrew/v2")).toBe(true);
  });

  it("encodes members in the declared field order", () => {
    const reordered = {
      sourceBuildFallback: value.sourceBuildFallback,
      publicEgress: value.publicEgress,
      publicAPIFallback: value.publicAPIFallback,
      artifactDomainNoFallback: value.artifactDomainNoFallback,
      packageKind: value.packageKind,
      artifactBaseURL: value.artifactBaseURL,
      apiBaseURL: value.apiBaseURL,
      protocolVersion: value.protocolVersion,
      schemaId: value.schemaId,
    } as HomebrewMirrorConfigurationV1;
    const encoded = new TextDecoder().decode(encodeHomebrewMirrorConfigurationV1(reordered));
    expect(Object.keys(JSON.parse(encoded))).toEqual([
      "schemaId",
      "protocolVersion",
      "apiBaseURL",
      "artifactBaseURL",
      "packageKind",
      "artifactDomainNoFallback",
      "publicAPIFallback",
      "publicEgress",
      "sourceBuildFallback",
    ]);
  });

  it("rejects every shared invalid semantic vector", () => {
    for (const item of invalid.cases) {
      const candidate = item.value
        ? item.value
        : {
            ...value,
            [item.recipe.field]:
              `${item.recipe.path}${item.recipe.repeat.repeat(item.recipe.count)}`,
          };
      expect(
        () => decodeHomebrewMirrorConfigurationV1(Buffer.from(JSON.stringify(candidate))),
        item.name,
      ).toThrow();
    }
  });

  it("rejects duplicate members before JSON decoding", () => {
    const duplicate = readFileSync(
      new URL(
        "../../vectors/invalid/homebrew-mirror-configuration-duplicate-key.raw",
        import.meta.url,
      ),
    );
    expect(() => decodeHomebrewMirrorConfigurationV1(duplicate)).toThrow();
  });

  it("enforces coordinate byte bounds and transport structure", () => {
    const oversized = {
      ...value,
      apiBaseURL: `https://mirror.internal.example/${"a".repeat(2022)}`,
    };
    expect(Buffer.byteLength(oversized.apiBaseURL)).toBeGreaterThan(
      homebrewMirrorConfigurationLimitsV1.apiBaseURLUTF8Bytes,
    );
    expect(() => encodeHomebrewMirrorConfigurationV1(oversized)).toThrow();

    const deep = `${"[".repeat(homebrewMirrorConfigurationLimitsV1.nestingDepth + 1)}null${"]".repeat(homebrewMirrorConfigurationLimitsV1.nestingDepth + 1)}`;
    expect(() => decodeHomebrewMirrorConfigurationV1(Buffer.from(deep))).toThrow();
    const nodes = JSON.stringify({
      ...value,
      apiBaseURL: Array.from(
        { length: homebrewMirrorConfigurationLimitsV1.aggregateJsonNodes },
        () => null,
      ),
    });
    expect(() => decodeHomebrewMirrorConfigurationV1(Buffer.from(nodes))).toThrow();
  });

  it("rejects URL normalization and forbidden coordinate syntax", () => {
    for (const url of [
      "https://Mirror.internal.example/homebrew/api",
      "https://mirror.internal.example/homebrew/api/",
      "https://mirror.internal.example/homebrew//api",
      "https://mirror.internal.example/homebrew/./api",
      "https://mirror.internal.example/homebrew/../api",
      "https://user:secret@mirror.internal.example/homebrew/api",
      "https://mirror.internal.example/homebrew/%61pi",
      "https://mirror.internal.example/homebrew/api?x=1",
      "https://mirror.internal.example/homebrew/api#x",
      "http://mirror.internal.example/homebrew/api",
      "https://[2001:0db8::1]/homebrew/api",
    ]) {
      expect(isCanonicalHomebrewMirrorURLV1(url), url).toBe(false);
    }
  });
});
