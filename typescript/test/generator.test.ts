import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";

describe("deterministic TypeScript generation", () => {
  it("matches the checked-in generated source", () => {
    expect(() =>
      execFileSync(process.execPath, ["--import", "tsx", "scripts/generate.mts", "--check"], {
        cwd: new URL("..", import.meta.url),
        stdio: "pipe",
      }),
    ).not.toThrow();
  });

  it("exports the independent v1 schema identities and limits", async () => {
    const generated = await import("../src/generated.js");
    expect(generated.homebrewInventoryProtocolSchemaIds).toEqual({
      content: "urn:brewmdm:protocol:homebrew-inventory-content:v1",
      metadata: "urn:brewmdm:protocol:homebrew-inventory-metadata:v1",
      snapshot: "urn:brewmdm:protocol:homebrew-inventory-snapshot:v1",
    });
    expect(generated.homebrewInventoryProtocolLimits).toEqual({
      formatVersion: 1,
      stringUtf8Bytes: 8_192,
      packageRecords: 20_000,
      installedVersionsPerFormula: 128,
      installedVersionRecords: 20_000,
      canonicalContentBytes: 33_554_432,
      ingressBytes: { content: 33_554_432, metadata: 65_536, snapshot: 35_651_584 },
      nestingDepth: 8,
      aggregateJsonNodes: 1_000_000,
    });
    expect(generated.homebrewInventoryProtocolErrorCodes).toEqual([
      "invalid-json",
      "duplicate-key",
      "limit-exceeded",
      "invalid-content",
      "digest-mismatch",
    ]);
  });

  it("packages byte-identical vector copies behind explicit package exports", () => {
    const packageRoot = new URL("..", import.meta.url);
    const repositoryRoot = new URL("../", packageRoot);
    for (const [source, packaged] of [
      ["vectors/valid/homebrew-inventory-v1.json", "vectors/homebrew-inventory-v1.json"],
      ["vectors/valid/device-authentication-v1.json", "vectors/device-authentication-v1.json"],
      ["vectors/invalid/manifest.json", "vectors/invalid-manifest.json"],
      [
        "vectors/invalid/device-authentication-v1.json",
        "vectors/device-authentication-invalid-v1.json",
      ],
      ["vectors/invalid/device-auth-duplicate-key.raw", "vectors/device-auth-duplicate-key.raw"],
      [
        "vectors/invalid/device-enrollment-unpaired-surrogate.raw",
        "vectors/device-enrollment-unpaired-surrogate.raw",
      ],
      ["vectors/valid/device-lifecycle-v1.json", "vectors/device-lifecycle-v1.json"],
      ["vectors/invalid/device-lifecycle-v1.json", "vectors/device-lifecycle-invalid-v1.json"],
      [
        "vectors/invalid/device-lifecycle-duplicate-key.raw",
        "vectors/device-lifecycle-duplicate-key.raw",
      ],
      [
        "vectors/invalid/device-lifecycle-unpaired-surrogate.raw",
        "vectors/device-lifecycle-unpaired-surrogate.raw",
      ],
      ["vectors/valid/effective-policy-v1.json", "vectors/effective-policy-v1.json"],
      ["vectors/invalid/effective-policy-v1.json", "vectors/effective-policy-invalid-v1.json"],
      ["vectors/invalid/duplicate-content-key.raw", "vectors/duplicate-content-key.raw"],
      ["vectors/invalid/unpaired-surrogate.raw", "vectors/unpaired-surrogate.raw"],
    ] as const) {
      expect(readFileSync(new URL(packaged, packageRoot))).toEqual(
        readFileSync(new URL(source, repositoryRoot)),
      );
    }
    const manifest = JSON.parse(readFileSync(new URL("package.json", packageRoot), "utf8")) as {
      exports: Record<string, unknown>;
    };
    expect(Object.keys(manifest.exports).filter((name) => name.startsWith("./vectors/"))).toEqual([
      "./vectors/homebrew-inventory-v1.json",
      "./vectors/device-authentication-v1.json",
      "./vectors/invalid-manifest.json",
      "./vectors/device-authentication-invalid-v1.json",
      "./vectors/device-auth-duplicate-key.raw",
      "./vectors/device-enrollment-unpaired-surrogate.raw",
      "./vectors/device-lifecycle-v1.json",
      "./vectors/device-lifecycle-invalid-v1.json",
      "./vectors/device-lifecycle-duplicate-key.raw",
      "./vectors/device-lifecycle-unpaired-surrogate.raw",
      "./vectors/effective-policy-v1.json",
      "./vectors/effective-policy-invalid-v1.json",
      "./vectors/duplicate-content-key.raw",
      "./vectors/unpaired-surrogate.raw",
    ]);
  });
});
