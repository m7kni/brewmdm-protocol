import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { renderBrewConfigurationBindings } from "../scripts/generate-brew-configuration.mjs";
const root = resolve(import.meta.dirname, "../..");
const json = (path: string) =>
  JSON.parse(readFileSync(resolve(root, path), "utf8")) as Record<string, unknown>;
describe("brew configuration generator", () => {
  it("renders all three complete frozen bindings", () => {
    const out = renderBrewConfigurationBindings(
      json("schema/brew-configuration-limits.v1.json"),
      json("schema/brew-configuration.v1.schema.json"),
    );
    expect(out.typescript).toContain("HOMEBREW_DOWNLOAD_CONCURRENCY");
    expect(out.swift).toContain("BrewConfigurationV1");
    expect(out.go).toContain("BrewConfigurationSettingV1");
  });
});
