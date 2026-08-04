import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  buildHomebrewDependencyPlanBytesV1,
  buildHomebrewDependencyPlanBytesV2,
  canonicalizeHomebrewPackageReferencesV1,
  hashHomebrewDependencyPlanV1,
  hashHomebrewDependencyPlanV2,
} from "../src/index.js";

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

describe("Homebrew dependency plan v2", () => {
  it("canonicalizes typed references and matches the repository vector", async () => {
    const vector = JSON.parse(
      await readFile(
        new URL("../../vectors/valid/homebrew-dependency-plan-v2.json", import.meta.url),
        "utf8",
      ),
    ) as {
      operation: "install";
      target: { kind: "formula" | "cask"; identity: string };
      references: { kind: "formula" | "cask"; identity: string }[];
      framedHex: string;
      sha256Hex: string;
    };
    const input = [...vector.references].reverse();
    expect(canonicalizeHomebrewPackageReferencesV1(input)).toEqual(vector.references);
    expect(
      Buffer.from(
        buildHomebrewDependencyPlanBytesV2(vector.operation, vector.target, vector.references),
      ).toString("hex"),
    ).toBe(vector.framedHex);
    expect(
      Buffer.from(
        await hashHomebrewDependencyPlanV2(vector.operation, vector.target, vector.references),
      ).toString("hex"),
    ).toBe(vector.sha256Hex);
  });

  it("keeps formula and cask references distinct and rejects noncanonical plans", () => {
    const formula = { kind: "formula", identity: "homebrew/core/curl" } as const;
    const cask = { kind: "cask", identity: "homebrew/core/curl" } as const;
    expect(canonicalizeHomebrewPackageReferencesV1([formula, cask])).toEqual([cask, formula]);
    for (const references of [[formula, formula], [cask], [formula, cask]] as const) {
      expect(() => buildHomebrewDependencyPlanBytesV2("install", formula, references)).toThrow();
    }
  });

  it("orders identities by UTF-8 bytes rather than locale collation", () => {
    const plus = { kind: "formula", identity: "homebrew/core/a+b" } as const;
    const dash = { kind: "formula", identity: "homebrew/core/a-b" } as const;

    expect(canonicalizeHomebrewPackageReferencesV1([dash, plus])).toEqual([plus, dash]);
  });
});
