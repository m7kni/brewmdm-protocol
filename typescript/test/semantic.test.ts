import { describe, expect, it } from "vitest";
import {
  canonicalizeHomebrewInventoryContentV1,
  HomebrewInventoryProtocolError,
  parseHomebrewInventoryContentV1,
} from "../src/index.js";

function content() {
  return {
    hashRevision: "brewmdm.homebrew-inventory-content/v1.2",
    sourceFormat: "homebrew-info-json-v2",
    formulae: [
      {
        identity: { kind: "formula", tap: null, token: "alpha" },
        installed: [
          { version: "1", installedOnRequest: true },
          { version: "2", installedOnRequest: false },
        ],
        linkedVersion: "2",
        kegOnly: false,
        license: "MIT",
        licenseTruncated: false,
        pinned: false,
        outdated: false,
      },
      {
        identity: { kind: "formula", tap: "homebrew/core", token: "alpha" },
        installed: [{ version: "1", installedOnRequest: true }],
        linkedVersion: null,
        kegOnly: false,
        license: null,
        licenseTruncated: false,
        pinned: true,
        outdated: true,
      },
    ],
    casks: [
      {
        identity: { kind: "cask", tap: null, token: "alpha" },
        installedVersion: "1",
        pinned: false,
        pinnedVersion: null,
        autoUpdates: null,
        outdated: false,
      },
    ],
  };
}

function expectError(action: () => unknown, category: string, path: readonly (string | number)[]) {
  try {
    action();
    throw new Error("Expected protocol error");
  } catch (error) {
    expect(error).toBeInstanceOf(HomebrewInventoryProtocolError);
    expect(error).toMatchObject({ category, path });
  }
}

function required<T>(value: T | undefined): T {
  if (value === undefined) throw new Error("Invalid test fixture");
  return value;
}

describe("parsed-value semantic validation (not a wire-ingress API)", () => {
  it("accepts null tap before non-null tap and cross-kind token equality without sorting", () => {
    const input = content();
    expect(parseHomebrewInventoryContentV1(input)).toEqual(input);
  });

  it("rejects formula identity and installed-version order or duplicates", () => {
    const formulaOrder = content();
    formulaOrder.formulae.reverse();
    expectError(() => parseHomebrewInventoryContentV1(formulaOrder), "invalid-content", [
      "formulae",
      1,
      "identity",
    ]);

    const installedOrder = content();
    required(installedOrder.formulae[0]).installed.reverse();
    expectError(() => parseHomebrewInventoryContentV1(installedOrder), "invalid-content", [
      "formulae",
      0,
      "installed",
      1,
      "version",
    ]);
  });

  it("compares exact UTF-8 bytes and does not normalize Unicode", () => {
    const base = content();
    const input = {
      ...base,
      formulae: [
        {
          ...required(base.formulae[0]),
          identity: { kind: "formula", tap: null, token: "e\u0301" },
        },
        { ...required(base.formulae[1]), identity: { kind: "formula", tap: null, token: "é" } },
      ],
    };
    const parsed = parseHomebrewInventoryContentV1(input);
    expect(parsed.formulae.map(({ identity }) => identity.token)).toEqual(["e\u0301", "é"]);
    expect(canonicalizeHomebrewInventoryContentV1(parsed)).toContain('"token":"é"');
    expect(canonicalizeHomebrewInventoryContentV1(parsed)).toContain('"token":"é"');
  });

  it("rejects linked-version and pinned-state disagreement", () => {
    const linkedBase = content();
    const linked = {
      ...linkedBase,
      formulae: [
        { ...required(linkedBase.formulae[0]), linkedVersion: "3" },
        required(linkedBase.formulae[1]),
      ],
    };
    expectError(() => parseHomebrewInventoryContentV1(linked), "invalid-content", [
      "formulae",
      0,
      "linkedVersion",
    ]);

    const pinnedBase = content();
    const pinned = {
      ...pinnedBase,
      casks: [{ ...required(pinnedBase.casks[0]), pinnedVersion: "1" }],
    };
    expectError(() => parseHomebrewInventoryContentV1(pinned), "invalid-content", [
      "casks",
      0,
      "pinnedVersion",
    ]);
  });

  it("rejects unknown members and invalid scalar strings as schema errors", () => {
    expectError(
      () => parseHomebrewInventoryContentV1({ ...content(), extra: true }),
      "invalid-content",
      [],
    );
    const invalidTextBase = content();
    const firstFormula = required(invalidTextBase.formulae[0]);
    const invalidText = {
      ...invalidTextBase,
      formulae: [
        { ...firstFormula, identity: { ...firstFormula.identity, token: "bad\u007ftext" } },
        required(invalidTextBase.formulae[1]),
      ],
    };
    expectError(() => parseHomebrewInventoryContentV1(invalidText), "invalid-content", [
      "formulae",
      0,
      "identity",
      "token",
    ]);
  });
});
