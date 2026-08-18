import { describe, expect, it } from "vitest";
import {
  canonicalizeHomebrewInventoryContentV1,
  HomebrewInventoryProtocolError,
  homebrewInventoryProtocolLimits,
  parseHomebrewInventoryContentV1,
} from "../src/index.js";

function minimalContent() {
  return {
    hashRevision: "brewmdm.homebrew-inventory-content/v1.2",
    sourceFormat: "homebrew-info-json-v2",
    formulae: [],
    casks: [],
  };
}

function expectLimit(
  action: () => unknown,
  category: string,
  limit: string,
  path: readonly (string | number)[] = [],
) {
  try {
    action();
    throw new Error("Expected protocol error");
  } catch (error) {
    expect(error).toBeInstanceOf(HomebrewInventoryProtocolError);
    expect(error).toMatchObject({ category, limit, path });
  }
}

function required<T>(value: T | undefined): T {
  if (value === undefined) throw new Error("Invalid test fixture");
  return value;
}

describe("language-neutral semantic and canonical limits", () => {
  it("rejects package count before touching an oversized array element", () => {
    const casks = new Array(homebrewInventoryProtocolLimits.packageRecords + 1);
    Object.defineProperty(casks, 0, {
      get() {
        throw new Error("must-not-read-package-zero");
      },
    });
    expectLimit(
      () => parseHomebrewInventoryContentV1({ ...minimalContent(), casks }),
      "limit-exceeded",
      "packageRecords",
    );
  });

  it("rejects per-formula and aggregate installed-version counts during preflight", () => {
    const installed = Array.from({ length: 129 }, () => ({}));
    expectLimit(
      () =>
        parseHomebrewInventoryContentV1({
          ...minimalContent(),
          formulae: [{ installed }],
        }),
      "limit-exceeded",
      "installedVersionsPerFormula",
      ["formulae", 0, "installed"],
    );

    const formulae = Array.from({ length: 157 }, (_, index) => ({
      installed: new Array(index === 156 ? 33 : 128),
    }));
    expectLimit(
      () => parseHomebrewInventoryContentV1({ ...minimalContent(), formulae }),
      "limit-exceeded",
      "installedVersionRecords",
      ["formulae", 156, "installed"],
    );
  });

  it("measures scalar strings in UTF-8 bytes", () => {
    const cask = {
      identity: { kind: "cask", tap: null, token: "é".repeat(4_096) },
      installedVersion: "1",
      pinned: false,
      pinnedVersion: null,
      autoUpdates: false,
      outdated: false,
    };
    expect(
      parseHomebrewInventoryContentV1({ ...minimalContent(), casks: [cask] }).casks,
    ).toHaveLength(1);
    cask.identity.token += "x";
    expectLimit(
      () => parseHomebrewInventoryContentV1({ ...minimalContent(), casks: [cask] }),
      "limit-exceeded",
      "stringUtf8Bytes",
      ["casks", 0, "identity", "token"],
    );
  });

  it("accepts exactly 32 MiB of canonical output and rejects the next byte", () => {
    const encoder = new TextEncoder();
    const recordCount = 33 * 128;
    const build = (fillerLength: number, extraBytes: number) => ({
      ...minimalContent(),
      formulae: Array.from({ length: 33 }, (_, formulaIndex) => ({
        identity: {
          kind: "formula",
          tap: null,
          token: `formula-${formulaIndex.toString().padStart(2, "0")}`,
        },
        installed: Array.from({ length: 128 }, (_, versionIndex) => {
          const flatIndex = formulaIndex * 128 + versionIndex;
          return {
            version: `${versionIndex.toString().padStart(3, "0")}-${"v".repeat(
              fillerLength + (flatIndex < extraBytes ? 1 : 0),
            )}`,
            installedOnRequest: false,
          };
        }),
        linkedVersion: null,
        kegOnly: false,
        license: null,
        licenseTruncated: false,
        pinned: false,
        outdated: false,
      })),
    });
    const baseBytes = encoder.encode(JSON.stringify(build(0, 0))).length;
    const remaining = homebrewInventoryProtocolLimits.canonicalContentBytes - baseBytes;
    const fillerLength = Math.floor(remaining / recordCount);
    const extraBytes = remaining % recordCount;
    const atLimit = build(fillerLength, extraBytes);

    expect(encoder.encode(canonicalizeHomebrewInventoryContentV1(atLimit))).toHaveLength(
      homebrewInventoryProtocolLimits.canonicalContentBytes,
    );
    required(required(atLimit.formulae[32]).installed[127]).version += "v";
    expectLimit(
      () => canonicalizeHomebrewInventoryContentV1(atLimit),
      "limit-exceeded",
      "canonicalContentBytes",
    );
  });
});
