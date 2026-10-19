import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import type { PackageVersionComparisonV1 } from "../src/package-version-order-generated.js";
import {
  comparePackageVersionBytesV1,
  comparePackageVersionsV1,
} from "../src/package-version-order.js";

const load = (name: string) =>
  JSON.parse(
    readFileSync(new URL(`../../vectors/comparison/${name}.json`, import.meta.url), "utf8"),
  );
const registry = JSON.parse(
  readFileSync(
    new URL("../../schema/package-version-order-limits.v1.json", import.meta.url),
    "utf8",
  ),
);
interface Case extends PackageVersionComparisonV1 {
  id: string;
  kind: string;
  left: string;
  right: string;
  leftHex: string;
  rightHex: string;
  leftCodeUnits: number[];
  rightCodeUnits: number[];
}
const expected = ({ relation, reason }: PackageVersionComparisonV1) => ({ relation, reason });
const hex = (text: string) =>
  Uint8Array.from(text.match(/../g) ?? [], (part) => parseInt(part, 16));
const encode = (text: string) => new TextEncoder().encode(text);
const result = (
  relation: PackageVersionComparisonV1["relation"],
  reason: PackageVersionComparisonV1["reason"] = "",
): PackageVersionComparisonV1 => ({
  relation,
  reason,
});

describe("package version order v1", () => {
  for (const row of load("package-version-order-v1").cases as Case[]) {
    it(`string descriptor: ${row.id}`, () => {
      expect(comparePackageVersionsV1(row.kind, row.left, row.right)).toEqual(expected(row));
      expect(comparePackageVersionBytesV1(row.kind, encode(row.left), encode(row.right))).toEqual(
        expected(row),
      );
    });
  }
  for (const row of load("package-version-order-bytes-v1").cases as Case[]) {
    it(`raw descriptor: ${row.id}`, () => {
      const left = hex(row.leftHex);
      const right = hex(row.rightHex);
      const before = [left.slice(), right.slice()];
      expect(comparePackageVersionBytesV1(row.kind, left, right)).toEqual(expected(row));
      expect([left, right]).toEqual(before);
    });
  }
  for (const row of load("package-version-order-utf16-v1").cases as Case[]) {
    it(`UTF-16 descriptor: ${row.id}`, () => {
      expect(
        comparePackageVersionsV1(
          row.kind,
          String.fromCharCode(...row.leftCodeUnits),
          String.fromCharCode(...row.rightCodeUnits),
        ),
      ).toEqual(expected(row));
    });
  }

  it("enforces registry-derived byte and normalized revision boundaries at both APIs", () => {
    const bound: number = registry.comparisonTextUtf8Bytes;
    const max = BigInt(registry.maximumFormulaRevision);
    const pairs: [string, string, string, PackageVersionComparisonV1][] = [
      ["cask", "9".repeat(bound), "1", result("greater")],
      ["formula", "9".repeat(bound + 1), "1", result("incomparable", "version-too-long")],
      ["formula", `1_${max}`, "1", result("greater")],
      ["formula", `1_${max + 1n}`, "1", result("incomparable", "revision-out-of-range")],
      ["formula", `1_${"0".repeat(bound - 2 - String(max).length)}${max}`, "1", result("greater")],
      ["formula", `1_0${max + 1n}`, "1", result("incomparable", "revision-out-of-range")],
      ["formula", `1_${"0".repeat(bound - 2)}`, "1", result("equal")],
      ["cask", "é".repeat(bound / 2), "1", result("incomparable", "unsupported-syntax")],
      ["cask", `${"é".repeat(bound / 2)}1`, "1", result("incomparable", "version-too-long")],
    ];
    for (const [kind, left, right, answer] of pairs) {
      expect(comparePackageVersionsV1(kind, left, right)).toEqual(answer);
      expect(comparePackageVersionBytesV1(kind, encode(left), encode(right))).toEqual(answer);
    }
  });

  it("uses symmetric pair-wide priority, including controls beyond the byte budget", () => {
    const over = "1".repeat(registry.comparisonTextUtf8Bytes + 1);
    const out = `1_${BigInt(registry.maximumFormulaRevision) + 1n}`;
    const priority: [string, string, PackageVersionComparisonV1["reason"]][] = [
      [`${over}\u0085`, over, "invalid-text"],
      [over, "HEAD", "version-too-long"],
      ["HEAD", "é", "floating-version"],
      ["1-beta", out, "unsupported-syntax"],
    ];
    for (const [left, right, reason] of priority) {
      for (const [a, b] of [
        [left, right],
        [right, left],
      ] as const) {
        expect(comparePackageVersionsV1("formula", a, b)).toEqual(result("incomparable", reason));
        expect(comparePackageVersionBytesV1("formula", encode(a), encode(b))).toEqual(
          result("incomparable", reason),
        );
      }
    }
    expect(comparePackageVersionsV1("unknown", "\ud800", over)).toEqual(
      result("incomparable", "unknown-kind"),
    );
    expect(comparePackageVersionBytesV1("unknown", Uint8Array.of(0xff), encode(over))).toEqual(
      result("incomparable", "unknown-kind"),
    );
    expect(comparePackageVersionBytesV1("formula", encode("\ufeff1"), encode("1"))).toEqual(
      result("incomparable", "unsupported-syntax"),
    );
  });

  it("orders independent decimal coordinates and spelling variants without float or integer loss", () => {
    const coordinates = [
      [0n, 0n, 0n],
      [0n, 2n, 0n],
      [0n, 10n, 0n],
      [1n, 0n, 0n],
      [1n, 0n, 1n],
      [1n, 1n, 0n],
      [2n, 0n, 0n],
      [10n, 0n, 0n],
      [2147483648n, 0n, 0n],
      [4294967296n, 0n, 0n],
      [9007199254740992n, 0n, 0n],
      [9007199254740993n, 0n, 0n],
      [18446744073709551616n, 0n, 0n],
      [18446744073709551617n, 0n, 0n],
      [10n ** 100n, 0n, 0n],
      [10n ** 100n + 1n, 0n, 0n],
    ];
    const order = (a: bigint[], b: bigint[]) => {
      for (let i = 0; i < 3; i++) {
        const x = a[i] ?? 0n;
        const y = b[i] ?? 0n;
        if (x !== y) return x < y ? "less" : "greater";
      }
      return "equal";
    };
    const spelling = (a: bigint[], padded: boolean) => {
      const core = a.map((x) => `${padded ? "00" : ""}${x}`);
      if (padded) core.push("00", "0");
      else while (core.length > 1 && core.at(-1) === "0") core.pop();
      return core.join(".");
    };
    for (const a of coordinates) {
      for (const b of coordinates) {
        for (const kind of ["formula", "cask"]) {
          const left = spelling(a, true);
          const right = spelling(b, false);
          expect(comparePackageVersionsV1(kind, left, right)).toEqual(result(order(a, b)));
          expect(comparePackageVersionBytesV1(kind, encode(left), encode(right))).toEqual(
            result(order(a, b)),
          );
          expect(comparePackageVersionsV1(kind, right, left)).toEqual(result(order(b, a)));
        }
      }
    }
    // Consecutive triples in this independently ordered set must retain transitivity.
    for (let i = 0; i < coordinates.length - 2; i++) {
      const [a, b, c] = coordinates.slice(i, i + 3).map((x) => spelling(x, false));
      expect(comparePackageVersionsV1("formula", a ?? "", b ?? "").relation).toBe("less");
      expect(comparePackageVersionsV1("formula", b ?? "", c ?? "").relation).toBe("less");
      expect(comparePackageVersionsV1("formula", a ?? "", c ?? "").relation).toBe("less");
    }
    for (const a of [0n, 1n, 2n, 10n, BigInt(registry.maximumFormulaRevision)]) {
      for (const b of [0n, 1n, 2n, 10n, BigInt(registry.maximumFormulaRevision)]) {
        const answer = a === b ? "equal" : a < b ? "less" : "greater";
        expect(comparePackageVersionsV1("formula", `01.00_00${a}`, `1_${b}`)).toEqual(
          result(answer),
        );
      }
    }
  });
});
