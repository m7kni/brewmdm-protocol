import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  computeAssignmentDigestV1,
  decodeHomebrewMirrorAssignmentReceiptV1,
  decodeHomebrewMirrorAssignmentV1,
  decodeHomebrewMirrorEffectiveReportV1,
  encodeHomebrewMirrorAssignmentReceiptV1,
  encodeHomebrewMirrorAssignmentV1,
  encodeHomebrewMirrorEffectiveReportV1,
  type HomebrewMirrorAssignmentReceiptV1,
  type HomebrewMirrorAssignmentV1,
  type HomebrewMirrorEffectiveReportV1,
  homebrewMirrorAssignmentLimitsV1,
  matchesHomebrewMirrorAssignmentIdentityV1,
  verifyAssignmentDigestV1,
} from "../src/index.js";
import { decodeStrictProtocolJSONObject } from "../src/device-authentication-v2.js";
import * as packageExports from "../src/index.js";

type LifecycleVector = {
  readonly assignmentBodyUTF8: string;
  readonly assignmentDigest: string;
  readonly assignment: HomebrewMirrorAssignmentV1;
  readonly receipt: HomebrewMirrorAssignmentReceiptV1;
  readonly selectedReport: HomebrewMirrorEffectiveReportV1;
  readonly clearedReport: HomebrewMirrorEffectiveReportV1;
  readonly rollbackAssignmentBodyUTF8: string;
  readonly rollbackAssignment: HomebrewMirrorAssignmentV1;
  readonly rollbackAssignmentDigest: string;
  readonly legalEventOrders: readonly (readonly string[])[];
};

type InvalidVector = {
  readonly assignmentRequiredMembers: readonly string[];
  readonly receiptRequiredMembers: readonly string[];
  readonly reportRequiredMembers: readonly string[];
  readonly cases: readonly {
    readonly id: string;
    readonly record: "assignment" | "receipt" | "report";
    readonly mutation: Readonly<Record<string, unknown>>;
  }[];
};

const readJSON = <T>(path: string): T =>
  JSON.parse(readFileSync(new URL(`../../vectors/${path}`, import.meta.url), "utf8")) as T;
const readRaw = (path: string): Uint8Array =>
  readFileSync(new URL(`../../vectors/${path}`, import.meta.url));

const valid = readJSON<LifecycleVector>("valid/homebrew-mirror-assignment-lifecycle-v1.json");
const invalid = readJSON<InvalidVector>("invalid/homebrew-mirror-assignment-lifecycle-v1.json");

function recordValue(
  record: "assignment" | "receipt" | "report",
):
  | HomebrewMirrorAssignmentV1
  | HomebrewMirrorAssignmentReceiptV1
  | HomebrewMirrorEffectiveReportV1 {
  if (record === "assignment") return valid.assignment;
  if (record === "receipt") return valid.receipt;
  return valid.selectedReport;
}

function decodeRecord(
  record: "assignment" | "receipt" | "report",
  bytes: Uint8Array,
):
  | HomebrewMirrorAssignmentV1
  | HomebrewMirrorAssignmentReceiptV1
  | HomebrewMirrorEffectiveReportV1 {
  if (record === "assignment") return decodeHomebrewMirrorAssignmentV1(bytes);
  if (record === "receipt") return decodeHomebrewMirrorAssignmentReceiptV1(bytes);
  return decodeHomebrewMirrorEffectiveReportV1(bytes);
}

function mutated<T>(value: T, mutation: Readonly<Record<string, unknown>>): T {
  const candidate = structuredClone(value) as Record<string, unknown>;
  for (const [path, replacement] of Object.entries(mutation)) {
    const [outer, inner] = path.split(".");
    if (outer === undefined || outer === "") throw new Error(`mutation path is empty: ${path}`);
    if (inner === undefined) {
      candidate[outer] = replacement;
    } else {
      const nested = candidate[outer];
      if (typeof nested !== "object" || nested === null || Array.isArray(nested)) {
        throw new Error(`mutation path is not an object: ${path}`);
      }
      (nested as Record<string, unknown>)[inner] = replacement;
    }
  }
  return candidate as T;
}

describe("homebrew mirror assignment lifecycle v1", () => {
  it("round-trips all assignment, receipt, and effective-report records", () => {
    expect(encodeHomebrewMirrorAssignmentV1(valid.assignment)).toEqual(
      new TextEncoder().encode(valid.assignmentBodyUTF8),
    );
    expect(
      decodeHomebrewMirrorAssignmentV1(encodeHomebrewMirrorAssignmentV1(valid.assignment)),
    ).toEqual(valid.assignment);
    expect(
      decodeHomebrewMirrorAssignmentV1(encodeHomebrewMirrorAssignmentV1(valid.rollbackAssignment)),
    ).toEqual(valid.rollbackAssignment);
    expect(
      decodeHomebrewMirrorAssignmentReceiptV1(
        encodeHomebrewMirrorAssignmentReceiptV1(valid.receipt),
      ),
    ).toEqual(valid.receipt);
    expect(
      decodeHomebrewMirrorEffectiveReportV1(
        encodeHomebrewMirrorEffectiveReportV1(valid.selectedReport),
      ),
    ).toEqual(valid.selectedReport);
    expect(
      decodeHomebrewMirrorEffectiveReportV1(
        encodeHomebrewMirrorEffectiveReportV1(valid.clearedReport),
      ),
    ).toEqual(valid.clearedReport);
  });

  it("hashes the published assignment body bytes exactly", () => {
    const raw = new TextEncoder().encode(valid.assignmentBodyUTF8);
    expect(computeAssignmentDigestV1(raw)).toBe(valid.assignmentDigest);
    expect(verifyAssignmentDigestV1(raw, valid.assignmentDigest)).toBe(true);

    const rawWithWhitespace = new TextEncoder().encode(`${valid.assignmentBodyUTF8}\n`);
    expect(decodeHomebrewMirrorAssignmentV1(rawWithWhitespace)).toEqual(valid.assignment);
    expect(computeAssignmentDigestV1(rawWithWhitespace)).not.toBe(
      computeAssignmentDigestV1(encodeHomebrewMirrorAssignmentV1(valid.assignment)),
    );
    expect(
      computeAssignmentDigestV1(new TextEncoder().encode(valid.rollbackAssignmentBodyUTF8)),
    ).toBe(valid.rollbackAssignmentDigest);
    expect(verifyAssignmentDigestV1(rawWithWhitespace, valid.assignmentDigest)).toBe(false);
  });

  it("compares the complete identity tuple, including endpoint and raw-body digest", () => {
    expect(
      matchesHomebrewMirrorAssignmentIdentityV1(
        valid.assignment,
        valid.assignmentDigest,
        valid.receipt,
        valid.receipt.deviceId,
      ),
    ).toBe(true);
    expect(
      matchesHomebrewMirrorAssignmentIdentityV1(
        valid.assignment,
        valid.assignmentDigest,
        valid.receipt,
        valid.receipt.deviceId,
      ),
    ).toBe(true);
    expect(
      matchesHomebrewMirrorAssignmentIdentityV1(
        valid.assignment,
        valid.assignmentDigest,
        valid.selectedReport,
        valid.selectedReport.deviceId,
      ),
    ).toBe(true);

    for (const item of invalid.cases.filter(({ id }) => id.includes("-mismatch"))) {
      const value = mutated(recordValue(item.record), item.mutation);
      const decoded = decodeRecord(item.record, new TextEncoder().encode(JSON.stringify(value)));
      if (item.record === "receipt") {
        expect(
          matchesHomebrewMirrorAssignmentIdentityV1(
            valid.assignment,
            valid.assignmentDigest,
            decoded as HomebrewMirrorAssignmentReceiptV1,
            valid.receipt.deviceId,
          ),
          item.id,
        ).toBe(false);
      } else {
        expect(
          matchesHomebrewMirrorAssignmentIdentityV1(
            valid.assignment,
            valid.assignmentDigest,
            decoded as HomebrewMirrorEffectiveReportV1,
            valid.selectedReport.deviceId,
          ),
          item.id,
        ).toBe(false);
      }
    }

    const alteredDigest = "A".repeat(43);
    expect(
      matchesHomebrewMirrorAssignmentIdentityV1(
        valid.assignment,
        valid.assignmentDigest,
        { ...valid.receipt, assignmentDigest: alteredDigest },
        valid.receipt.deviceId,
      ),
    ).toBe(false);
  });

  it("rejects cross-device evidence through every public matcher", () => {
    const receipt = {
      ...valid.receipt,
      deviceId: "11112233-4455-6778-899a-bbccddeeff00",
    };
    const report = {
      ...valid.selectedReport,
      deviceId: receipt.deviceId,
    };

    expect(
      matchesHomebrewMirrorAssignmentIdentityV1(
        valid.assignment,
        valid.assignmentDigest,
        receipt,
        valid.receipt.deviceId,
      ),
    ).toBe(false);
    expect(
      matchesHomebrewMirrorAssignmentIdentityV1(
        valid.assignment,
        valid.assignmentDigest,
        report,
        valid.selectedReport.deviceId,
      ),
    ).toBe(false);
  });

  it("does not export endpoint-agnostic partial identity helpers", () => {
    expect(packageExports).not.toHaveProperty("homebrewMirrorAssignmentIdentityV1");
    expect(packageExports).not.toHaveProperty("sameHomebrewMirrorAssignmentIdentityV1");
  });

  it("rejects every shared invalid record and raw duplicate/integer vector", () => {
    const requiredMembers = {
      assignment: invalid.assignmentRequiredMembers,
      receipt: invalid.receiptRequiredMembers,
      report: invalid.reportRequiredMembers,
    } as const;
    for (const record of ["assignment", "receipt", "report"] as const) {
      for (const member of requiredMembers[record]) {
        const value = { ...recordValue(record) } as Record<string, unknown>;
        delete value[member];
        expect(
          () => decodeRecord(record, new TextEncoder().encode(JSON.stringify(value))),
          `missing ${record}.${member}`,
        ).toThrow();
      }
    }

    for (const item of invalid.cases) {
      if (item.id.includes("-mismatch")) continue;
      const value = mutated(recordValue(item.record), item.mutation);
      expect(
        () => decodeRecord(item.record, new TextEncoder().encode(JSON.stringify(value))),
        item.id,
      ).toThrow();
    }

    for (const name of [
      "homebrew-mirror-assignment-duplicate-key.raw",
      "homebrew-mirror-assignment-nested-duplicate-key.raw",
      "homebrew-mirror-assignment-fractional-revision.raw",
      "homebrew-mirror-assignment-exponent-revision.raw",
      "homebrew-mirror-assignment-signed-revision.raw",
    ]) {
      expect(() => decodeHomebrewMirrorAssignmentV1(readRaw(`invalid/${name}`)), name).toThrow();
    }
  });

  it("applies generated ingress, nesting, and aggregate-node limits", () => {
    expect(homebrewMirrorAssignmentLimitsV1.assignmentIngressBytes).toBe(65536);
    expect(homebrewMirrorAssignmentLimitsV1.reportIngressBytes).toBe(4096);
    expect(homebrewMirrorAssignmentLimitsV1.nestingDepth).toBe(13);
    expect(homebrewMirrorAssignmentLimitsV1.assignmentAggregateJsonNodes).toBe(8202);
    expect(homebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes).toBe(16);

    const padded = (bytes: Uint8Array, length: number): Uint8Array => {
      const result = new Uint8Array(length);
      result.fill(0x20);
      result.set(bytes);
      return result;
    };
    const assignmentBody = new TextEncoder().encode(valid.assignmentBodyUTF8);
    const assignmentAtLimit = padded(
      assignmentBody,
      homebrewMirrorAssignmentLimitsV1.assignmentIngressBytes,
    );
    const assignmentOverLimit = padded(
      assignmentBody,
      homebrewMirrorAssignmentLimitsV1.assignmentIngressBytes + 1,
    );
    expect(() => decodeHomebrewMirrorAssignmentV1(assignmentAtLimit)).not.toThrow();
    expect(() => decodeHomebrewMirrorAssignmentV1(assignmentOverLimit)).toThrow(
      "invalid-transport",
    );
    expect(() => computeAssignmentDigestV1(assignmentOverLimit)).toThrow("invalid-transport");
    expect(
      verifyAssignmentDigestV1(
        new Uint8Array(homebrewMirrorAssignmentLimitsV1.assignmentIngressBytes + 1),
        valid.assignmentDigest,
      ),
    ).toBe(false);
    const receiptBody = new TextEncoder().encode(JSON.stringify(valid.receipt));
    expect(() =>
      decodeHomebrewMirrorAssignmentReceiptV1(
        padded(receiptBody, homebrewMirrorAssignmentLimitsV1.reportIngressBytes),
      ),
    ).not.toThrow();
    expect(() =>
      decodeHomebrewMirrorAssignmentReceiptV1(
        padded(receiptBody, homebrewMirrorAssignmentLimitsV1.reportIngressBytes + 1),
      ),
    ).toThrow("invalid-transport");

    const deep = new TextEncoder().encode(
      `{"value":${"[".repeat(homebrewMirrorAssignmentLimitsV1.nestingDepth)}null${"]".repeat(homebrewMirrorAssignmentLimitsV1.nestingDepth)}}`,
    );
    expect(() =>
      decodeStrictProtocolJSONObject(
        deep,
        deep.byteLength,
        homebrewMirrorAssignmentLimitsV1.nestingDepth,
        homebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes,
      ),
    ).toThrow("limit-exceeded");
    expect(() =>
      decodeStrictProtocolJSONObject(
        deep,
        deep.byteLength,
        homebrewMirrorAssignmentLimitsV1.nestingDepth + 1,
        homebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes,
      ),
    ).not.toThrow();

    const reportNodes = new TextEncoder().encode(
      JSON.stringify({
        value: Array.from(
          { length: homebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes - 1 },
          () => null,
        ),
      }),
    );
    expect(() =>
      decodeStrictProtocolJSONObject(
        reportNodes,
        reportNodes.byteLength,
        homebrewMirrorAssignmentLimitsV1.nestingDepth,
        homebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes,
      ),
    ).toThrow("limit-exceeded");
    expect(() =>
      decodeStrictProtocolJSONObject(
        reportNodes,
        reportNodes.byteLength,
        homebrewMirrorAssignmentLimitsV1.nestingDepth,
        homebrewMirrorAssignmentLimitsV1.reportAggregateJsonNodes + 1,
      ),
    ).not.toThrow();
  });
});
