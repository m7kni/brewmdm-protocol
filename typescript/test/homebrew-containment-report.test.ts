import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  buildHomebrewContainmentReportBytesV1,
  canonicalizeHomebrewContainmentChangesV1,
  decodeHomebrewContainmentReportV1,
  encodeHomebrewContainmentReportDigestV1,
  hashHomebrewContainmentReportV1,
  verifyHomebrewContainmentReportV1,
  type HomebrewContainmentReportV1,
} from "../src/homebrew-containment-report.js";
import { homebrewContainmentReportLimitsV1 } from "../src/homebrew-containment-report-generated.js";

const digest = encodeHomebrewContainmentReportDigestV1(
  new Uint8Array(homebrewContainmentReportLimitsV1.digestBytes),
);
const report: HomebrewContainmentReportV1 = {
  schemaId: "urn:brewmdm:protocol:homebrew-containment-report:v1",
  protocolVersion: 1,
  executionId: "11111111-1111-4111-8111-111111111111",
  operation: "install",
  target: { kind: "formula", identity: "homebrew/core/curl" },
  effectiveRevision: 0,
  authenticatedEnvelopeDigest: digest,
  planDigest: digest,
  preStateDigest: digest,
  postStateDigest: null,
  outcome: "containment-breach",
  unexpectedChanges: [
    {
      reference: { kind: "cask", identity: "homebrew/cask/firefox" },
      change: "added",
      admission: "admitted",
    },
    {
      reference: { kind: "formula", identity: "homebrew/core/curl" },
      change: "changed",
      admission: "denied",
    },
  ],
};

describe("Homebrew containment report v1", () => {
  it("accepts only the tap-add and tap target pair", () => {
    const tapReport = {
      ...report,
      operation: "tap-add" as const,
      target: { kind: "tap" as const, identity: "brewmdm/tools" },
    };
    expect(() => buildHomebrewContainmentReportBytesV1(tapReport)).not.toThrow();
    expect(() =>
      buildHomebrewContainmentReportBytesV1({ ...tapReport, operation: "install" }),
    ).toThrow();
    expect(() =>
      buildHomebrewContainmentReportBytesV1({
        ...tapReport,
        target: { kind: "formula", identity: "homebrew/core/example" },
      }),
    ).toThrow();
  });

  it("matches the shared byte and digest vector", async () => {
    const vector = JSON.parse(
      await readFile(
        new URL("../../vectors/valid/homebrew-containment-report-v1.json", import.meta.url),
        "utf8",
      ),
    ) as { report: HomebrewContainmentReportV1; framedHex: string; sha256Hex: string };
    expect(Buffer.from(buildHomebrewContainmentReportBytesV1(vector.report)).toString("hex")).toBe(
      vector.framedHex,
    );
    expect(Buffer.from(await hashHomebrewContainmentReportV1(vector.report)).toString("hex")).toBe(
      vector.sha256Hex,
    );
  });

  it("canonicalizes changes and binds every report field into the digest", async () => {
    expect(
      canonicalizeHomebrewContainmentChangesV1([...report.unexpectedChanges].reverse()),
    ).toEqual(report.unexpectedChanges);
    const bytes = buildHomebrewContainmentReportBytesV1(report);
    const hash = await hashHomebrewContainmentReportV1(report);
    expect(bytes).not.toHaveLength(0);
    expect(
      await verifyHomebrewContainmentReportV1(
        report,
        encodeHomebrewContainmentReportDigestV1(hash),
      ),
    ).toBe(true);
    expect(
      Buffer.from(
        await hashHomebrewContainmentReportV1({
          ...report,
          planDigest: encodeHomebrewContainmentReportDigestV1(
            new Uint8Array(homebrewContainmentReportLimitsV1.digestBytes).fill(1),
          ),
        }),
      ),
    ).not.toEqual(Buffer.from(hash));
  });

  it("rejects noncanonical and duplicate changes", () => {
    expect(() =>
      buildHomebrewContainmentReportBytesV1({
        ...report,
        unexpectedChanges: [...report.unexpectedChanges].reverse(),
      }),
    ).toThrow();
    expect(() =>
      canonicalizeHomebrewContainmentChangesV1([
        report.unexpectedChanges[0]!,
        { ...report.unexpectedChanges[0]!, change: "removed" },
      ]),
    ).toThrow();
  });

  it("rejects incoherent outcome evidence", () => {
    for (const candidate of [
      { ...report, outcome: "executed-contained" as const },
      {
        ...report,
        outcome: "containment-breach" as const,
        unexpectedChanges: report.unexpectedChanges.map((change) => ({
          ...change,
          admission: "admitted" as const,
        })),
      },
      { ...report, outcome: "containment-unknown" as const },
    ]) {
      expect(() => buildHomebrewContainmentReportBytesV1(candidate)).toThrow();
    }
  });

  it("strictly decodes exactly the closed transport shape", () => {
    const transport = JSON.stringify(report);
    expect(decodeHomebrewContainmentReportV1(Buffer.from(transport))).toEqual(report);
    for (const candidate of [
      transport.replace('"schemaId"', '"extra":true,"schemaId"'),
      transport.replace('"schemaId"', '"schemaId":"x","schemaId"'),
      transport.replace('"postStateDigest":null', '"postStateDigest":{}'),
      transport.replace('"executionId"', '"missingExecutionId"'),
      transport.replace('"kind":"formula"', '"kind":null'),
    ]) {
      expect(() => decodeHomebrewContainmentReportV1(Buffer.from(candidate))).toThrow();
    }
  });
});
