import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import {
  createHomebrewInventorySnapshotV1,
  decodeHomebrewInventoryMetadataV1,
  decodeHomebrewInventorySnapshotV1,
  HomebrewInventoryProtocolError,
  homebrewInventoryProtocolLimits,
  parseHomebrewInventoryMetadataV1,
  parseHomebrewInventorySnapshotV1,
  verifyHomebrewInventorySnapshotV1,
} from "../src/index.js";

const encoder = new TextEncoder();
const content = {
  hashRevision: "brewmdm.homebrew-inventory-content/v1.1",
  sourceFormat: "homebrew-info-json-v2",
  formulae: [],
  casks: [],
} as const;
const metadata = {
  collectedAt: "2026-08-02T13:37:12.045Z",
  agentVersion: "0.1.0",
  sourceVersions: { homebrewVersion: "6.0.14", workbrewVersion: null },
} as const;

async function expectError(
  action: () => unknown | Promise<unknown>,
  category: string,
  limit?: string,
) {
  try {
    await action();
    throw new Error("Expected protocol error");
  } catch (error) {
    expect(error).toBeInstanceOf(HomebrewInventoryProtocolError);
    expect(error).toMatchObject({ category, ...(limit === undefined ? {} : { limit }) });
  }
}

describe("metadata and snapshots", () => {
  it("validates strict canonical metadata", () => {
    expect(parseHomebrewInventoryMetadataV1(metadata)).toEqual(metadata);
    for (const collectedAt of [
      "2026-08-02T13:37:12Z",
      "2026-08-02T13:37:12.0450Z",
      "2026-02-29T13:37:12.045Z",
      "2026-08-02T13:37:60.045Z",
    ]) {
      expect(() => parseHomebrewInventoryMetadataV1({ ...metadata, collectedAt })).toThrow(
        HomebrewInventoryProtocolError,
      );
    }
  });

  it("decodes metadata with its independent 64 KiB ingress limit", async () => {
    const text = JSON.stringify(metadata);
    expect(decodeHomebrewInventoryMetadataV1(encoder.encode(text))).toEqual(metadata);
    expect(
      decodeHomebrewInventoryMetadataV1(
        encoder.encode(
          text + " ".repeat(homebrewInventoryProtocolLimits.ingressBytes.metadata - text.length),
        ),
      ),
    ).toEqual(metadata);
    await expectError(
      () =>
        decodeHomebrewInventoryMetadataV1(
          new Uint8Array(homebrewInventoryProtocolLimits.ingressBytes.metadata + 1),
        ),
      "limit-exceeded",
      "ingressBytes.metadata",
    );
    await expectError(
      () => parseHomebrewInventoryMetadataV1({ ...metadata, agentVersion: "é".repeat(4_097) }),
      "limit-exceeded",
      "stringUtf8Bytes",
    );
  });

  it("creates and verifies a digest-bound snapshot while excluding metadata from the digest", async () => {
    const snapshot = await createHomebrewInventorySnapshotV1(metadata, content);
    expect(parseHomebrewInventorySnapshotV1(snapshot)).toEqual(snapshot);
    const expectedCanonical =
      '{"casks":[],"formulae":[],"hashRevision":"brewmdm.homebrew-inventory-content/v1.1","sourceFormat":"homebrew-info-json-v2"}';
    expect(snapshot.contentHash).toBe(
      createHash("sha256").update(expectedCanonical, "utf8").digest("base64url"),
    );
    expect(await verifyHomebrewInventorySnapshotV1(snapshot)).toEqual(snapshot);
    expect(
      (await createHomebrewInventorySnapshotV1({ ...metadata, agentVersion: "0.2.0" }, content))
        .contentHash,
    ).toBe(snapshot.contentHash);
  });

  it("rejects digest tampering and enforces the independent snapshot ingress limit", async () => {
    const snapshot = await createHomebrewInventorySnapshotV1(metadata, content);
    await expectError(
      () => verifyHomebrewInventorySnapshotV1({ ...snapshot, contentHash: "A".repeat(43) }),
      "digest-mismatch",
    );
    await expectError(
      () =>
        decodeHomebrewInventorySnapshotV1(
          new Uint8Array(homebrewInventoryProtocolLimits.ingressBytes.snapshot + 1),
        ),
      "limit-exceeded",
      "ingressBytes.snapshot",
    );
  });

  it("decodes and verifies snapshot bytes end to end", async () => {
    const snapshot = await createHomebrewInventorySnapshotV1(metadata, content);
    await expect(
      decodeHomebrewInventorySnapshotV1(encoder.encode(JSON.stringify(snapshot))),
    ).resolves.toEqual(snapshot);
  });
});
