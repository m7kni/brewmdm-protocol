import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  canonicalizeHomebrewInventoryContentV2,
  createHomebrewInventorySnapshotV2,
  decodeHomebrewInventorySnapshotV2,
  hashHomebrewInventoryContentV2,
  parseHomebrewInventoryContentV2,
  verifyHomebrewInventorySnapshotV2,
} from "../src/index.js";

type Golden = {
  readonly content: unknown;
  readonly canonicalContent: string;
  readonly sha256Base64url: string;
  readonly snapshot: unknown;
};

async function golden(): Promise<Golden> {
  return JSON.parse(
    await readFile(
      new URL("../../vectors/valid/homebrew-inventory-v2.json", import.meta.url),
      "utf8",
    ),
  ) as Golden;
}

describe("Homebrew inventory v2", () => {
  it("matches the repository canonical bytes, digest, creation, and strict ingress vector", async () => {
    const vector = await golden();
    const content = parseHomebrewInventoryContentV2(vector.content);

    expect(canonicalizeHomebrewInventoryContentV2(content)).toBe(vector.canonicalContent);
    await expect(hashHomebrewInventoryContentV2(content)).resolves.toBe(vector.sha256Base64url);
    await expect(verifyHomebrewInventorySnapshotV2(vector.snapshot)).resolves.toEqual(
      vector.snapshot,
    );
    await expect(
      decodeHomebrewInventorySnapshotV2(new TextEncoder().encode(JSON.stringify(vector.snapshot))),
    ).resolves.toEqual(vector.snapshot);

    const snapshot = vector.snapshot as Record<string, unknown>;
    await expect(
      createHomebrewInventorySnapshotV2(
        {
          collectedAt: snapshot.collectedAt,
          agentVersion: snapshot.agentVersion,
          endpointUpdateVariant: snapshot.endpointUpdateVariant,
          sourceVersions: snapshot.sourceVersions,
        },
        content,
      ),
    ).resolves.toEqual(vector.snapshot);

    const production = await createHomebrewInventorySnapshotV2(
      {
        collectedAt: snapshot.collectedAt,
        agentVersion: snapshot.agentVersion,
        endpointUpdateVariant: "production",
        sourceVersions: snapshot.sourceVersions,
      },
      content,
    );
    expect(production.endpointUpdateVariant).toBe("production");
    expect(production.contentHash).toBe(snapshot.contentHash);
    for (const endpointUpdateVariant of [undefined, "development"]) {
      await expect(
        verifyHomebrewInventorySnapshotV2({ ...snapshot, endpointUpdateVariant }),
      ).rejects.toMatchObject({ code: "invalid-content" });
    }
  });

  it("rejects incomplete, mismatched, unsorted, and contradictory outdated projections", async () => {
    const vector = await golden();
    const content = structuredClone(vector.content) as {
      installed: { formulae: Array<{ outdated: boolean }> };
      outdated: { formulae: Array<Record<string, unknown>> };
    };
    const record = content.outdated.formulae[0];
    expect(record).toBeDefined();

    for (const invalid of [
      { ...content, unexpected: true },
      { ...content, outdated: { ...content.outdated, formulae: [] } },
      {
        ...content,
        outdated: {
          ...content.outdated,
          formulae: [{ ...record, installedVersions: ["other"] }],
        },
      },
      {
        ...content,
        outdated: {
          ...content.outdated,
          formulae: [record, record],
        },
      },
      {
        ...content,
        installed: {
          ...content.installed,
          formulae: [{ ...content.installed.formulae[0], outdated: false }],
        },
      },
    ]) {
      expect(() => parseHomebrewInventoryContentV2(invalid)).toThrow(
        expect.objectContaining({ code: "invalid-content" }),
      );
    }
  });

  it("rejects duplicate JSON members before decode", async () => {
    const vector = await golden();
    const raw = JSON.stringify(vector.snapshot).replace(
      '"hashRevision":"brewmdm.homebrew-inventory-content/v2"',
      '"hashRevision":"brewmdm.homebrew-inventory-content/v2","hashRevision":"brewmdm.homebrew-inventory-content/v2"',
    );
    await expect(
      decodeHomebrewInventorySnapshotV2(new TextEncoder().encode(raw)),
    ).rejects.toMatchObject({ code: "duplicate-key" });
  });
});
