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

type AvailabilityVector = {
  readonly captures: ReadonlyArray<{
    readonly file: string;
    readonly entries: readonly unknown[];
  }>;
  readonly bottleTagCases: ReadonlyArray<{
    readonly id: string;
    readonly valid: boolean;
    readonly availability: unknown;
  }>;
  readonly invalidEntries: ReadonlyArray<{
    readonly id: string;
    readonly entry: unknown;
  }>;
};

async function golden(): Promise<Golden> {
  return JSON.parse(
    await readFile(
      new URL("../../vectors/valid/homebrew-inventory-v2.json", import.meta.url),
      "utf8",
    ),
  ) as Golden;
}

async function availabilityVector(): Promise<AvailabilityVector> {
  return JSON.parse(
    await readFile(
      new URL("../../vectors/valid/homebrew-catalogue-availability-v2.json", import.meta.url),
      "utf8",
    ),
  ) as AvailabilityVector;
}

function contentWith(entries: readonly unknown[]): unknown {
  return {
    hashRevision: "brewmdm.homebrew-inventory-content/v2.2",
    installed: {
      hashRevision: "brewmdm.homebrew-inventory-content/v1.2",
      sourceFormat: "homebrew-info-json-v2",
      formulae: [],
      casks: [],
    },
    outdated: { sourceFormat: "homebrew-outdated-json-v2", formulae: [], casks: [] },
    catalogueMetadata: entries,
  };
}

describe("Homebrew inventory v2", () => {
  it("strictly decodes the capture-derived catalogue availability vectors", async () => {
    const vector = await availabilityVector();
    for (const capture of vector.captures) {
      expect(() => parseHomebrewInventoryContentV2(contentWith(capture.entries))).not.toThrow();
    }
    for (const invalid of vector.invalidEntries) {
      expect(() => parseHomebrewInventoryContentV2(contentWith([invalid.entry]))).toThrow(
        expect.objectContaining({ code: "invalid-content" }),
      );
    }
  });

  it("accepts a bottle tag only where the platform and architecture can pour it", async () => {
    const vector = await availabilityVector();
    const formula = vector.captures[0]?.entries[0] as Record<string, unknown>;
    const accepted = (availability: unknown): boolean => {
      try {
        parseHomebrewInventoryContentV2(contentWith([{ ...formula, availability }]));
        return true;
      } catch {
        return false;
      }
    };
    expect(
      vector.bottleTagCases.map(({ id, availability }) => [id, accepted(availability)]),
    ).toEqual(vector.bottleTagCases.map(({ id, valid }) => [id, valid]));
  });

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

  it("canonically escapes every JSON control character", async () => {
    const vector = await golden();
    const content = structuredClone(vector.content) as {
      catalogueMetadata: Array<{ description: string | null }>;
    };
    const metadata = content.catalogueMetadata[0];
    if (metadata === undefined) throw new Error("missing catalogue metadata vector");
    metadata.description = String.fromCharCode(
      ...Array.from({ length: 0x20 }, (_, value) => value),
    );

    const escapedControls = String.raw`\u0000\u0001\u0002\u0003\u0004\u0005\u0006\u0007\b\t\n\u000b\f\r\u000e\u000f\u0010\u0011\u0012\u0013\u0014\u0015\u0016\u0017\u0018\u0019\u001a\u001b\u001c\u001d\u001e\u001f`;
    const expected = vector.canonicalContent.replace(
      '"description":"A terminal"',
      `"description":"${escapedControls}"`,
    );
    const actual = canonicalizeHomebrewInventoryContentV2(content);

    expect(actual).toBe(expected);
    expect(() => JSON.parse(actual)).not.toThrow();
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

  it("reconciles sorted inventory with bounded identity reads", async () => {
    const { content: raw } = await golden();
    const content = parseHomebrewInventoryContentV2(raw);
    const template = content.installed.casks[0];
    if (template === undefined) throw new Error("missing installed cask vector");

    const count = 16;
    const casks = Array.from({ length: count }, (_, index) => ({
      ...template,
      identity: { ...template.identity, token: `example-${String(index).padStart(2, "0")}` },
      outdated: true,
    }));
    let reads = 0;
    const outdated = casks.map(({ identity, installedVersion }) => ({
      identity: {
        ...identity,
        get token() {
          reads++;
          return identity.token;
        },
      },
      installedVersions: [installedVersion],
      currentVersion: "2.0",
      pinned: false,
      pinnedVersion: null,
    }));
    const parsed = parseHomebrewInventoryContentV2({
      ...content,
      installed: { ...content.installed, casks },
      outdated: { ...content.outdated, casks: outdated },
    });
    expect(parsed.outdated.casks).toHaveLength(count);
    // Allow reads for text validation, adjacent ordering checks and one match per record.
    if (reads > 5 * count) throw new Error("outdated identity reads exceeded the linear budget");
  });

  it("matches exact identity text even when UTF-8 encoding replaces a code unit", async () => {
    const { content: raw } = await golden();
    const content = parseHomebrewInventoryContentV2(raw);
    const installed = content.installed.formulae[0];
    const outdated = content.outdated.formulae[0];
    if (installed === undefined || outdated === undefined)
      throw new Error("missing formula vector");

    expect(() =>
      parseHomebrewInventoryContentV2({
        ...content,
        installed: {
          ...content.installed,
          formulae: [{ ...installed, identity: { ...installed.identity, token: "\uFFFD" } }],
        },
        outdated: {
          ...content.outdated,
          formulae: [{ ...outdated, identity: { ...outdated.identity, token: "\uD800" } }],
        },
      }),
    ).toThrow(expect.objectContaining({ code: "invalid-content" }));
  });

  it("rejects duplicate JSON members before decode", async () => {
    const vector = await golden();
    const raw = JSON.stringify(vector.snapshot).replace(
      '"hashRevision":"brewmdm.homebrew-inventory-content/v2.2"',
      '"hashRevision":"brewmdm.homebrew-inventory-content/v2.2","hashRevision":"brewmdm.homebrew-inventory-content/v2.2"',
    );
    await expect(
      decodeHomebrewInventorySnapshotV2(new TextEncoder().encode(raw)),
    ).rejects.toMatchObject({ code: "duplicate-key" });
  });
});
