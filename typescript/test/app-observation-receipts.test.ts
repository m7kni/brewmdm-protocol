import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  type PatcherProgressReceiptV1,
  type PendingAppReceiptV1,
  appObservationReceiptsLimitsV1 as limits,
} from "../src/app-observation-receipts-generated.js";
import {
  decodePatcherProgressReceiptV1,
  decodePatcherProgressReceiptV2,
  decodePendingAppReceiptV1,
} from "../src/app-observation-receipts.js";
import { deviceAuthenticationLimitsV2 as auth } from "../src/device-authentication-v2-generated.js";
import { decodeStrictProtocolJSONObject } from "../src/device-authentication-v2.js";

type Seeds = {
  patcherProgressReceipt: PatcherProgressReceiptV1;
  pendingAppReceipt: PendingAppReceiptV1;
};
type Receipt = keyof Seeds;
type Case = { id: string; receipt: Receipt };
type MemberCase = Case & { path: string[]; value?: unknown };
type RawCase = Case & { accept: boolean } & (
    | ({ find: string } & ({ replace: string } | { replaceHex: string }))
    | { prependHex: string }
    | { appendHex: string }
  );

const vectors = JSON.parse(
  readFileSync(new URL("../vectors/app-observation-receipts-v1.json", import.meta.url), "utf8"),
) as {
  valid: Seeds;
  validEvidence: { [R in Receipt]: Seeds[R]["evidence"][] };
  invalidMembers: MemberCase[];
  invalidSemantics: MemberCase[];
  raw: RawCase[];
};

const decode = {
  patcherProgressReceipt: decodePatcherProgressReceiptV1,
  pendingAppReceipt: decodePendingAppReceiptV1,
};
const receipts = ["patcherProgressReceipt", "pendingAppReceipt"] as const;
const json = (value: unknown) => Buffer.from(JSON.stringify(value));

function mutateMember(entry: MemberCase): unknown {
  const seed = structuredClone(vectors.valid[entry.receipt]);
  let parent: unknown = seed;
  for (const key of entry.path.slice(0, -1)) {
    if (!isObject(parent) || !Object.hasOwn(parent, key)) {
      throw new Error(`missing corpus path: ${entry.id}`);
    }
    parent = parent[key];
  }
  const key = entry.path.at(-1);
  if (!isObject(parent) || key === undefined) throw new Error(`invalid corpus path: ${entry.id}`);
  if (Object.hasOwn(entry, "value")) {
    parent[key] = entry.value;
  } else {
    expect(Object.hasOwn(parent, key)).toBe(true);
    delete parent[key];
  }
  expect(seed).not.toEqual(vectors.valid[entry.receipt]);
  return seed;
}

function isObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function rawBytes(entry: RawCase): Uint8Array {
  const seed = json(vectors.valid[entry.receipt]);
  let edited: Buffer;
  if ("find" in entry) {
    const needle = Buffer.from(entry.find);
    const offset = seed.indexOf(needle);
    expect(needle.length).toBeGreaterThan(0);
    expect(offset).toBeGreaterThanOrEqual(0);
    expect(seed.lastIndexOf(needle)).toBe(offset);
    const replacement =
      "replaceHex" in entry ? Buffer.from(entry.replaceHex, "hex") : Buffer.from(entry.replace);
    edited = Buffer.concat([
      seed.subarray(0, offset),
      replacement,
      seed.subarray(offset + needle.length),
    ]);
  } else if ("prependHex" in entry) {
    edited = Buffer.concat([Buffer.from(entry.prependHex, "hex"), seed]);
  } else {
    edited = Buffer.concat([seed, Buffer.from(entry.appendHex, "hex")]);
  }
  expect(edited.equals(seed)).toBe(false);
  return edited;
}

function expectOwnReceipt(receipt: Receipt, value: unknown, bytes: Uint8Array = json(value)) {
  expect(decode[receipt](bytes)).toStrictEqual(value);
  const other =
    receipt === "patcherProgressReceipt" ? "pendingAppReceipt" : "patcherProgressReceipt";
  expect(() => decode[other](bytes)).toThrow();
}

describe("app observation receipt v1 shared corpus", () => {
  it.each(receipts)("accepts %s seeds and every evidence branch only in its family", (receipt) => {
    const seed = vectors.valid[receipt];
    expectOwnReceipt(receipt, seed);
    for (const evidence of vectors.validEvidence[receipt]) {
      expectOwnReceipt(receipt, { ...seed, evidence });
    }
  });

  it.each([...vectors.invalidMembers, ...vectors.invalidSemantics])("rejects $id", (entry) => {
    const bytes = json(mutateMember(entry));
    expect(() => decode[entry.receipt](bytes)).toThrow();
  });

  it.each(vectors.raw)("checks raw $id", (entry) => {
    const bytes = rawBytes(entry);
    if (entry.accept) {
      expectOwnReceipt(entry.receipt, vectors.valid[entry.receipt], bytes);
    } else {
      expect(() => decode[entry.receipt](bytes)).toThrow();
    }
  });
});

describe("app observation receipt v1 bounds", () => {
  it.each(receipts)("counts all ingress bytes in %s, including JSON whitespace", (receipt) => {
    const seed = vectors.valid[receipt];
    const bytes = json(seed);
    const cap = auth.authenticationIngressBytes;
    const exact = Buffer.concat([
      Buffer.alloc(cap - bytes.length - 1, " "),
      bytes,
      Buffer.from("\n"),
    ]);
    expect(exact.length).toBe(cap);
    expect(decode[receipt](exact)).toStrictEqual(seed);
    expect(() => decode[receipt](Buffer.concat([exact, Buffer.from("\t")]))).toThrow();
  });

  it.each(receipts)("bounds %s bundle identifiers without normalising them", (receipt) => {
    const seed = vectors.valid[receipt];
    const exact = "A".repeat(limits.bundleIdentifierUtf8Bytes);
    const accepted = { ...seed, bundleIdentifier: exact };
    expect(decode[receipt](json(accepted))).toStrictEqual(accepted);
    for (const bundleIdentifier of [`${exact}a`, "", "-sample", "example.invalid.a_b"]) {
      expect(() => decode[receipt](json({ ...seed, bundleIdentifier }))).toThrow();
    }
  });

  it("bounds the expected patcher release without interpreting it as a version", () => {
    const seed = vectors.valid.patcherProgressReceipt;
    const suffix = ".+sample-";
    const exact = "R".repeat(limits.patcherReleaseAsciiBytes - suffix.length) + suffix;
    const decodePatcher = decode.patcherProgressReceipt;
    expect(
      decodePatcher(json({ ...seed, expectedPatcherRelease: exact })).expectedPatcherRelease,
    ).toBe(exact);
    for (const expectedPatcherRelease of [`${exact}a`, "", "+sample", "Rélease"]) {
      expect(() => decodePatcher(json({ ...seed, expectedPatcherRelease }))).toThrow();
    }
  });

  it.each(receipts)("accepts zero and maximum UTC Unix seconds in %s", (receipt) => {
    const seed = vectors.valid[receipt];
    const at = (time: number) => ({
      ...seed,
      sampledAt: time,
      evidence: { ...seed.evidence, observedAt: time },
    });
    for (const time of [0, auth.maximumUnixSeconds]) {
      const value = at(time);
      expect(decode[receipt](json(value))).toStrictEqual(value);
    }
    const over = at(auth.maximumUnixSeconds + 1);
    expect(() => decode[receipt](json(over))).toThrow();
    expect(() => decode[receipt](json({ ...over, evidence: { result: "unknown" } }))).toThrow();
  });

  // Valid receipts cannot reach these structural bounds. Exercise the reused raw preflight
  // directly so success at a bound is not masked by an invalid receipt shape.
  it("bounds JSON container depth in preflight", () => {
    const nested = (depth: number) =>
      Buffer.from(`${'{"child":'.repeat(depth)}0${"}".repeat(depth)}`);
    const preflight = (bytes: Buffer) =>
      decodeStrictProtocolJSONObject(
        bytes,
        auth.authenticationIngressBytes,
        auth.nestingDepth,
        auth.aggregateJsonNodes,
        new Set(),
        true,
      );
    expect(preflight(nested(auth.nestingDepth))).toHaveProperty("child");
    expect(() => preflight(nested(auth.nestingDepth + 1))).toThrow();
  });

  it("bounds aggregate JSON nodes in preflight independently of bytes", () => {
    // Root and array each count as one node. Raise only this test's byte cap.
    const at = { items: Array.from({ length: auth.aggregateJsonNodes - 2 }, () => 0) };
    const over = json({ items: [...at.items, 0] });
    const preflight = (bytes: Buffer) =>
      decodeStrictProtocolJSONObject(
        bytes,
        over.length,
        auth.nestingDepth,
        auth.aggregateJsonNodes,
        new Set(),
        true,
      );
    expect(preflight(json(at))).toEqual(at);
    expect(() => preflight(over)).toThrow();
  });
});

describe("patcher progress receipt v2", () => {
  type Member = { id?: string; path: string[]; value?: unknown };
  const v2 = JSON.parse(
    readFileSync(new URL("../vectors/app-observation-receipts-v2.json", import.meta.url), "utf8"),
  ) as { valid: Record<string, unknown>; validMembers: Member[]; invalidMembers: Member[] };
  const changed = ({ path, value }: Member): unknown => {
    const receipt = structuredClone(v2.valid);
    let parent = receipt;
    for (const key of path.slice(0, -1)) parent = parent[key] as Record<string, unknown>;
    const key = path.at(-1) as string;
    if (value === undefined) delete parent[key];
    else parent[key] = value;
    return receipt;
  };

  it("carries the installed signature and shares no form with v1", () => {
    for (const receipt of [v2.valid, ...v2.validMembers.map(changed)]) {
      expect(decodePatcherProgressReceiptV2(json(receipt))).toEqual(receipt);
      expect(() => decodePatcherProgressReceiptV1(json(receipt))).toThrow(TypeError);
    }
    expect(() =>
      decodePatcherProgressReceiptV2(json(vectors.valid.patcherProgressReceipt)),
    ).toThrow(TypeError);
  });

  it.each(v2.invalidMembers)("refuses $id", (entry) => {
    expect(() => decodePatcherProgressReceiptV2(json(changed(entry)))).toThrow(TypeError);
  });
});
