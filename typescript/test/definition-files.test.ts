import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  type DefinitionFileReceiptV1,
  type DefinitionFileScopePageV1,
  definitionFilesLimitsV1 as limits,
} from "../src/definition-files-generated.js";
import {
  decodeDefinitionFileReceiptV1,
  decodeDefinitionFileScopePageV1,
} from "../src/definition-files.js";
import { deviceAuthenticationLimitsV2 as auth } from "../src/device-authentication-v2-generated.js";

type Seeds = {
  definitionFileReceipt: DefinitionFileReceiptV1;
  definitionFileScopePage: DefinitionFileScopePageV1;
};
type RecordName = keyof Seeds;
type Step = string | number;
type MemberCase = { id: string; record: RecordName; path: Step[]; value?: unknown };
type RawCase = {
  id: string;
  record: RecordName;
  accept: boolean;
  find?: string;
  replace?: string;
  replaceHex?: string;
  prependHex?: string;
  appendHex?: string;
};

const vectors = JSON.parse(
  readFileSync(new URL("../vectors/definition-files-v1.json", import.meta.url), "utf8"),
) as {
  valid: Seeds;
  validMembers: MemberCase[];
  invalidMembers: MemberCase[];
  invalidSemantics: MemberCase[];
  raw: RawCase[];
};
const decode = {
  definitionFileReceipt: decodeDefinitionFileReceiptV1,
  definitionFileScopePage: decodeDefinitionFileScopePageV1,
};
const records = ["definitionFileReceipt", "definitionFileScopePage"] as const;
const byteBounds = {
  definitionFileReceipt: auth.authenticationIngressBytes,
  definitionFileScopePage: limits.scopePageBytes,
};
const json = (value: unknown) => Buffer.from(JSON.stringify(value));
const identifier = (prefix: number, index: number) =>
  `${prefix}0000000-0000-4000-8000-${String(index).padStart(12, "0")}`;

function mutate(entry: Omit<MemberCase, "id">): unknown {
  const seed: unknown = structuredClone(vectors.valid[entry.record]);
  let parent = seed as Record<Step, unknown>;
  for (const step of entry.path.slice(0, -1)) {
    expect(Object.hasOwn(parent, step)).toBe(true);
    parent = parent[step] as Record<Step, unknown>;
  }
  const key = entry.path.at(-1);
  if (key === undefined) throw new Error("empty corpus path");
  if (Object.hasOwn(entry, "value")) {
    parent[key] = entry.value;
  } else {
    expect(Object.hasOwn(parent, key)).toBe(true);
    delete parent[key];
  }
  expect(seed).not.toEqual(vectors.valid[entry.record]);
  return seed;
}

function rawBytes(entry: RawCase): Buffer {
  const seed = json(vectors.valid[entry.record]);
  let edited = seed;
  if (entry.find !== undefined) {
    const needle = Buffer.from(entry.find);
    const offset = seed.indexOf(needle);
    expect(offset).toBeGreaterThanOrEqual(0);
    expect(seed.lastIndexOf(needle)).toBe(offset);
    const replacement =
      entry.replaceHex === undefined
        ? Buffer.from(entry.replace ?? "")
        : Buffer.from(entry.replaceHex, "hex");
    edited = Buffer.concat([
      seed.subarray(0, offset),
      replacement,
      seed.subarray(offset + needle.length),
    ]);
  }
  edited = Buffer.concat([
    Buffer.from(entry.prependHex ?? "", "hex"),
    edited,
    Buffer.from(entry.appendHex ?? "", "hex"),
  ]);
  expect(edited.equals(seed)).toBe(false);
  return edited;
}

function expectOwnRecord(record: RecordName, value: unknown, bytes: Uint8Array = json(value)) {
  expect(decode[record](bytes)).toStrictEqual(value);
  for (const other of records) {
    if (other !== record) expect(() => decode[other](bytes)).toThrow();
  }
}

describe("definition files v1 shared corpus", () => {
  it.each(records)("accepts the %s seed only as itself", (record) => {
    expectOwnRecord(record, vectors.valid[record]);
  });

  it.each(vectors.validMembers)("accepts $id", (entry) => {
    expectOwnRecord(entry.record, mutate(entry));
  });

  it.each([...vectors.invalidMembers, ...vectors.invalidSemantics])("rejects $id", (entry) => {
    const bytes = json(mutate(entry));
    expect(() => decode[entry.record](bytes)).toThrow();
  });

  it.each(vectors.raw)("checks raw $id", (entry) => {
    const bytes = rawBytes(entry);
    if (entry.accept) expectOwnRecord(entry.record, vectors.valid[entry.record], bytes);
    else expect(() => decode[entry.record](bytes)).toThrow();
  });
});

describe("definition files v1 bounds", () => {
  const paths = (count: number, length = 4) =>
    Array.from({ length: count }, (_, index) => String(100 + index).padEnd(length, "a"));
  const files = (names: string[], size = 0) =>
    names.map((path) => ({ path, size, sha256: "a".repeat(64) }));
  const scopes = (count: number, root = "/Definitions/", names = ["a.sh"], issuedAt = 0) =>
    Array.from({ length: count }, (_, index) => ({
      scopeId: identifier(1, index),
      itemId: identifier(2, index),
      attemptId: identifier(3, index),
      kind: "definition-files",
      root,
      paths: names,
      issuedAt,
    }));
  // "." sorts before "f", so the longer first path stays in order.
  const path = `.${"a".repeat(limits.pathAsciiBytes - 1)}`;
  const root = `/${"a".repeat(limits.rootAsciiBytes - 2)}`;
  const count = limits.filesPerScope;
  const seconds = auth.maximumUnixSeconds;
  const receipt = "definitionFileReceipt";
  const page = "definitionFileScopePage";

  it.each<[RecordName, Step[], unknown, unknown]>([
    [receipt, ["files"], files(paths(count)), files(paths(count + 1))],
    [page, ["scopes", 0, "paths"], paths(count), paths(count + 1)],
    [page, ["scopes"], scopes(limits.scopesPerPage), scopes(limits.scopesPerPage + 1)],
    [receipt, ["files", 0, "path"], path, `${path}a`],
    [page, ["scopes", 0, "paths", 0], path, `${path}a`],
    [page, ["scopes", 0, "root"], `${root}/`, `${root}a/`],
    [receipt, ["files", 0, "size"], limits.fileSizeBytes, limits.fileSizeBytes + 1],
    [receipt, ["observedAt"], seconds, seconds + 1],
    [page, ["scopes", 0, "issuedAt"], seconds, seconds + 1],
  ])("bounds %s at %j", (record, member, atLimit, over) => {
    expectOwnRecord(record, mutate({ record, path: member, value: atLimit }));
    const refused = json(mutate({ record, path: member, value: over }));
    expect(() => decode[record](refused)).toThrow();
  });

  it("fits the largest valid records in their byte bounds", () => {
    const longest = paths(count, limits.pathAsciiBytes);
    expectOwnRecord(receipt, {
      ...vectors.valid.definitionFileReceipt,
      observedAt: seconds,
      files: files(longest, limits.fileSizeBytes),
    });
    expectOwnRecord(page, {
      ...vectors.valid.definitionFileScopePage,
      scopes: scopes(limits.scopesPerPage, `${root}/`, longest, seconds),
      nextAfter: identifier(2, limits.scopesPerPage),
    });
  });

  it.each(records)("counts JSON whitespace in the %s byte bound", (record) => {
    const seed = vectors.valid[record];
    const bytes = json(seed);
    const exact = Buffer.concat([bytes, Buffer.alloc(byteBounds[record] - bytes.length, " ")]);
    expectOwnRecord(record, seed, exact);
    expect(() => decode[record](Buffer.concat([exact, Buffer.from("\n")]))).toThrow();
  });
});
