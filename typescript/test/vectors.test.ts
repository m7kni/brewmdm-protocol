import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  canonicalizeHomebrewInventoryContentV1,
  decodeHomebrewInventoryContentV1,
  decodeHomebrewInventoryMetadataV1,
  decodeHomebrewInventorySnapshotV1,
  HomebrewInventoryProtocolError,
  hashHomebrewInventoryContentV1,
  parseHomebrewInventoryContentV1,
  parseHomebrewInventoryMetadataV1,
  verifyHomebrewInventorySnapshotV1,
} from "../src/index.js";

const repositoryRoot = resolve(new URL("../../", import.meta.url).pathname);
const readJson = (path: string) =>
  JSON.parse(readFileSync(resolve(repositoryRoot, path), "utf8")) as Record<string, unknown>;
const golden = readJson("vectors/valid/homebrew-inventory-v1.json");
const invalid = readJson("vectors/invalid/manifest.json");
const licenseVectors = readJson("vectors/homebrew-inventory-license.v1.json") as {
  valid: Record<string, string | null>;
  invalid: Record<string, string | boolean>;
};
const encoder = new TextEncoder();

const expectedCanonical =
  '{"casks":[{"autoUpdates":null,"identity":{"kind":"cask","tap":null,"token":"shared"},"installedVersion":"1.0,build","outdated":true,"pinned":false,"pinnedVersion":null},{"autoUpdates":false,"identity":{"kind":"cask","tap":"z/tap","token":"é"},"installedVersion":"2.0","outdated":false,"pinned":true,"pinnedVersion":"2.0"},{"autoUpdates":true,"identity":{"kind":"cask","tap":"z/tap","token":"é"},"installedVersion":"3.0","outdated":true,"pinned":false,"pinnedVersion":null}],"formulae":[{"identity":{"kind":"formula","tap":null,"token":"shared"},"installed":[{"installedOnRequest":true,"version":"1.0"}],"kegOnly":false,"license":"MIT","licenseTruncated":false,"linkedVersion":"1.0","outdated":false,"pinned":false},{"identity":{"kind":"formula","tap":"homebrew/core","token":"vector"},"installed":[{"installedOnRequest":false,"version":"é"},{"installedOnRequest":true,"version":"quote\\"backslash\\\\slash/"},{"installedOnRequest":false,"version":"é"},{"installedOnRequest":true,"version":""},{"installedOnRequest":false,"version":"𐀀"}],"kegOnly":false,"license":"Apache-2.0 OR MIT","licenseTruncated":false,"linkedVersion":"é","outdated":false,"pinned":true}],"hashRevision":"brewmdm.homebrew-inventory-content/v1.2","sourceFormat":"homebrew-info-json-v2"}';
const expectedDigest = "acacdP-g_uIuOGu0j7ClRp40gbLXIWyct3XfHnhPj0Y";

const expectedErrors: Readonly<Record<string, readonly [string, string?]>> = {
  "invalid-utf8": ["invalid-json"],
  "duplicate-json-key": ["duplicate-key"],
  "content-ingress-byte-limit": ["limit-exceeded", "ingressBytes.content"],
  "metadata-ingress-byte-limit": ["limit-exceeded", "ingressBytes.metadata"],
  "snapshot-ingress-byte-limit": ["limit-exceeded", "ingressBytes.snapshot"],
  "nesting-depth-limit": ["limit-exceeded", "nestingDepth"],
  "aggregate-json-node-limit": ["limit-exceeded", "aggregateJsonNodes"],
  "unknown-content-field": ["invalid-content"],
  "unknown-nested-field": ["invalid-content"],
  "license-truncated-null": ["invalid-content"],
  "formula-order": ["invalid-content"],
  "formula-duplicate": ["invalid-content"],
  "cask-order": ["invalid-content"],
  "installed-order": ["invalid-content"],
  "installed-duplicate": ["invalid-content"],
  "c0-control": ["invalid-content"],
  "c1-control": ["invalid-content"],
  "unpaired-surrogate": ["invalid-content"],
  "string-utf8-byte-limit": ["limit-exceeded", "stringUtf8Bytes"],
  "package-record-limit": ["limit-exceeded", "packageRecords"],
  "installed-per-formula-limit": ["limit-exceeded", "installedVersionsPerFormula"],
  "installed-total-limit": ["limit-exceeded", "installedVersionRecords"],
  "canonical-content-byte-limit": ["limit-exceeded", "canonicalContentBytes"],
  "linked-version-mismatch": ["invalid-content"],
  "pinned-false-with-version": ["invalid-content"],
  "pinned-true-without-version": ["invalid-content"],
  "timestamp-grammar": ["invalid-content"],
  "timestamp-calendar": ["invalid-content"],
  "digest-grammar": ["invalid-content"],
  "content-tampering": ["digest-mismatch"],
};

function cloneBase(name: string): unknown {
  return structuredClone(golden[name]);
}

function required<T>(value: T | undefined): T {
  if (value === undefined) throw new Error("Invalid vector fixture");
  return value;
}

function pointerParent(
  root: unknown,
  path: string,
): readonly [Record<string, unknown> | unknown[], string] {
  const tokens = path
    .split("/")
    .slice(1)
    .map((token) => token.replaceAll("~1", "/").replaceAll("~0", "~"));
  const key = tokens.pop();
  if (key === undefined) throw new Error("Invalid vector pointer");
  let parent = root as Record<string, unknown> | unknown[];
  for (const token of tokens) parent = (parent as Record<string, unknown>)[token] as typeof parent;
  return [parent, key];
}

function patched(source: Record<string, unknown>): unknown {
  const value = cloneBase(String(source.base));
  for (const operation of source.operations as Record<string, unknown>[]) {
    const [parent, key] = pointerParent(value, String(operation.path));
    if (operation.op === "remove") {
      if (Array.isArray(parent)) parent.splice(Number(key), 1);
      else delete parent[key];
    } else {
      (parent as Record<string, unknown>)[key] = structuredClone(operation.value);
    }
  }
  return value;
}

function indexedInstalled(count: number) {
  return Array.from({ length: count }, (_, index) => ({
    version: `version-${index.toString().padStart(5, "0")}`,
    installedOnRequest: false,
  }));
}

function generatedValue(source: Record<string, unknown>): unknown {
  const recipe = String(source.recipe);
  if (recipe === "repeat-string-at-pointer") {
    const value = cloneBase(String(source.base));
    const [parent, key] = pointerParent(value, String(source.path));
    (parent as Record<string, unknown>)[key] = String(source.text).repeat(Number(source.count));
    return value;
  }
  if (recipe === "indexed-casks") {
    const value = cloneBase("content") as Record<string, unknown>;
    const cask = required((value.casks as Record<string, unknown>[])[0]);
    value.formulae = [];
    value.casks = Array.from({ length: Number(source.count) }, (_, index) => ({
      ...cask,
      identity: { kind: "cask", tap: null, token: `cask-${index.toString().padStart(5, "0")}` },
    }));
    return value;
  }
  if (recipe === "indexed-installed-versions") {
    const value = cloneBase("content") as Record<string, unknown>;
    const formula = required((value.formulae as Record<string, unknown>[])[0]);
    value.casks = [];
    value.formulae = [
      {
        ...formula,
        installed: indexedInstalled(Number(source.versionsPerFormula)),
        linkedVersion: null,
      },
    ];
    return value;
  }
  if (recipe === "installed-version-total") {
    const value = cloneBase("content") as Record<string, unknown>;
    const formula = required((value.formulae as Record<string, unknown>[])[0]);
    const full = Number(source.fullFormulae);
    value.casks = [];
    value.formulae = Array.from({ length: full + 1 }, (_, index) => ({
      ...formula,
      identity: {
        kind: "formula",
        tap: null,
        token: `formula-${index.toString().padStart(3, "0")}`,
      },
      installed: indexedInstalled(
        index === full
          ? Number(source.finalFormulaVersions)
          : Number(source.versionsPerFullFormula),
      ),
      linkedVersion: null,
    }));
    return value;
  }
  if (recipe === "oversize-canonical-casks") {
    const value = cloneBase("content") as Record<string, unknown>;
    const cask = required((value.casks as Record<string, unknown>[])[0]);
    value.formulae = [];
    value.casks = Array.from({ length: Number(source.caskCount) }, (_, index) => ({
      ...cask,
      identity: { kind: "cask", tap: null, token: `cask-${index.toString().padStart(4, "0")}` },
      installedVersion: String(source.installedVersionText).repeat(
        Number(source.installedVersionBytes),
      ),
    }));
    return value;
  }
  throw new Error(`Unknown generated-value recipe ${recipe}`);
}

function generatedText(source: Record<string, unknown>): Uint8Array {
  const recipe = String(source.recipe);
  if (recipe === "pad-json-to-encoded-bytes") {
    const base = JSON.stringify(golden[String(source.base)]);
    return encoder.encode(
      base + " ".repeat(Number(source.encodedBytes) - encoder.encode(base).length),
    );
  }
  if (recipe === "nested-arrays") {
    return encoder.encode(
      `${"[".repeat(Number(source.depth))}null${"]".repeat(Number(source.depth))}`,
    );
  }
  if (recipe === "flat-null-array") {
    return encoder.encode(`[${"null,".repeat(Number(source.scalarNodes) - 1)}null]`);
  }
  throw new Error(`Unknown generated-text recipe ${recipe}`);
}

async function runVector(vector: Record<string, unknown>): Promise<unknown> {
  const source = vector.source as Record<string, unknown>;
  if (source.kind === "hex-bytes") {
    return decodeHomebrewInventoryContentV1(Buffer.from(String(source.hex), "hex"));
  }
  if (source.kind === "raw-file") {
    const bytes = readFileSync(resolve(repositoryRoot, "vectors/invalid", String(source.file)));
    return decodeHomebrewInventoryContentV1(bytes);
  }
  if (source.kind === "generated-text") {
    const bytes = generatedText(source);
    if (vector.document === "metadata") return decodeHomebrewInventoryMetadataV1(bytes);
    if (vector.document === "snapshot") return decodeHomebrewInventorySnapshotV1(bytes);
    return decodeHomebrewInventoryContentV1(bytes);
  }
  const value = source.kind === "patched" ? patched(source) : generatedValue(source);
  if (vector.document === "metadata") return parseHomebrewInventoryMetadataV1(value);
  if (vector.document === "snapshot") return verifyHomebrewInventorySnapshotV1(value);
  if (vector.id === "canonical-content-byte-limit") {
    return canonicalizeHomebrewInventoryContentV1(value);
  }
  return parseHomebrewInventoryContentV1(value);
}

describe("language-neutral vectors", () => {
  it("accepts every valid licence vector and refuses both invalid licence vectors", () => {
    for (const name of ["simple", "compound", "null"] as const) {
      const content = structuredClone(golden.content) as Record<string, unknown>;
      const formulae = content.formulae as Record<string, unknown>[];
      required(formulae[0]).license = licenseVectors.valid[name];
      expect(parseHomebrewInventoryContentV1(content)).toEqual(content);
    }

    const overBound = structuredClone(golden.content) as Record<string, unknown>;
    required(required(overBound.formulae as Record<string, unknown>[]).at(0)).license =
      licenseVectors.invalid.overBound;
    expect(() => parseHomebrewInventoryContentV1(overBound)).toThrow(
      HomebrewInventoryProtocolError,
    );

    const caskLicense = structuredClone(golden.content) as Record<string, unknown>;
    required(required(caskLicense.casks as Record<string, unknown>[]).at(0)).license =
      licenseVectors.invalid.caskLicense;
    expect(() => parseHomebrewInventoryContentV1(caskLicense)).toThrow(
      HomebrewInventoryProtocolError,
    );

    const missingFormulaLicense = structuredClone(golden.content) as Record<string, unknown>;
    delete required(required(missingFormulaLicense.formulae as Record<string, unknown>[]).at(0))
      .license;
    expect(() => parseHomebrewInventoryContentV1(missingFormulaLicense)).toThrow(
      HomebrewInventoryProtocolError,
    );
  });

  it("reproduces the independently fixed golden canonical bytes and digest", async () => {
    expect(golden.canonicalContent).toBe(expectedCanonical);
    expect(golden.canonicalContentUtf8Bytes).toBe(1_268);
    expect(golden.sha256Base64url).toBe(expectedDigest);
    expect(canonicalizeHomebrewInventoryContentV1(golden.content)).toBe(expectedCanonical);
    expect(await hashHomebrewInventoryContentV1(golden.content)).toBe(expectedDigest);
    await expect(verifyHomebrewInventorySnapshotV1(golden.snapshot)).resolves.toEqual(
      golden.snapshot,
    );
  });

  it("returns the exact stable error and named limit for every invalid vector", async () => {
    const cases = invalid.cases as Record<string, unknown>[];
    expect(cases.map(({ id }) => id).sort()).toEqual(Object.keys(expectedErrors).sort());
    for (const vector of cases) {
      const id = String(vector.id);
      const expected = expectedErrors[id];
      if (expected === undefined) throw new Error(`Missing independent expectation for ${id}`);
      expect(vector.expectedError, id).toBe(expected[0]);
      try {
        await runVector(vector);
        throw new Error(`Expected vector ${id} to fail`);
      } catch (error) {
        expect(error, id).toBeInstanceOf(HomebrewInventoryProtocolError);
        expect((error as HomebrewInventoryProtocolError).category, id).toBe(expected[0]);
        expect((error as HomebrewInventoryProtocolError).limit, id).toBe(expected[1]);
      }
    }
  });
});
