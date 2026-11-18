import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { isDeepStrictEqual } from "node:util";
import { describe, expect, it } from "vitest";
import { decodeEffectivePolicyTransportV2 } from "../src/effective-policy.js";
import { effectivePolicyProtocolLimitsV2 as limits } from "../src/effective-policy-generated.js";
import {
  buildEffectivePolicySignedBytesV4,
  canonicalizeEffectivePolicyPayloadV4,
  decodeEffectivePolicyTransportV4,
  verifyEffectivePolicySignatureV4,
} from "../src/effective-policy-v4.js";
import type { EffectivePolicyBundleV4 } from "../src/package-version-order-generated.js";
import { decodeEffectivePolicyTransportV3 } from "../src/version-lock.js";

interface Positive {
  id: string;
  bundle: EffectivePolicyBundleV4;
  rawJson: string;
  capabilities: string[];
  canonicalPayload: string;
  canonicalPayloadHex: string;
  signatureFrames: string[];
  signedBytesHex: string;
}
interface Negative {
  id: string;
  operation: string;
  expectedFailure?: string;
  rawJson?: string;
  rawHex?: string;
  capabilities?: string[];
  signature?: string;
  signedBytesHex?: string;
  recipe?: { kind: string; sourceId: string; registry: string; bound: string; delta: number };
}
function fixture<T>(path: string): T {
  return JSON.parse(readFileSync(new URL(`../../vectors/${path}`, import.meta.url), "utf8")) as T;
}
const valid = fixture<{ publicKey: string; cases: Positive[] }>("valid/effective-policy-v4.json");
const invalid = fixture<{ cases: Negative[] }>("invalid/effective-policy-v4.json");
const registry = JSON.parse(
  readFileSync(new URL("../../schema/effective-policy-limits.v1.json", import.meta.url), "utf8"),
) as typeof limits;
const bytes = (s: string) => Buffer.from(s, "utf8");
const keyBytes = Buffer.from(valid.publicKey, "base64url");
const publicKey = createPublicKey({
  format: "jwk",
  key: {
    kty: "EC",
    crv: "P-256",
    x: keyBytes.subarray(1, 33).toString("base64url"),
    y: keyBytes.subarray(33).toString("base64url"),
  },
});
function frames(raw: Uint8Array): string[] {
  const b = Buffer.from(raw);
  const out: string[] = [];
  let at = 0;
  while (at < b.length) {
    const length = b.readUInt16BE(at);
    at += limits.frameLengthBytes;
    expect(at + length).toBeLessThanOrEqual(b.length);
    out.push(b.subarray(at, at + length).toString("hex"));
    at += length;
  }
  expect(at).toBe(b.length);
  return out;
}
function rawCase(c: Negative): Uint8Array {
  if (c.recipe !== undefined) {
    const r = c.recipe;
    expect(r.kind).toBe("pad-original");
    expect(r.registry).toBe("schema/effective-policy-limits.v1.json");
    expect(r.bound).toBe("outerIngressBytes");
    const source = valid.cases.find((v) => v.id === r.sourceId);
    if (!source) throw new Error("unknown recipe source");
    return bytes(
      source.rawJson +
        " ".repeat(registry.outerIngressBytes + r.delta - bytes(source.rawJson).length),
    );
  }
  if (c.rawHex !== undefined) return Buffer.from(c.rawHex, "hex");
  if (c.rawJson !== undefined) return bytes(c.rawJson);
  throw new Error("unknown raw descriptor");
}
function first(): Positive {
  const c = valid.cases[0];
  if (!c) throw new Error("missing fixture");
  return c;
}
function rehash(value: EffectivePolicyBundleV4): EffectivePolicyBundleV4 {
  const canonical = canonicalizeEffectivePolicyPayloadV4(value.payload);
  return {
    ...value,
    canonicalPayloadLength: canonical.length,
    canonicalPayloadSha256: createHash("sha256").update(canonical).digest("base64url"),
  };
}

describe("strict policy v4 shared signed contract", () => {
  for (const c of valid.cases)
    it(c.id, () => {
      const value = decodeEffectivePolicyTransportV4(bytes(c.rawJson), c.capabilities);
      expect(value).toEqual(c.bundle);
      const canonical = canonicalizeEffectivePolicyPayloadV4(value.payload);
      expect(Buffer.from(canonical).toString("utf8")).toBe(c.canonicalPayload);
      expect(Buffer.from(canonical).toString("hex")).toBe(c.canonicalPayloadHex);
      expect(canonical.length).toBe(value.canonicalPayloadLength);
      expect(createHash("sha256").update(canonical).digest("base64url")).toBe(
        value.canonicalPayloadSha256,
      );
      const signed = buildEffectivePolicySignedBytesV4(value, c.capabilities);
      expect(Buffer.from(signed).toString("hex")).toBe(c.signedBytesHex);
      expect(frames(signed)).toEqual(c.signatureFrames);
      expect(frames(signed)[1]).toBe("04");
      const signature = value.signatures.at(-1)?.signature;
      if (!signature) throw new Error("missing signature");
      expect(
        verify(
          "sha256",
          signed,
          { key: publicKey, dsaEncoding: "ieee-p1363" },
          Buffer.from(signature, "base64url"),
        ),
      ).toBe(true);
      expect(
        verifyEffectivePolicySignatureV4(valid.publicKey, signature, value, c.capabilities),
      ).toBe(true);
      expect(() => decodeEffectivePolicyTransportV2(bytes(c.rawJson))).toThrow();
      expect(() => decodeEffectivePolicyTransportV3(bytes(c.rawJson), c.capabilities)).toThrow();
    });
  for (const c of invalid.cases)
    it(c.id, () => {
      const raw = rawCase(c);
      const capabilities = c.capabilities ?? first().capabilities;
      switch (c.operation) {
        case "decode":
          expect(() => decodeEffectivePolicyTransportV4(raw, capabilities)).toThrow();
          break;
        case "verify": {
          if (!c.signature) throw new Error("missing signature descriptor");
          if (c.expectedFailure === "envelope") {
            expect(() =>
              verifyEffectivePolicySignatureV4(
                valid.publicKey,
                c.signature as string,
                JSON.parse(Buffer.from(raw).toString("utf8")) as EffectivePolicyBundleV4,
                capabilities,
              ),
            ).toThrow();
          } else {
            expect(c.expectedFailure).toBe("signature");
            const value = decodeEffectivePolicyTransportV4(raw, capabilities);
            // Select the substituted signature too: reach crypto, not a signature-selection refusal.
            const selected = {
              ...value,
              signatures: [{ epoch: value.signingKeyEpoch, signature: c.signature }],
            };
            expect(
              verifyEffectivePolicySignatureV4(
                valid.publicKey,
                c.signature,
                selected,
                capabilities,
              ),
            ).toBe(false);
            if (c.signedBytesHex !== undefined) {
              const legacyFrame = Buffer.from(c.signedBytesHex, "hex");
              expect(frames(legacyFrame)[1]).toBe("03");
              expect(
                verify(
                  "sha256",
                  legacyFrame,
                  { key: publicKey, dsaEncoding: "ieee-p1363" },
                  Buffer.from(c.signature, "base64url"),
                ),
              ).toBe(true);
            }
          }
          break;
        }
        default:
          throw new Error(`unknown operation ${c.operation}`);
      }
    });
  it("budgets the original and producer whole envelope at the node boundary", () => {
    const c = valid.cases.find((v) => v.id === "original-node-budget-exact");
    if (!c) throw new Error("missing exact-node case");
    const count = (v: unknown): number =>
      1 +
      (Array.isArray(v)
        ? v.reduce<number>((n, e) => n + count(e), 0)
        : v !== null && typeof v === "object"
          ? Object.values(v).reduce<number>((n, e) => n + count(e), 0)
          : 0);
    expect(count(c.bundle)).toBe(registry.aggregateJsonNodes);
    expect(buildEffectivePolicySignedBytesV4(c.bundle, c.capabilities).length).toBeGreaterThan(0);
    const over = rehash({ ...c.bundle, payload: { ...c.bundle.payload, allowedTaps: [] } });
    expect(count(over)).toBe(registry.aggregateJsonNodes + 1);
    expect(() => buildEffectivePolicySignedBytesV4(over, c.capabilities)).toThrow();
  });
  it("enforces registry-derived ceiling text, revision and entry boundaries", () => {
    const r = JSON.parse(
      readFileSync(
        new URL("../../schema/package-version-order-limits.v1.json", import.meta.url),
        "utf8",
      ),
    ) as {
      comparisonTextUtf8Bytes: number;
      maximumFormulaRevision: number;
      versionCeilingsEntries: number;
    };
    const base = first().bundle.payload;
    const ceiling = (maximumVersion: string) => ({
      package: { kind: "formula" as const, identity: "homebrew/core/git" },
      maximumVersion,
    });
    for (const [maximum, over] of [
      ["9".repeat(r.comparisonTextUtf8Bytes), "9".repeat(r.comparisonTextUtf8Bytes + 1)],
      [`1_000${r.maximumFormulaRevision}`, `1_000${r.maximumFormulaRevision + 1}`],
    ]) {
      if (maximum === undefined || over === undefined) throw new Error("boundary construction");
      expect(
        canonicalizeEffectivePolicyPayloadV4({ ...base, versionCeilings: [ceiling(maximum)] })
          .length,
      ).toBeGreaterThan(0);
      expect(() =>
        canonicalizeEffectivePolicyPayloadV4({ ...base, versionCeilings: [ceiling(over)] }),
      ).toThrow();
    }
    const entries = Array.from({ length: r.versionCeilingsEntries + 1 }, (_, i) => ({
      package: {
        kind: "formula" as const,
        identity: `homebrew/core/pkg${String(i).padStart(4, "0")}`,
      },
      maximumVersion: "1",
    }));
    expect(
      canonicalizeEffectivePolicyPayloadV4({
        ...base,
        versionCeilings: entries.slice(0, r.versionCeilingsEntries),
      }).length,
    ).toBeGreaterThan(0);
    expect(() =>
      canonicalizeEffectivePolicyPayloadV4({ ...base, versionCeilings: entries }),
    ).toThrow();
    for (const maximumVersion of ["1 ", " 1", "latest", "HEAD-1", "1\u0085", "é", "1_1_1"])
      expect(() =>
        canonicalizeEffectivePolicyPayloadV4({
          ...base,
          versionCeilings: [ceiling(maximumVersion)],
        }),
      ).toThrow();
  });
  it("producer budgets actual C0 quoting and final overhead at exact bytes and one over", () => {
    // Independent ordinary-JSON reference only for constructing this boundary;
    // genuine signature expectations remain the immutable shared literals above.
    const sorted = (v: unknown): unknown =>
      Array.isArray(v)
        ? v.map(sorted)
        : v !== null && typeof v === "object"
          ? Object.fromEntries(
              Object.entries(v)
                .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
                .map(([k, child]) => [k, sorted(child)]),
            )
          : v;
    const render = (v: unknown) => bytes(JSON.stringify(sorted(v)));
    const c = first();
    const count = Math.ceil(
      registry.outerIngressBytes / (registry.upgradeSafetyTargetVersionUtf8Bytes * 6),
    );
    const packages = Array.from({ length: count }, (_, i) => ({
      package: {
        kind: "formula" as const,
        identity: `homebrew/core/pkg${String(i).padStart(4, "0")}`,
      },
      targetVersion: "x",
      upgradeRequirementId: c.bundle.instanceId,
      deadlineAt: null,
      blockingBehavior: "proceed" as const,
      blockingProcesses: [],
    }));
    const payload = {
      ...c.bundle.payload,
      upgradeSafety: {
        quietHours: { startMinute: 0, endMinute: 0, timeZone: "Etc/UTC" },
        packages,
      },
    };
    let remaining =
      registry.outerIngressBytes -
      render({ ...c.bundle, payload, canonicalPayloadLength: registry.canonicalPayloadBytes })
        .length;
    for (const p of packages) {
      const controls = Math.min(
        Math.floor(remaining / 6),
        registry.upgradeSafetyTargetVersionUtf8Bytes - 1,
      );
      p.targetVersion += "\u0001".repeat(controls);
      remaining -= controls * 6;
      if (
        remaining < 6 &&
        p.targetVersion.length + remaining <= registry.upgradeSafetyTargetVersionUtf8Bytes
      ) {
        p.targetVersion += "a".repeat(remaining);
        remaining = 0;
      }
    }
    expect(remaining).toBe(0);
    const canonical = render(payload);
    const value = {
      ...c.bundle,
      payload,
      canonicalPayloadLength: canonical.length,
      canonicalPayloadSha256: createHash("sha256").update(canonical).digest("base64url"),
    };
    expect(render(value).length).toBe(registry.outerIngressBytes);
    // Compare both full buffers without rendering a megabyte-long diff on failure.
    const actualCanonical = Buffer.from(canonicalizeEffectivePolicyPayloadV4(payload));
    if (!isDeepStrictEqual(actualCanonical, canonical)) {
      expect(actualCanonical.length, "canonical payload byte length").toBe(canonical.length);
      const offset = actualCanonical.findIndex((byte, index) => byte !== canonical[index]);
      throw new Error(
        offset < 0
          ? "canonical buffer properties differ"
          : `canonical byte at offset ${offset}: expected ${canonical[offset]}, received ${actualCanonical[offset]}`,
      );
    }
    expect(buildEffectivePolicySignedBytesV4(value, c.capabilities).length).toBeGreaterThan(0);
    expect(decodeEffectivePolicyTransportV4(render(value), c.capabilities)).toEqual(value);
    const last = packages.at(-1);
    if (!last) throw new Error("missing boundary package");
    last.targetVersion += "a";
    const overCanonical = render(payload);
    const over = {
      ...value,
      canonicalPayloadLength: overCanonical.length,
      canonicalPayloadSha256: createHash("sha256").update(overCanonical).digest("base64url"),
    };
    expect(render(over).length).toBe(registry.outerIngressBytes + 1);
    expect(canonicalizeEffectivePolicyPayloadV4(payload).length).toBeLessThan(
      registry.canonicalPayloadBytes,
    );
    expect(() => buildEffectivePolicySignedBytesV4(over, c.capabilities)).toThrow();
  });
  it("budgets exact original bytes without borrowing the v3 manifest budget", () => {
    const c = first();
    const raw = bytes(c.rawJson);
    const exact = Buffer.concat([raw, Buffer.alloc(registry.outerIngressBytes - raw.length, 32)]);
    expect(decodeEffectivePolicyTransportV4(exact, c.capabilities)).toEqual(c.bundle);
    expect(() =>
      decodeEffectivePolicyTransportV4(Buffer.concat([exact, bytes(" ")]), c.capabilities),
    ).toThrow();
  });
  it("rejects typed lone surrogates before JSON can repair them", () => {
    const c = valid.cases.find((v) => v.bundle.payload.upgradeSafety !== undefined);
    if (!c?.bundle.payload.upgradeSafety) throw new Error("missing upgrade fixture");
    const p = structuredClone(c.bundle.payload);
    const upgrade = p.upgradeSafety;
    if (!upgrade) throw new Error("missing upgrade");
    const payload = {
      ...p,
      upgradeSafety: {
        ...upgrade,
        packages: upgrade.packages.map((v) => ({ ...v, targetVersion: "\ud800" })),
      },
    };
    expect(() => canonicalizeEffectivePolicyPayloadV4(payload)).toThrow();
    expect(() =>
      buildEffectivePolicySignedBytesV4({ ...c.bundle, payload }, c.capabilities),
    ).toThrow();
  });
  it("ordinary JSON covers all inherited C0/C1 and preserves empty/null/safe values", () => {
    const c = valid.cases.find((v) => v.bundle.payload.upgradeSafety !== undefined);
    if (!c?.bundle.payload.upgradeSafety) throw new Error("missing upgrade fixture");
    const target =
      Array.from({ length: 32 }, (_, n) => String.fromCharCode(n)).join("") +
      Array.from({ length: 33 }, (_, n) => String.fromCharCode(n + 127)).join("") +
      '"\\/<>&\u2028\u2029é😀e\u0301';
    for (const deadlineAt of [null, registry.maximumSafeInteger]) {
      const payload = {
        ...c.bundle.payload,
        allowedTaps: [],
        forbiddenLicences: [],
        forbiddenPackages: [],
        upgradeSafety: {
          ...c.bundle.payload.upgradeSafety,
          packages: c.bundle.payload.upgradeSafety.packages.map((v) => ({
            ...v,
            targetVersion: target,
            deadlineAt,
          })),
        },
      };
      const canonical = Buffer.from(canonicalizeEffectivePolicyPayloadV4(payload)).toString("utf8");
      expect(canonical).toContain(`"targetVersion":${JSON.stringify(target)}`);
      expect(canonical).toContain(`"deadlineAt":${JSON.stringify(deadlineAt)}`);
      expect(JSON.parse(canonical)).toEqual(payload);
      const value = rehash({ ...c.bundle, payload });
      expect(
        decodeEffectivePolicyTransportV4(bytes(JSON.stringify(value)), c.capabilities),
      ).toEqual(value);
    }
  });
  it("refuses noncanonical numbers, BOM, raw controls and escaped nested duplicates", () => {
    const c = first();
    for (const raw of [
      `\ufeff${c.rawJson}`,
      c.rawJson.replace('"baselineRevision":7', '"baselineRevision":7e0'),
      c.rawJson.replace('"baselineRevision":7', '"baselineRevision":7.0'),
      c.rawJson.replace('"baselineRevision":7', '"baselineRevision":-0'),
      c.rawJson.replace('"admission":"open"', '"admission":"open","adm\\u0069ssion":"open"'),
      c.rawJson.replace("001.2.0", "1\u0001"),
    ]) {
      expect(() => decodeEffectivePolicyTransportV4(bytes(raw), c.capabilities)).toThrow();
    }
  });
});
