import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  authenticateUbuntuSecurityUpdateV1,
  buildUbuntuSecurityUpdateSignedBytesV1,
  decodeUbuntuSecurityUpdatePayloadV1,
  decodeUbuntuSecurityUpdateResultV1,
  decodeUbuntuSecurityUpdateStatusV1,
  type UbuntuSecurityUpdateCandidateV1,
  type UbuntuSecurityUpdatePackageOutcomeV1,
  type UbuntuSecurityUpdatePlanPackageV1,
  type UbuntuSecurityUpdateTrustV1,
} from "../src/ubuntu-security-update.js";
import {
  ubuntuSecurityUpdateLimitsV1 as limits,
  ubuntuSecurityUpdateSignatureDomainV1,
} from "../src/ubuntu-security-update-generated.js";

type Bound = { limit: keyof typeof limits; plus: number };
type Member = {
  id: string;
  seed: string;
  path: (string | number)[];
  accept: boolean;
  value?: unknown;
  text?: Bound & { unit: string; prefix?: string };
  number?: Bound;
  planPackages?: Bound;
  statusUpdates?: Bound;
  statusRequiredUpgrades?: Bound;
  resultPackages?: Bound;
  resultPackagesWorstCase?: Bound;
};
type Envelope = {
  id: string;
  refusal: string | null;
  requestDigest?: string;
  publicKey?: string;
  now: number;
  payload: string;
  signature: string;
  fill?: { marker: string; unit: string } & ({ count: number } | Bound);
  pad?: Bound;
  edit?: { find: string; replace: string };
};

const vectors = JSON.parse(
  readFileSync(new URL("../vectors/ubuntu-security-update-v1.json", import.meta.url), "utf8"),
) as {
  trust: UbuntuSecurityUpdateTrustV1;
  valid: Record<string, unknown>;
  members: Member[];
  raw: { id: string; seed: string; raw: string }[];
  sized: (Bound & { id: string; seed: string; accept: boolean })[];
  envelopes: Envelope[];
};

function decodeSeed(seed: string, raw: Uint8Array): unknown {
  if (seed === "requestPayload") return decodeUbuntuSecurityUpdatePayloadV1(raw);
  if (seed.startsWith("status")) return decodeUbuntuSecurityUpdateStatusV1(raw);
  return decodeUbuntuSecurityUpdateResultV1(raw);
}

const pad4 = (index: number) => String(index).padStart(4, "0");
const rows = <T>(bound: Bound, make: (index: number) => T): T[] =>
  Array.from({ length: limits[bound.limit] + bound.plus }, (_, index) => make(index));

function replacement(member: Member, seed: unknown): unknown {
  if (member.text) {
    const { limit, plus, unit, prefix = "" } = member.text;
    return prefix + unit.repeat(limits[limit] + plus - prefix.length);
  }
  if (member.number) return limits[member.number.limit] + member.number.plus;
  if (member.planPackages) {
    const base = (seed as { packages: UbuntuSecurityUpdatePlanPackageV1[] }).packages[0];
    if (base === undefined) throw new Error("missing plan package");
    return rows(member.planPackages, (index) => ({
      ...base,
      name: `pkg-${pad4(index)}`,
      architecture: "amd64",
    }));
  }
  if (member.statusUpdates) {
    const base = (seed as { assessment: { updates: UbuntuSecurityUpdateCandidateV1[] } }).assessment
      .updates[2];
    if (base === undefined) throw new Error("missing status candidate");
    return rows(member.statusUpdates, (index) => ({
      ...base,
      name: `pkg-${pad4(index)}`,
      architecture: "amd64",
      requiredUpgrades: [],
    }));
  }
  if (member.statusRequiredUpgrades) {
    const base = (seed as { assessment: { updates: UbuntuSecurityUpdateCandidateV1[] } }).assessment
      .updates[2];
    if (base === undefined) throw new Error("missing status candidate");
    const deps = rows(member.statusRequiredUpgrades, (index) => ({
      ...base,
      name: `dep-${pad4(index)}`,
      architecture: "amd64",
      requiredUpgrades: [],
    }));
    const root: UbuntuSecurityUpdateCandidateV1 = {
      ...base,
      name: "aaa-root",
      architecture: "amd64",
      requiredUpgrades: deps.map(({ name, architecture }) => ({ name, architecture })),
    };
    return [root, ...deps];
  }
  if (member.resultPackages) {
    const base = (seed as { packages: UbuntuSecurityUpdatePackageOutcomeV1[] }).packages[0];
    if (base === undefined) throw new Error("missing result package");
    return rows(member.resultPackages, (index) => ({
      ...base,
      name: `pkg-${pad4(index)}`,
      architecture: "amd64",
    }));
  }
  if (member.resultPackagesWorstCase) {
    const base = (seed as { packages: UbuntuSecurityUpdatePackageOutcomeV1[] }).packages[0];
    if (base === undefined) throw new Error("missing result package");
    const arch = "a".repeat(limits.packageArchitectureUtf8Bytes);
    const installed = "1".repeat(limits.packageVersionUtf8Bytes);
    const candidate = "2".repeat(limits.packageVersionUtf8Bytes);
    const namePad = "a".repeat(limits.packageNameUtf8Bytes - 9);
    return rows(member.resultPackagesWorstCase, (index) => ({
      ...base,
      name: `pkg-${pad4(index)}-${namePad}`,
      architecture: arch,
      expectedInstalled: installed,
      expectedCandidate: candidate,
      observedBefore: installed,
      observedAfter: candidate,
      status: "upgraded",
    }));
  }
  return member.value;
}

function mutate(member: Member): Buffer {
  const seed = structuredClone(vectors.valid[member.seed]);
  type Branch = Record<string | number, unknown>;
  const parent = member.path
    .slice(0, -1)
    .reduce<Branch>((node, key) => node[key] as Branch, seed as Branch);
  parent[member.path.at(-1) as string | number] = replacement(member, seed);
  return Buffer.from(JSON.stringify(seed));
}

function accepts(run: () => unknown): boolean {
  try {
    run();
    return true;
  } catch (error) {
    expect(error).toMatchObject({ name: "UbuntuSecurityUpdateProtocolError", code: "malformed" });
    return false;
  }
}

describe("ubuntu security update v1", () => {
  it.each(Object.entries(vectors.valid))("accepts the valid %s", (seed, value) => {
    expect(decodeSeed(seed, Buffer.from(JSON.stringify(value)))).toEqual(value);
  });
  it.each(vectors.members)("decides $id", (member) => {
    expect(accepts(() => decodeSeed(member.seed, mutate(member)))).toBe(member.accept);
  });
  it.each(vectors.raw)("refuses $id", ({ seed, raw }) => {
    expect(accepts(() => decodeSeed(seed, Buffer.from(raw)))).toBe(false);
  });
  it.each(vectors.sized)("decides $id", ({ seed, limit, plus, accept }) => {
    const raw = Buffer.from(JSON.stringify(vectors.valid[seed]).padEnd(limits[limit] + plus));
    expect(accepts(() => decodeSeed(seed, raw))).toBe(accept);
  });
  it.each(vectors.envelopes)("authenticates $id", ({ refusal, now, ...test }) => {
    const { fill, pad } = test;
    let payload = test.payload;
    if (fill) {
      const count = "count" in fill ? fill.count : limits[fill.limit] + fill.plus;
      payload = payload.replaceAll(fill.marker, fill.unit.repeat(count));
    }
    let raw = `{"schemaVersion":1,"payload":"${Buffer.from(payload).toString("base64url")}","signature":"${test.signature}"}`;
    if (test.edit) raw = raw.replace(test.edit.find, test.edit.replace);
    if (pad) raw = raw.padEnd(limits[pad.limit] + pad.plus);
    const trust = { ...vectors.trust, publicKey: test.publicKey ?? vectors.trust.publicKey };
    const run = () => authenticateUbuntuSecurityUpdateV1(Buffer.from(raw), trust, now);
    if (refusal === null) {
      expect(run()).toEqual({ payload: JSON.parse(payload), requestDigest: test.requestDigest });
    } else {
      expect(run).toThrowError(expect.objectContaining({ code: refusal }));
    }
  });
  it("refuses bytes that are not UTF-8", () => {
    const text = JSON.stringify(vectors.valid.statusComplete).replace("1.4.0", "\u00ff");
    expect(accepts(() => decodeUbuntuSecurityUpdateStatusV1(Buffer.from(text, "latin1")))).toBe(
      false,
    );
  });
  it("bounds the payload it frames", () => {
    const overhead = 8 + new TextEncoder().encode(ubuntuSecurityUpdateSignatureDomainV1).byteLength;
    expect(() => buildUbuntuSecurityUpdateSignedBytesV1(new Uint8Array())).toThrow();
    expect(buildUbuntuSecurityUpdateSignedBytesV1(new Uint8Array(65536))).toHaveLength(
      65536 + overhead,
    );
    expect(
      buildUbuntuSecurityUpdateSignedBytesV1(new Uint8Array(limits.payloadBytes)),
    ).toHaveLength(limits.payloadBytes + overhead);
    expect(() =>
      buildUbuntuSecurityUpdateSignedBytesV1(new Uint8Array(limits.payloadBytes + 1)),
    ).toThrow();
  });
});
