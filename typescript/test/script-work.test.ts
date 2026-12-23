import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  authenticateScriptWorkV1,
  buildScriptWorkSignedBytesV1,
  decodePolicyRootV1,
  decodeScriptWorkPayloadV1,
  decodeScriptWorkRunV1,
  decodeScriptWorkStatusV1,
  type ScriptWorkEntryV1,
  type ScriptWorkTrustV1,
} from "../src/script-work.js";
import { scriptWorkLimitsV1 as limits } from "../src/script-work-generated.js";

type Bound = { limit: keyof typeof limits; plus: number };
type Member = {
  id: string;
  seed: string;
  path: (string | number)[];
  accept: boolean;
  value?: unknown;
  text?: Bound & { unit: string; prefix?: string };
  number?: Bound;
  copies?: Bound & { index: number };
  parameters?: Bound;
  waiting?: Bound;
  zeros?: Bound;
};
type Envelope = {
  id: string;
  refusal: string | null;
  payloadSha256?: string;
  publicKey?: string;
  now: number;
  payload: string;
  signature: string;
  fill?: { marker: string; unit: string } & ({ count: number } | Bound);
  pad?: Bound;
  edit?: { find: string; replace: string };
};
const vectors = JSON.parse(
  readFileSync(new URL("../vectors/script-work-v1.json", import.meta.url), "utf8"),
) as {
  trust: ScriptWorkTrustV1;
  valid: Record<string, unknown>;
  members: Member[];
  raw: { id: string; seed: string; raw: string }[];
  sized: (Bound & { id: string; seed: string; accept: boolean })[];
  envelopes: Envelope[];
};
const decoders: Record<string, (raw: Uint8Array) => unknown> = {
  scriptWorkPayload: decodeScriptWorkPayloadV1,
  scriptWorkRun: decodeScriptWorkRunV1,
  scriptWorkAttributeRun: decodeScriptWorkRunV1,
  scriptWorkNotStarted: decodeScriptWorkRunV1,
  scriptWorkSignalledRun: decodeScriptWorkRunV1,
  scriptWorkTimedOutRun: decodeScriptWorkRunV1,
  scriptWorkInterpreterUnavailableRun: decodeScriptWorkRunV1,
  scriptWorkStartFailedRun: decodeScriptWorkRunV1,
  scriptWorkStatus: decodeScriptWorkStatusV1,
  scriptWorkStatusWithoutKey: decodeScriptWorkStatusV1,
  policyRoot: decodePolicyRootV1,
};
const id = (index: number) => `90000000-0000-4000-8000-${String(index + 1).padStart(12, "0")}`;
const rows = <T>(bound: Bound, make: (index: number) => T): T[] =>
  Array.from({ length: limits[bound.limit] + bound.plus }, (_, index) => make(index));

function replacement(member: Member, seed: unknown): unknown {
  if (member.text) {
    const { limit, plus, unit, prefix = "" } = member.text;
    return prefix + unit.repeat(limits[limit] + plus - prefix.length);
  }
  if (member.number) return limits[member.number.limit] + member.number.plus;
  if (member.copies) {
    const row = (seed as { entries: ScriptWorkEntryV1[] }).entries[member.copies.index];
    if (row === undefined) throw new Error("missing entry");
    return rows(member.copies, (index) => ({
      ...row,
      entryId: id(index),
      scriptId: row.entryId === row.scriptId ? id(index) : row.scriptId,
    }));
  }
  if (member.parameters)
    return rows(member.parameters, (index) => ({ name: `PARAM_${index}`, value: "" }));
  if (member.waiting)
    return rows(member.waiting, (index) => ({ entryId: id(index), reason: "clock-behind" }));
  if (member.zeros) return rows(member.zeros, () => 0);
  return member.value;
}

function mutate(member: Member): Buffer {
  const seed = structuredClone(vectors.valid[member.seed]);
  type Branch = Record<string | number, unknown>;
  const parent = member.path
    .slice(0, -1)
    .reduce<Branch>((node, key) => node[key] as Branch, seed as Branch);
  // JSON.stringify leaves out an undefined member, which is how a case removes one.
  parent[member.path.at(-1) as string | number] = replacement(member, seed);
  return Buffer.from(JSON.stringify(seed));
}

function accepts(run: () => unknown): boolean {
  try {
    run();
    return true;
  } catch (error) {
    expect(error).toMatchObject({ name: "ScriptWorkProtocolError", code: "malformed" });
    return false;
  }
}

describe("script work v1", () => {
  it.each(Object.entries(vectors.valid))("accepts the valid %s", (seed, value) => {
    expect(decoders[seed]?.(Buffer.from(JSON.stringify(value)))).toEqual(value);
  });
  it.each(vectors.members)("decides $id", (member) => {
    expect(accepts(() => decoders[member.seed]?.(mutate(member)))).toBe(member.accept);
  });
  it.each(vectors.raw)("refuses $id", ({ seed, raw }) => {
    expect(accepts(() => decoders[seed]?.(Buffer.from(raw)))).toBe(false);
  });
  it.each(vectors.sized)("decides $id", ({ seed, limit, plus, accept }) => {
    const raw = Buffer.from(JSON.stringify(vectors.valid[seed]).padEnd(limits[limit] + plus));
    expect(accepts(() => decoders[seed]?.(raw))).toBe(accept);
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
    const run = () => authenticateScriptWorkV1(Buffer.from(raw), trust, now);
    if (refusal === null)
      expect(run()).toEqual({ payload: JSON.parse(payload), payloadSha256: test.payloadSha256 });
    else expect(run).toThrowError(expect.objectContaining({ code: refusal }));
  });
  it("refuses bytes that are not UTF-8", () => {
    // Each Latin-1 character is one byte, so U+00FF becomes the byte FF, which UTF-8 never uses.
    const text = JSON.stringify(vectors.valid.scriptWorkRun).replace("London", "\u00ff");
    expect(accepts(() => decodeScriptWorkRunV1(Buffer.from(text, "latin1")))).toBe(false);
  });
  it("bounds the payload it frames", () => {
    expect(() => buildScriptWorkSignedBytesV1(new Uint8Array())).toThrow();
    expect(buildScriptWorkSignedBytesV1(new Uint8Array(limits.payloadBytes))).toHaveLength(
      limits.payloadBytes + 30,
    );
    expect(() => buildScriptWorkSignedBytesV1(new Uint8Array(limits.payloadBytes + 1))).toThrow();
  });
});
