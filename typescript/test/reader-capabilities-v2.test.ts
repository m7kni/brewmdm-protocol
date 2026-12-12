import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  buildDeviceAuthenticationSignedBytesV2,
  type DeviceAuthenticationSignedEnvelopeV2,
  verifyDeviceAuthenticationSignatureV2,
} from "../src/device-authentication-v2.js";
import { deviceAuthenticationLimitsV2 as limits } from "../src/device-authentication-v2-generated.js";
import type { ReaderCapabilityCandidateV2 } from "../src/package-version-order-generated.js";
import {
  decodeReaderCapabilityCandidateV1,
  readerCapabilitySetDigestV1,
} from "../src/reader-capabilities.js";
import {
  decodeReaderCapabilityCandidateV2,
  decodeReaderCapabilityCandidateV3,
  decodeReaderCapabilityCandidateV4,
  encodeReaderCapabilityCandidateV2,
  encodeReaderCapabilityCandidateV3,
  encodeReaderCapabilityCandidateV4,
  readerCapabilityCandidateBodyDigestV2,
  readerCapabilityCandidateBodyDigestV3,
  readerCapabilityCandidateBodyDigestV4,
  readerCapabilitySetDigestV2,
  readerCapabilitySetDigestV3,
  readerCapabilitySetDigestV4,
} from "../src/reader-capabilities-v2.js";
import type { ReaderCapabilityCandidateV3 } from "../src/reader-capability-candidate-v3-generated.js";

interface Positive {
  id: string;
  rawJson: string;
  candidate: ReaderCapabilityCandidateV2;
  bodyDigest: string;
  capabilities: string[];
  setDigest: string;
  setPreimageHex: string;
  envelope: DeviceAuthenticationSignedEnvelopeV2;
  signatureFrames: string[];
  signedBytesHex: string;
  signature: string;
}
interface Negative {
  id: string;
  operation: string;
  rawJson?: string;
  rawHex?: string;
  recipe?: { kind: string; sourceId: string; registry: string; bound: string; delta: number };
  envelope?: DeviceAuthenticationSignedEnvelopeV2;
  signature?: string;
  signedBytesHex?: string;
  lockedSourceId?: string;
}
function fixture<T>(path: string): T {
  return JSON.parse(readFileSync(new URL(`../../vectors/${path}`, import.meta.url), "utf8")) as T;
}
const valid = fixture<{ publicKey: string; cases: Positive[] }>(
  "valid/reader-capability-candidate-v2.json",
);
const invalid = fixture<{ cases: Negative[] }>("invalid/reader-capability-candidate-v2.json");
const registry = JSON.parse(
  readFileSync(
    new URL("../../schema/device-authentication-limits.v2.json", import.meta.url),
    "utf8",
  ),
) as typeof limits;
const bytes = (s: string) => Buffer.from(s, "utf8");
function rawCase(c: Negative): Uint8Array {
  if (c.recipe !== undefined) {
    const r = c.recipe;
    expect(r.kind).toBe("pad-original");
    expect(r.registry).toBe("schema/device-authentication-limits.v2.json");
    expect(r.bound).toBe("authenticationIngressBytes");
    const source = valid.cases.find((v) => v.id === r.sourceId);
    if (!source) throw new Error("unknown recipe source");
    return bytes(
      source.rawJson +
        " ".repeat(registry.authenticationIngressBytes + r.delta - bytes(source.rawJson).length),
    );
  }
  if (c.rawHex !== undefined) return Buffer.from(c.rawHex, "hex");
  if (c.rawJson !== undefined) return bytes(c.rawJson);
  throw new Error("unknown raw descriptor");
}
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
describe("tagged candidate v2 exact bytes and unchanged proof v2", () => {
  for (const c of valid.cases)
    it(c.id, () => {
      const raw = bytes(c.rawJson);
      expect(decodeReaderCapabilityCandidateV2(raw)).toEqual(c.candidate);
      expect(
        decodeReaderCapabilityCandidateV2(encodeReaderCapabilityCandidateV2(c.candidate)),
      ).toEqual(c.candidate);
      expect(readerCapabilityCandidateBodyDigestV2(raw)).toBe(c.bodyDigest);
      expect(createHash("sha256").update(raw).digest("base64url")).toBe(c.bodyDigest);
      expect(readerCapabilitySetDigestV2(c.capabilities)).toBe(c.setDigest);
      expect(createHash("sha256").update(Buffer.from(c.setPreimageHex, "hex")).digest("hex")).toBe(
        c.setDigest,
      );
      const signed = buildDeviceAuthenticationSignedBytesV2(c.envelope);
      expect(Buffer.from(signed).toString("hex")).toBe(c.signedBytesHex);
      expect(frames(signed)).toEqual(c.signatureFrames);
      expect(frames(signed)[1]).toBe("02");
      expect(c.envelope.bodyDigest).toBe(c.bodyDigest);
      expect(verifyDeviceAuthenticationSignatureV2(valid.publicKey, c.signature, c.envelope)).toBe(
        true,
      );
      expect(() => decodeReaderCapabilityCandidateV1(raw)).toThrow();
      if (!c.capabilities.includes("version-ceilings-enforcement/v1"))
        expect(readerCapabilitySetDigestV1(c.capabilities)).toBe(c.setDigest);
      else expect(() => readerCapabilitySetDigestV1(c.capabilities)).toThrow();
    });
  for (const c of invalid.cases)
    it(c.id, () => {
      const raw = rawCase(c);
      switch (c.operation) {
        case "decode":
          expect(() => decodeReaderCapabilityCandidateV2(raw)).toThrow();
          expect(() => readerCapabilityCandidateBodyDigestV2(raw)).toThrow();
          break;
        case "verify":
        case "locked-digest": {
          const locked = valid.cases.find((v) => v.id === c.lockedSourceId);
          if (!locked || !c.envelope || !c.signature || !c.signedBytesHex)
            throw new Error("unknown proof descriptor");
          expect(createHash("sha256").update(raw).digest("base64url")).toBe(c.envelope.bodyDigest);
          expect(c.envelope.bodyDigest).not.toBe(locked.bodyDigest);
          expect(
            Buffer.from(buildDeviceAuthenticationSignedBytesV2(c.envelope)).toString("hex"),
          ).toBe(c.signedBytesHex);
          expect(frames(Buffer.from(c.signedBytesHex, "hex"))[1]).toBe("02");
          expect(
            verifyDeviceAuthenticationSignatureV2(valid.publicKey, c.signature, c.envelope),
          ).toBe(c.operation === "locked-digest");
          // A coherent signature on a different body still cannot prove the locked request.
          expect(
            verifyDeviceAuthenticationSignatureV2(valid.publicKey, c.signature, {
              ...c.envelope,
              bodyDigest: locked.bodyDigest,
            }),
          ).toBe(c.operation === "verify");
          if (c.id === "schema-stripped" || c.id === "schema-and-capability-stripped") {
            expect(() => decodeReaderCapabilityCandidateV2(raw)).toThrow();
            if (c.id === "schema-and-capability-stripped")
              expect(decodeReaderCapabilityCandidateV1(raw).readerCapabilities).toEqual([
                "upgrade-safety-reader/v1",
              ]);
            else expect(() => decodeReaderCapabilityCandidateV1(raw)).toThrow();
          } else expect(readerCapabilityCandidateBodyDigestV2(raw)).toBe(c.envelope.bodyDigest);
          break;
        }
        default:
          throw new Error(`unknown operation ${c.operation}`);
      }
    });
  it("omits typed empty sets but refuses raw empty and validates before hashing", () => {
    const c = valid.cases[0];
    if (!c) throw new Error("missing fixture");
    const value = { ...c.candidate, readerCapabilities: [] };
    expect(Buffer.from(encodeReaderCapabilityCandidateV2(value)).toString("utf8")).toBe(c.rawJson);
    expect(() => readerCapabilityCandidateBodyDigestV2(bytes(JSON.stringify(value)))).toThrow();
    expect(() => encodeReaderCapabilityCandidateV2({ ...value, keyId: "\ud800" })).toThrow();
    expect(() =>
      readerCapabilitySetDigestV2(["version-ceilings-enforcement/v1", "upgrade-safety-reader/v1"]),
    ).toThrow();
  });
  it("checks exact original byte bound, BOM and unpaired/invalid UTF8 without replacement", () => {
    const c = valid.cases[0];
    if (!c) throw new Error("missing fixture");
    const raw = bytes(c.rawJson);
    const exact = Buffer.concat([
      raw,
      Buffer.alloc(registry.authenticationIngressBytes - raw.length, 32),
    ]);
    expect(decodeReaderCapabilityCandidateV2(exact)).toEqual(c.candidate);
    expect(readerCapabilityCandidateBodyDigestV2(exact)).toBe(
      createHash("sha256").update(exact).digest("base64url"),
    );
    expect(() => decodeReaderCapabilityCandidateV2(Buffer.concat([exact, bytes(" ")]))).toThrow();
    for (const invalid of [
      Buffer.concat([Buffer.from([0xef, 0xbb, 0xbf]), raw]),
      Buffer.concat([raw, Buffer.from([0xff])]),
      bytes(c.rawJson.replace(c.candidate.keyId, "\\ud800")),
    ])
      expect(() => decodeReaderCapabilityCandidateV2(invalid)).toThrow();
  });
});

describe("candidate v3 managed tap trust reader", () => {
  const { cases } = fixture<{
    cases: { id: string; rawJson: string; readerVersion: number; capabilities?: string[] }[];
  }>("reader-capability-candidate-v3.json");
  for (const c of cases)
    it(c.id, () => {
      const raw = bytes(c.rawJson);
      for (const [index, decode] of [
        decodeReaderCapabilityCandidateV1,
        decodeReaderCapabilityCandidateV2,
        decodeReaderCapabilityCandidateV3,
      ].entries()) {
        if (c.readerVersion === index + 1)
          expect(decode(raw).readerCapabilities ?? []).toEqual(c.capabilities);
        else expect(() => decode(raw)).toThrow();
      }
      if (c.readerVersion !== 3) {
        expect(() => readerCapabilityCandidateBodyDigestV3(raw)).toThrow();
        return;
      }
      const decoded = decodeReaderCapabilityCandidateV3(raw);
      expect(decodeReaderCapabilityCandidateV3(encodeReaderCapabilityCandidateV3(decoded))).toEqual(
        decoded,
      );
      const digest = readerCapabilityCandidateBodyDigestV3(raw);
      expect(digest).toBe(createHash("sha256").update(raw).digest("base64url"));
      const preimage = Buffer.concat(
        ["brewmdm.reader-capabilities/v1", ...(c.capabilities ?? [])].map((value) => {
          const frame = bytes(value);
          const length = Buffer.alloc(limits.frameLengthBytes);
          length.writeUInt16BE(frame.length);
          return Buffer.concat([length, frame]);
        }),
      );
      expect(readerCapabilitySetDigestV3(decoded.readerCapabilities ?? [])).toBe(
        createHash("sha256").update(preimage).digest("hex"),
      );
      if (c.id === "tap-trust-only") {
        expect(() => readerCapabilitySetDigestV2(decoded.readerCapabilities ?? [])).toThrow();
        const exact = Buffer.concat([
          raw,
          Buffer.alloc(registry.authenticationIngressBytes - raw.length, 32),
        ]);
        expect(decodeReaderCapabilityCandidateV3(exact)).toEqual(decoded);
        expect(() =>
          readerCapabilityCandidateBodyDigestV3(Buffer.concat([exact, bytes(" ")])),
        ).toThrow();
        const overCount = Array.from(
          { length: registry.maximumReaderCapabilities + 1 },
          () => c.capabilities?.[0] ?? "missing tap trust token",
        );
        expect(() => readerCapabilitySetDigestV3(overCount)).toThrow();
        expect(() =>
          readerCapabilityCandidateBodyDigestV3(
            bytes(JSON.stringify({ ...decoded, readerCapabilities: overCount })),
          ),
        ).toThrow();
        const old = valid.cases[0];
        if (!old) throw new Error("missing valid old proof control");
        expect(
          verifyDeviceAuthenticationSignatureV2(valid.publicKey, old.signature, old.envelope),
        ).toBe(true);
        expect(
          verifyDeviceAuthenticationSignatureV2(valid.publicKey, old.signature, {
            ...old.envelope,
            bodyDigest: digest,
          }),
        ).toBe(false);
      }
    });
});

describe("candidate v4 managed scripts reader", () => {
  const { cases } = fixture<{
    cases: { id: string; rawJson: string; readerVersion: number; capabilities?: string[] }[];
  }>("reader-capability-candidate-v4.json");
  for (const c of cases)
    it(c.id, () => {
      const raw = bytes(c.rawJson);
      for (const [index, decode] of [
        decodeReaderCapabilityCandidateV1,
        decodeReaderCapabilityCandidateV2,
        decodeReaderCapabilityCandidateV3,
        decodeReaderCapabilityCandidateV4,
      ].entries()) {
        if (c.readerVersion === index + 1)
          expect(decode(raw).readerCapabilities ?? []).toEqual(c.capabilities);
        else expect(() => decode(raw)).toThrow();
      }
      if (c.readerVersion !== 4) {
        expect(() => readerCapabilityCandidateBodyDigestV4(raw)).toThrow();
        return;
      }
      const decoded = decodeReaderCapabilityCandidateV4(raw);
      expect(decodeReaderCapabilityCandidateV4(encodeReaderCapabilityCandidateV4(decoded))).toEqual(
        decoded,
      );
      const digest = readerCapabilityCandidateBodyDigestV4(raw);
      expect(digest).toBe(createHash("sha256").update(raw).digest("base64url"));
      const preimage = Buffer.concat(
        ["brewmdm.reader-capabilities/v1", ...(c.capabilities ?? [])].map((value) => {
          const frame = bytes(value);
          const length = Buffer.alloc(limits.frameLengthBytes);
          length.writeUInt16BE(frame.length);
          return Buffer.concat([length, frame]);
        }),
      );
      expect(readerCapabilitySetDigestV4(decoded.readerCapabilities ?? [])).toBe(
        createHash("sha256").update(preimage).digest("hex"),
      );
      if (c.id === "scripts-only") {
        const set = decoded.readerCapabilities ?? [];
        expect(() => readerCapabilitySetDigestV1(set)).toThrow();
        expect(() => readerCapabilitySetDigestV2(set)).toThrow();
        expect(() => readerCapabilitySetDigestV3(set)).toThrow();
        const identity = { deviceId: decoded.deviceId, keyId: decoded.keyId };
        expect(() =>
          encodeReaderCapabilityCandidateV2({
            ...identity,
            schemaId: "urn:brewmdm:protocol:reader-capability-candidate:v2",
            readerCapabilities: set as unknown as NonNullable<
              ReaderCapabilityCandidateV2["readerCapabilities"]
            >,
          }),
        ).toThrow();
        expect(() =>
          encodeReaderCapabilityCandidateV3({
            ...identity,
            schemaId: "urn:brewmdm:protocol:reader-capability-candidate:v3",
            readerCapabilities: set as unknown as NonNullable<
              ReaderCapabilityCandidateV3["readerCapabilities"]
            >,
          }),
        ).toThrow();
        const exact = Buffer.concat([
          raw,
          Buffer.alloc(registry.authenticationIngressBytes - raw.length, 32),
        ]);
        expect(decodeReaderCapabilityCandidateV4(exact)).toEqual(decoded);
        expect(() =>
          readerCapabilityCandidateBodyDigestV4(Buffer.concat([exact, bytes(" ")])),
        ).toThrow();
        const overCount = Array.from(
          { length: registry.maximumReaderCapabilities + 1 },
          () => c.capabilities?.[0] ?? "missing managed scripts token",
        );
        expect(() => readerCapabilitySetDigestV4(overCount)).toThrow();
        expect(() =>
          readerCapabilityCandidateBodyDigestV4(
            bytes(JSON.stringify({ ...decoded, readerCapabilities: overCount })),
          ),
        ).toThrow();
        const old = valid.cases[0];
        if (!old) throw new Error("missing valid old proof control");
        expect(
          verifyDeviceAuthenticationSignatureV2(valid.publicKey, old.signature, old.envelope),
        ).toBe(true);
        expect(
          verifyDeviceAuthenticationSignatureV2(valid.publicKey, old.signature, {
            ...old.envelope,
            bodyDigest: digest,
          }),
        ).toBe(false);
      }
    });
});
