import { generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import {
  buildEffectivePolicySignedBytesV3,
  canonicalizeEffectivePolicyPayloadV3,
  decodeEffectivePolicyTransportV3,
  type EffectivePolicyBundleV3,
  verifyEffectivePolicySignatureV3,
  versionLockVisibilityCapabilityV1,
} from "../src/index.js";

const { cases } = JSON.parse(
  readFileSync(
    new URL("../../vectors/effective-policy-v3-lock-presence.json", import.meta.url),
    "utf8",
  ),
) as {
  cases: {
    id: string;
    bundle: EffectivePolicyBundleV3;
    canonicalPayload: string;
    signedBytesHex: string;
  }[];
};
const raw = (value: unknown) => Buffer.from(JSON.stringify(value));

// A hosted test creates its own ephemeral key. The shared fixture pins the
// canonical payload and preimage and holds no private signing material.
it("verifies signed v3 assignment and omission, never treating null as omission", () => {
  expect(cases.map(({ id }) => id)).toEqual(["assigned", "omitted"]);
  const capabilities = [versionLockVisibilityCapabilityV1];
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const point = publicKey.export({ format: "jwk" });
  const publicKeyText = Buffer.concat([
    Buffer.from([4]),
    Buffer.from(point.x ?? "", "base64url"),
    Buffer.from(point.y ?? "", "base64url"),
  ]).toString("base64url");
  const p256Order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

  for (const vector of cases) {
    const assigned = vector.id === "assigned";
    const control = decodeEffectivePolicyTransportV3(raw(vector.bundle), capabilities);
    expect(control.payload.versionLockAssignment !== undefined).toBe(assigned);
    expect(control.payload.allowedTaps).toEqual([]);
    expect(Buffer.from(canonicalizeEffectivePolicyPayloadV3(control.payload)).toString()).toBe(
      vector.canonicalPayload,
    );
    const preimage = buildEffectivePolicySignedBytesV3(control, capabilities);
    expect(Buffer.from(preimage).toString("hex")).toBe(vector.signedBytesHex);
    const p1363 = sign("sha256", preimage, { key: privateKey, dsaEncoding: "ieee-p1363" });
    const half = p1363.length / 2;
    const s = BigInt(`0x${p1363.subarray(half).toString("hex")}`);
    if (s > p256Order / 2n) {
      Buffer.from((p256Order - s).toString(16).padStart(half * 2, "0"), "hex").copy(p1363, half);
    }
    const signature = p1363.toString("base64url");
    const encoded = raw({
      ...control,
      signatures: [{ epoch: control.signingKeyEpoch, signature }],
    });
    const decoded = decodeEffectivePolicyTransportV3(encoded, capabilities);
    expect(verifyEffectivePolicySignatureV3(publicKeyText, signature, decoded, capabilities)).toBe(
      true,
    );
    const changedRevision = { ...decoded, effectiveRevision: decoded.effectiveRevision + 1 };
    if (assigned) {
      expect(() => decodeEffectivePolicyTransportV3(encoded, [])).toThrow();
      expect(() => buildEffectivePolicySignedBytesV3(changedRevision, capabilities)).toThrow();
    } else {
      expect(
        verifyEffectivePolicySignatureV3(publicKeyText, signature, changedRevision, capabilities),
      ).toBe(false);
      for (const field of ["versionLockAssignment", "VersionLockAssignment"]) {
        const malformed = raw({ ...decoded, payload: { ...decoded.payload, [field]: null } });
        expect(() => decodeEffectivePolicyTransportV3(malformed, capabilities)).toThrow();
      }
    }
  }
});
