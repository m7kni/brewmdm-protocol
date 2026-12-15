import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import {
  buildEffectivePolicySignedBytesV9,
  canonicalizeEffectivePolicyPayloadV9,
  decodeEffectivePolicyTransportV2,
  decodeEffectivePolicyTransportV9,
  decodeReaderCapabilityCandidateV2,
  decodeReaderCapabilityCandidateV3,
  decodeReaderCapabilityCandidateV4,
  decodeReaderCapabilityCandidateV5,
  decodeReaderCapabilityCandidateV6,
  type EffectivePolicyBundleV9,
  effectivePolicyProtocolVersionV9,
  effectivePolicySchemaIdV9,
  encodeEffectivePolicyTransportV9,
  encodeReaderCapabilityCandidateV6,
  localHomebrewWritesReaderCapabilityV1,
  readerCapabilityCandidateBodyDigestV6,
  readerCapabilitySetDigestV6,
  upgradeSafetyReaderCapabilityV1,
  verifyEffectivePolicySignatureV9,
} from "../src/index.js";

const fixture = JSON.parse(
  readFileSync(
    new URL("../../vectors/forwarded-local-homebrew-writes-v1.json", import.meta.url),
    "utf8",
  ),
) as Pick<
  EffectivePolicyBundleV9,
  | "instanceId"
  | "deviceId"
  | "baselineRevision"
  | "effectiveRevision"
  | "signingKeyEpoch"
  | "issuedAt"
> & {
  policy: {
    id: string;
    canonicalPayload: string;
    canonicalPayloadSha256: string;
    signedBytesHex: string;
  }[];
  candidateRaw: string;
  candidateBodyDigest: string;
  capabilitySetDigest: string;
  invalidPolicyMembers: string[];
  invalidCandidateSets: string[][];
};
const caps = [localHomebrewWritesReaderCapabilityV1, upgradeSafetyReaderCapabilityV1];

it("binds only the tagged reader candidate to the original request bytes", () => {
  const raw = Buffer.from(fixture.candidateRaw);
  const candidate = decodeReaderCapabilityCandidateV6(raw);
  expect(decodeReaderCapabilityCandidateV6(encodeReaderCapabilityCandidateV6(candidate))).toEqual(
    candidate,
  );
  expect(candidate.readerCapabilities).toEqual(caps);
  expect(readerCapabilityCandidateBodyDigestV6(raw)).toBe(fixture.candidateBodyDigest);
  expect(readerCapabilitySetDigestV6(candidate.readerCapabilities)).toBe(
    fixture.capabilitySetDigest,
  );
  for (const [i, decode] of [
    decodeReaderCapabilityCandidateV2,
    decodeReaderCapabilityCandidateV3,
    decodeReaderCapabilityCandidateV4,
    decodeReaderCapabilityCandidateV5,
  ].entries()) {
    expect(() => decode(raw)).toThrow();
    expect(() =>
      decode(
        Buffer.from(
          fixture.candidateRaw.replace(
            candidate.schemaId,
            `urn:brewmdm:protocol:reader-capability-candidate:v${i + 2}`,
          ),
        ),
      ),
    ).toThrow();
  }
  for (const set of fixture.invalidCandidateSets) {
    expect(() =>
      decodeReaderCapabilityCandidateV6(
        Buffer.from(JSON.stringify({ ...candidate, readerCapabilities: set })),
      ),
    ).toThrow();
  }
});

it("authenticates the v9 projection and distinguishes a signed deny from omission", () => {
  const {
    instanceId,
    deviceId,
    baselineRevision,
    effectiveRevision,
    signingKeyEpoch,
    issuedAt,
    policy,
  } = fixture;
  expect(policy.map(({ id }) => id)).toEqual(["absent", "deny"]);
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const point = publicKey.export({ format: "jwk" });
  const publicKeyText = Buffer.concat([
    Buffer.from([4]),
    Buffer.from(point.x ?? "", "base64url"),
    Buffer.from(point.y ?? "", "base64url"),
  ]).toString("base64url");
  const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;

  for (const vector of policy) {
    const bundle: EffectivePolicyBundleV9 = {
      schemaId: effectivePolicySchemaIdV9,
      protocolVersion: effectivePolicyProtocolVersionV9,
      instanceId,
      deviceId,
      baselineRevision,
      effectiveRevision,
      signingKeyEpoch,
      issuedAt,
      payload: JSON.parse(vector.canonicalPayload),
      signatures: [],
      canonicalPayloadLength: Buffer.byteLength(vector.canonicalPayload),
      canonicalPayloadSha256: vector.canonicalPayloadSha256,
    };
    expect(Buffer.from(canonicalizeEffectivePolicyPayloadV9(bundle.payload)).toString()).toBe(
      vector.canonicalPayload,
    );
    const preimage = buildEffectivePolicySignedBytesV9(bundle, caps);
    expect(Buffer.from(preimage).toString("hex")).toBe(vector.signedBytesHex);
    const bytes = sign("sha256", preimage, { key: privateKey, dsaEncoding: "ieee-p1363" });
    const half = bytes.length / 2;
    const s = BigInt(`0x${bytes.subarray(half).toString("hex")}`);
    if (s > order / 2n)
      Buffer.from((order - s).toString(16).padStart(half * 2, "0"), "hex").copy(bytes, half);
    const signature = bytes.toString("base64url");
    const raw = encodeEffectivePolicyTransportV9(
      { ...bundle, signatures: [{ epoch: signingKeyEpoch, signature }] },
      caps,
    );
    const decoded = decodeEffectivePolicyTransportV9(raw, caps);
    expect(decoded.payload.localHomebrewWrites).toBe(vector.id === "deny" ? "deny" : undefined);
    expect(decoded.payload.allowedTaps).toEqual([]);
    expect(verifyEffectivePolicySignatureV9(publicKeyText, signature, decoded, caps)).toBe(true);
    expect(() =>
      decodeEffectivePolicyTransportV9(raw, [upgradeSafetyReaderCapabilityV1]),
    ).toThrow();
    expect(() => decodeEffectivePolicyTransportV2(raw)).toThrow();

    const wire = Buffer.from(raw).toString();
    for (const member of fixture.invalidPolicyMembers) {
      const malformed = `{${member},${vector.canonicalPayload.replace(',"localHomebrewWrites":"deny"', "").slice(1)}`;
      const changed = wire.replace(vector.canonicalPayload, malformed);
      expect(changed).not.toBe(wire);
      expect(() => decodeEffectivePolicyTransportV9(Buffer.from(changed), caps), member).toThrow();
    }
    const other = policy.find(({ id }) => id !== vector.id);
    if (!other) throw new Error("missing signed control");
    expect(() =>
      decodeEffectivePolicyTransportV9(
        Buffer.from(wire.replace(vector.canonicalPayload, other.canonicalPayload)),
        caps,
      ),
    ).toThrow();
    const changed = {
      ...decoded,
      payload: JSON.parse(other.canonicalPayload),
      canonicalPayloadLength: Buffer.byteLength(other.canonicalPayload),
      canonicalPayloadSha256: other.canonicalPayloadSha256,
    };
    expect(verifyEffectivePolicySignatureV9(publicKeyText, signature, changed, caps)).toBe(false);
    expect(
      verifyEffectivePolicySignatureV9(
        publicKeyText,
        signature,
        { ...decoded, deviceId: instanceId },
        caps,
      ),
    ).toBe(false);

    const payload = {
      ...decoded.payload,
      upgradeSafety: {
        quietHours: { startMinute: 0, endMinute: 0, timeZone: "Etc/UTC" },
        packages: [],
      },
    };
    const canonical = canonicalizeEffectivePolicyPayloadV9(payload);
    const safety = {
      ...decoded,
      payload,
      canonicalPayloadLength: canonical.length,
      canonicalPayloadSha256: createHash("sha256").update(canonical).digest("base64url"),
    };
    const safetyWire = encodeEffectivePolicyTransportV9(safety, caps);
    expect(decodeEffectivePolicyTransportV9(safetyWire, caps).payload.upgradeSafety).toEqual(
      payload.upgradeSafety,
    );
    expect(() =>
      decodeEffectivePolicyTransportV9(safetyWire, [localHomebrewWritesReaderCapabilityV1]),
    ).toThrow();
  }
});
