import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import {
  buildDeviceAuthenticationSignedBytesV2,
  decodeReaderCapabilityCandidateV1,
  decodeReaderCapabilityCandidateV2,
  decodeReaderCapabilityCandidateV3,
  decodeReaderCapabilityCandidateV4,
  decodeReaderCapabilityCandidateV5,
  type DeviceAuthenticationSignedEnvelopeV2,
  deviceAuthenticationLimitsV2,
  encodeReaderCapabilityCandidateV5,
  readerCapabilityCandidateBodyDigestV5,
  readerCapabilitySetDigestV1,
  readerCapabilitySetDigestV2,
  readerCapabilitySetDigestV3,
  readerCapabilitySetDigestV4,
  readerCapabilitySetDigestV5,
  verifyDeviceAuthenticationSignatureV2,
} from "../src/index.js";

const corpus = JSON.parse(
  readFileSync(
    new URL("../../vectors/reader-capability-candidate-v5.json", import.meta.url),
    "utf8",
  ),
) as {
  cases: {
    id: string;
    rawJson: string;
    readerVersion: number;
    capabilities: string[];
    setDigest: string;
    bodyDigest: string;
  }[];
  envelope: DeviceAuthenticationSignedEnvelopeV2;
  signedBytesHex: string;
};

it("includes version-lock reader candidates in the shared corpus", () => {
  expect(corpus.cases.map((c) => c.id)).toContain("lock-only");
});

const earlier = [
  decodeReaderCapabilityCandidateV1,
  decodeReaderCapabilityCandidateV2,
  decodeReaderCapabilityCandidateV3,
  decodeReaderCapabilityCandidateV4,
];
const earlierDigests = [
  readerCapabilitySetDigestV1,
  readerCapabilitySetDigestV2,
  readerCapabilitySetDigestV3,
  readerCapabilitySetDigestV4,
];

for (const c of corpus.cases) {
  it(`version-lock reader candidate: ${c.id}`, () => {
    const raw = Buffer.from(c.rawJson);
    for (const [i, decode] of earlier.entries()) {
      if (c.readerVersion === i + 1) expect(() => decode(raw)).not.toThrow();
      else expect(() => decode(raw)).toThrow();
    }
    if (c.readerVersion > 0) {
      expect(readerCapabilitySetDigestV5(c.capabilities)).toBe(c.setDigest);
      if (c.readerVersion < 5) {
        expect(earlierDigests[c.readerVersion - 1]?.(c.capabilities)).toBe(c.setDigest);
      }
    }
    if (c.readerVersion !== 5) {
      expect(() => decodeReaderCapabilityCandidateV5(raw)).toThrow();
      expect(() => readerCapabilityCandidateBodyDigestV5(raw)).toThrow();
      return;
    }
    const candidate = decodeReaderCapabilityCandidateV5(raw);
    expect(candidate.readerCapabilities).toEqual(c.capabilities);
    const encoded = encodeReaderCapabilityCandidateV5(candidate);
    expect(decodeReaderCapabilityCandidateV5(encoded)).toEqual(candidate);
    const digest = readerCapabilityCandidateBodyDigestV5(raw);
    expect(digest).toBe(c.bodyDigest);
    if (c.id !== "lock-only") return;
    expect(corpus.envelope).toMatchObject({
      bodyDigest: digest,
      deviceId: candidate.deviceId,
      keyId: candidate.keyId,
    });
    expect(
      Buffer.from(buildDeviceAuthenticationSignedBytesV2(corpus.envelope)).toString("hex"),
    ).toBe(corpus.signedBytesHex);
    expect(readerCapabilityCandidateBodyDigestV5(encoded)).not.toBe(digest);
    const prior = JSON.parse(
      readFileSync(
        new URL("../../vectors/valid/reader-capability-candidate-v2.json", import.meta.url),
        "utf8",
      ),
    ) as {
      publicKey: string;
      cases: [{ signature: string; envelope: DeviceAuthenticationSignedEnvelopeV2 }];
    };
    const [old] = prior.cases;
    expect(
      verifyDeviceAuthenticationSignatureV2(prior.publicKey, old.signature, old.envelope),
    ).toBe(true);
    expect(
      verifyDeviceAuthenticationSignatureV2(prior.publicKey, old.signature, {
        ...old.envelope,
        bodyDigest: digest,
      }),
    ).toBe(false);
    const limit = deviceAuthenticationLimitsV2.authenticationIngressBytes;
    const exact = Buffer.concat([raw, Buffer.alloc(limit - raw.length, " ")]);
    expect(decodeReaderCapabilityCandidateV5(exact)).toEqual(candidate);
    expect(() =>
      readerCapabilityCandidateBodyDigestV5(Buffer.concat([exact, Buffer.from(" ")])),
    ).toThrow();
    for (const older of earlierDigests) expect(() => older(c.capabilities)).toThrow();
    const readerCapabilities = Array.from(
      { length: deviceAuthenticationLimitsV2.maximumReaderCapabilities + 1 },
      () => candidate.readerCapabilities[0],
    );
    const overCount = Buffer.from(JSON.stringify({ ...candidate, readerCapabilities }));
    expect(() => readerCapabilityCandidateBodyDigestV5(overCount)).toThrow();
    expect(() =>
      encodeReaderCapabilityCandidateV5({ ...candidate, readerCapabilities: [] }),
    ).toThrow();
  });
}
