import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import {
  decodeDeviceEnrollmentPlatformPrefixProposalV1,
  decodeDeviceEnrollmentPlatformPrefixProposalV2,
  decodeDeviceEnrollmentRecordV2,
  decodeDeviceEnrollmentTransportV2,
  decodeInteractiveClaimInitiationV3,
  deviceAuthenticationLimitsV2,
  deviceEnrollmentCommitmentLimitsV1,
  interactiveClaimInitiationBodyDigestV3,
  platformPrefixProposalBodyDigestV2,
} from "../src/index.js";

type Proof = { raw: string; bodyDigest: string };
const vectors = JSON.parse(
  readFileSync(
    new URL("../../vectors/valid/device-enrollment-successors.json", import.meta.url),
    "utf8",
  ),
) as {
  valid: { name: string; initiation: Proof; proposal: Proof; record: { raw: string } }[];
  invalid: { kind: "initiation" | "record" | "proposal"; name: string; raw: string }[];
};
const refused = {
  initiation: interactiveClaimInitiationBodyDigestV3,
  record: decodeDeviceEnrollmentRecordV2,
  proposal: platformPrefixProposalBodyDigestV2,
};

for (const { name, initiation, record, proposal } of vectors.valid) {
  test(`${name} custody stays exact and the digests bind the original bytes`, () => {
    const init = decodeInteractiveClaimInitiationV3(Buffer.from(initiation.raw));
    const authority = decodeDeviceEnrollmentRecordV2(Buffer.from(record.raw));
    const prefix = decodeDeviceEnrollmentPlatformPrefixProposalV2(Buffer.from(proposal.raw));
    expect(init.platform).toBe(name);
    expect(authority).toEqual({
      platform: name,
      deviceIdentityCustody: init.deviceIdentityCustody,
      deviceIdentityCustodyClass: "software-unattested",
    });
    expect(prefix.platform).toBe(name);
    expect(prefix.deviceIdentityCustody).toBe(init.deviceIdentityCustody);
    expect(() => decodeDeviceEnrollmentTransportV2(Buffer.from(initiation.raw))).toThrow();
    expect(() =>
      decodeDeviceEnrollmentPlatformPrefixProposalV1(Buffer.from(proposal.raw)),
    ).toThrow();
    for (const [input, digest] of [
      [initiation, interactiveClaimInitiationBodyDigestV3],
      [proposal, platformPrefixProposalBodyDigestV2],
    ] as const) {
      expect(digest(Buffer.from(input.raw))).toBe(input.bodyDigest);
      expect(digest(Buffer.from(input.raw.trim()))).not.toBe(input.bodyDigest);
    }
    for (const [input, decode, maximum] of [
      [initiation, refused.initiation, deviceAuthenticationLimitsV2.enrollmentIngressBytes],
      [record, refused.record, deviceAuthenticationLimitsV2.enrollmentIngressBytes],
      [proposal, refused.proposal, deviceEnrollmentCommitmentLimitsV1.ingressBytes],
    ] as const) {
      const padded = input.raw.padEnd(maximum);
      expect(() => decode(Buffer.from(padded))).not.toThrow();
      expect(() => decode(Buffer.from(`${padded} `))).toThrow();
    }
  });
}

test.each(vectors.invalid)("reject $kind / $name", ({ kind, raw }) => {
  expect(() => refused[kind](Buffer.from(raw))).toThrow();
});
