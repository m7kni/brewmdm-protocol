import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import * as protocol from "../src/index.js";
import {
  decodeDeviceEnrollmentPlatformPrefixProposalV1,
  decodeDeviceEnrollmentPlatformPrefixProposalV2,
  decodeDeviceEnrollmentTransportV2,
  decodeInteractiveClaimInitiationV3,
  deviceAuthenticationLimitsV2,
  deviceEnrollmentCommitmentLimitsV1,
  deviceEnrollmentRecordV2,
  interactiveClaimInitiationBodyDigestV3,
  platformPrefixProposalBodyDigestV2,
  validateDeviceEnrollmentRecordV2,
} from "../src/index.js";

type Proof = { raw: string; bodyDigest: string };
type RecordValue = Record<string, unknown>;
const vectors = JSON.parse(
  readFileSync(
    new URL("../../vectors/valid/device-enrollment-successors.json", import.meta.url),
    "utf8",
  ),
) as {
  valid: { name: string; initiation: Proof; proposal: Proof; record: { value: RecordValue } }[];
  invalid: (
    | { kind: "initiation" | "proposal"; name: string; raw: string }
    | { kind: "record"; name: string; value: RecordValue }
  )[];
};
const refused = {
  initiation: interactiveClaimInitiationBodyDigestV3,
  proposal: platformPrefixProposalBodyDigestV2,
};

for (const { name, initiation, record, proposal } of vectors.valid) {
  test(`${name} custody stays exact and the digests bind the original bytes`, () => {
    const init = decodeInteractiveClaimInitiationV3(Buffer.from(initiation.raw));
    const prefix = decodeDeviceEnrollmentPlatformPrefixProposalV2(Buffer.from(proposal.raw));
    expect(init.platform).toBe(name);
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
      [proposal, refused.proposal, deviceEnrollmentCommitmentLimitsV1.ingressBytes],
    ] as const) {
      const padded = input.raw.padEnd(maximum);
      expect(() => decode(Buffer.from(padded))).not.toThrow();
      expect(() => decode(Buffer.from(`${padded} `))).toThrow();
    }
  });

  test(`${name} record v2 is built from the pair table`, () => {
    const init = decodeInteractiveClaimInitiationV3(Buffer.from(initiation.raw));
    expect(deviceEnrollmentRecordV2(init.platform, init.deviceIdentityCustody)).toEqual(
      record.value,
    );
    expect(validateDeviceEnrollmentRecordV2(record.value)).toEqual(record.value);
  });
}

test("record v2 is a typed value with no byte decoder or byte bound", () => {
  expect(Object.hasOwn(protocol, "decodeDeviceEnrollmentRecordV2")).toBe(false);
});

test.each(vectors.invalid)("reject $kind / $name", (entry) => {
  if (entry.kind !== "record") {
    expect(() => refused[entry.kind](Buffer.from(entry.raw))).toThrow();
    return;
  }
  const { value } = entry;
  expect(() => validateDeviceEnrollmentRecordV2(value)).toThrow();
  let built: unknown;
  try {
    built = deviceEnrollmentRecordV2(value.platform, value.deviceIdentityCustody);
  } catch {
    return;
  }
  // A valid pair yields its own row, never the refused class.
  expect(built).not.toEqual(value);
  expect(() => validateDeviceEnrollmentRecordV2(built)).not.toThrow();
});
