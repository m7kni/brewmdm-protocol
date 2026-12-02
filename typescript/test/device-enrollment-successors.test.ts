import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import * as protocol from "../src/index.js";
import {
  DeviceAuthenticationV2ProtocolError,
  type DeviceCustodyTripleV2,
  decodeDeviceEnrollmentPlatformPrefixProposalV1,
  decodeDeviceEnrollmentPlatformPrefixProposalV2,
  decodeDeviceEnrollmentTransportV2,
  decodeInteractiveClaimInitiationV3,
  deviceAuthenticationLimitsV2,
  deviceEnrollmentCommitmentLimitsV1,
  deviceEnrollmentRecordV2,
  interactiveClaimInitiationBodyDigestV3,
  platformPrefixProposalBodyDigestV2,
  requireEqualCustodyV2,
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
  equality: {
    name: string;
    equal: boolean;
    claim: Pick<DeviceCustodyTripleV2, "platform" | "deviceIdentityCustody">;
    triples: DeviceCustodyTripleV2[];
  }[];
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
  const build = () => deviceEnrollmentRecordV2(value.platform, value.deviceIdentityCustody);
  // A valid pair still builds its exact row when only the stored class is invalid.
  const expected = vectors.valid.find(
    ({ record }) =>
      record.value.platform === value.platform &&
      record.value.deviceIdentityCustody === value.deviceIdentityCustody,
  );
  if (expected === undefined) expect(build).toThrow(DeviceAuthenticationV2ProtocolError);
  else expect(build()).toEqual(expected.record.value);
});

test("the equality vectors hold both outcomes", () => {
  expect(new Set(vectors.equality.map(({ equal }) => equal))).toEqual(new Set([true, false]));
});

test.each(vectors.equality)("custody equality: $name", ({ claim, triples, equal }) => {
  const check = () => requireEqualCustodyV2(claim, triples);
  if (equal) expect(check).not.toThrow();
  else expect(check).toThrow();
});

test("custody equality refuses a hole in the triple list", () => {
  const vector = vectors.equality.find(({ name }) => name === "linux-claim-and-proposal");
  if (vector === undefined) throw new Error("missing the linux claim and proposal vector");
  const { claim, triples } = vector;
  expect(() => requireEqualCustodyV2(claim, triples)).not.toThrow();
  const trailingHole = [...triples];
  trailingHole.length += 1;
  for (const holed of [trailingHole, new Array<DeviceCustodyTripleV2>(1)])
    expect(() => requireEqualCustodyV2(claim, holed)).toThrow(DeviceAuthenticationV2ProtocolError);
});

test("custody equality refuses anything but an array", () => {
  const vector = vectors.equality.find(({ name }) => name === "linux-claim-and-proposal");
  const triple = vector?.triples[0];
  if (vector === undefined || triple === undefined) throw new Error("missing the linux triple");
  for (const value of [new Set([triple]), triple, undefined, null])
    expect(() =>
      requireEqualCustodyV2(vector.claim, value as unknown as DeviceCustodyTripleV2[]),
    ).toThrow(DeviceAuthenticationV2ProtocolError);
});
