import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import { renderEnrollmentCommitmentV2Bindings } from "../scripts/generate-enrollment-commitment.mjs";
import {
  buildDeviceEnrollmentCommitmentSignedBytesV2,
  type DeviceEnrollmentCommitmentSignedEnvelopeV2,
  decodeDeviceEnrollmentCommitmentChallengeV2,
  decodeDeviceEnrollmentCommitmentSubmissionV2,
  deviceEnrollmentCommitmentLimitsV1,
  deviceEnrollmentCommitmentLimitsV2,
  parseDeviceEnrollmentCommitmentSignedBytesV1,
  parseDeviceEnrollmentCommitmentSignedBytesV2,
  verifyDeviceEnrollmentCommitmentSignatureV2,
} from "../src/index.js";

type Vector = {
  publicKey: string;
  cases: {
    envelope: DeviceEnrollmentCommitmentSignedEnvelopeV2;
    framedHex: string;
    signature: string;
    signedBytesSha256: string;
  }[];
};
const vector = (revision: number) =>
  JSON.parse(
    readFileSync(
      new URL(
        `../../vectors/valid/device-enrollment-commitment-v${revision}.json`,
        import.meta.url,
      ),
      "utf8",
    ),
  ) as Vector;
const predecessor = vector(1);
const successor = vector(2);

for (const [
  index,
  { envelope, framedHex, signature, signedBytesSha256 },
] of successor.cases.entries()) {
  const crossed = successor.cases[1 - index]?.envelope.deviceIdentityCustody;
  if (crossed === undefined) throw new Error("missing the other v2 custody vector");
  test(`commitment v2 ${envelope.platform} bytes and signatures`, () => {
    const bytes = buildDeviceEnrollmentCommitmentSignedBytesV2(envelope);
    expect(Buffer.from(bytes).toString("hex")).toEqual(framedHex);
    expect(createHash("sha256").update(bytes).digest("hex")).toEqual(signedBytesSha256);
    expect(parseDeviceEnrollmentCommitmentSignedBytesV2(bytes)).toEqual(envelope);
    expect(
      verifyDeviceEnrollmentCommitmentSignatureV2(successor.publicKey, signature, envelope),
    ).toBe(true);
    const earlier = predecessor.cases[index];
    if (earlier === undefined) throw new Error("missing the corresponding v1 commitment vector");
    expect(
      verifyDeviceEnrollmentCommitmentSignatureV2(
        predecessor.publicKey,
        earlier.signature,
        envelope,
      ),
    ).toBe(false);
    expect(() =>
      parseDeviceEnrollmentCommitmentSignedBytesV2(Buffer.from(earlier.framedHex, "hex")),
    ).toThrow();
    expect(() =>
      parseDeviceEnrollmentCommitmentSignedBytesV2(Buffer.concat([bytes, Buffer.of(0, 0)])),
    ).toThrow();
    expect(() => parseDeviceEnrollmentCommitmentSignedBytesV1(bytes)).toThrow();
    expect(() =>
      buildDeviceEnrollmentCommitmentSignedBytesV2({ ...envelope, deviceIdentityCustody: crossed }),
    ).toThrow();
    const custodyFrameHex = (custody: string) =>
      Buffer.concat([Buffer.of(0, custody.length), Buffer.from(custody)]).toString("hex");
    const crossedHex = framedHex.replace(
      custodyFrameHex(envelope.deviceIdentityCustody),
      custodyFrameHex(crossed),
    );
    expect(crossedHex).not.toBe(framedHex);
    expect(() =>
      parseDeviceEnrollmentCommitmentSignedBytesV2(Buffer.from(crossedHex, "hex")),
    ).toThrow();
  });

  test(`commitment v2 ${envelope.platform} refuses invalid custody in both transports`, () => {
    const challenge = { messageType: "enrollment-commitment-challenge", ...envelope };
    const {
      messageType,
      instanceId,
      proofKind,
      method,
      registeredRoute,
      issuedAt,
      expiresAt,
      ...fields
    } = challenge;
    const submission = { ...fields, messageType: "enrollment-commitment-submission", signature };
    const encode = (value: Record<string, unknown>) => Buffer.from(JSON.stringify(value));
    for (const [decode, valid] of [
      [decodeDeviceEnrollmentCommitmentChallengeV2, challenge],
      [decodeDeviceEnrollmentCommitmentSubmissionV2, submission],
    ] as const) {
      expect(decode(encode(valid))).toEqual(valid);
      const { deviceIdentityCustody, ...missing } = valid;
      for (const bad of [
        missing,
        { ...valid, deviceIdentityCustody: crossed },
        { ...valid, deviceIdentityCustody: "state-file-signer-service/v1" },
        { ...valid, deviceIdentityCustody: "unknown" },
        { ...valid, deviceIdentityCustody: null },
        { ...valid, deviceIdentityCustody: "" },
        { ...valid, deviceIdentityCustody: deviceIdentityCustody.toUpperCase() },
        { ...valid, homebrewPrefix: "/home/linuxbrew/alternate" },
        { ...valid, platform: "unknown" },
        { ...valid, protocolVersion: 1 },
      ])
        expect(() => decode(encode(bad))).toThrow();
    }
  });
}

test("commitment v2 applies its limits file", () => {
  const limits = JSON.parse(
    readFileSync(
      new URL("../../schema/device-enrollment-commitment-v2-limits.v1.json", import.meta.url),
      "utf8",
    ),
  );
  expect(deviceEnrollmentCommitmentLimitsV2).toEqual({ protocolVersion: 2, ...limits });
  expect(limits.signedFrames).toBe(deviceEnrollmentCommitmentLimitsV1.signedFrames + 1);
});

test("the generator holds every custody literal to the limits file bound", () => {
  const read = (name: string) =>
    JSON.parse(readFileSync(new URL(`../../schema/${name}`, import.meta.url), "utf8"));
  const limits = read("device-enrollment-commitment-v2-limits.v1.json");
  const schema = read("device-enrollment-commitment.v2.schema.json");
  const longest = "system-keychain-root-helper/v1".length;
  const render = (deviceIdentityCustodyUtf8Bytes: number) =>
    renderEnrollmentCommitmentV2Bindings({ ...limits, deviceIdentityCustodyUtf8Bytes }, schema);
  expect(() => render(longest)).not.toThrow();
  expect(() => render(longest - 1)).toThrow("exceeds its limits file bound");
});
