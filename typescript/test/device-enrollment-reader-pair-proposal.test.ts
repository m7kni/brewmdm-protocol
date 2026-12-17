import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  buildDeviceEnrollmentCommitmentSignedBytesV1,
  decodeDeviceEnrollmentCommitmentChallengeV1,
  decodeDeviceEnrollmentPlatformPrefixProposalV1,
  decodeDeviceEnrollmentPlatformPrefixProposalV2,
  decodePairedProposal,
  DeviceEnrollmentCommitmentProtocolError,
  encodePairedProposal,
  matchPairedCommitment,
  pairedProposalDigest,
  type DeviceEnrollmentCommitmentSignedEnvelopeV1,
  type DeviceEnrollmentReaderPairProposalV1,
} from "../src/index.js";

async function vector() {
  return JSON.parse(
    await readFile(
      new URL(
        "../../vectors/valid/device-enrollment-reader-pair-proposal-v1.json",
        import.meta.url,
      ),
      "utf8",
    ),
  ) as {
    expected: DeviceEnrollmentReaderPairProposalV1;
    pairedEnvelope: DeviceEnrollmentCommitmentSignedEnvelopeV1;
    paired: { raw: string; signedBytesSha256: string };
    ordinary: { raw: string; bodyDigest: string; signedBytesSha256: string };
    custodyV2Raw: string;
    invalidUtf8Prefix: number[];
    refusals: { name: string; from: string; to: string }[];
  };
}

function checkFrame(envelope: DeviceEnrollmentCommitmentSignedEnvelopeV1, expected: string) {
  const challenge = { messageType: "enrollment-commitment-challenge", ...envelope };
  expect(
    decodeDeviceEnrollmentCommitmentChallengeV1(Buffer.from(JSON.stringify(challenge))),
  ).toEqual(challenge);
  const bytes = buildDeviceEnrollmentCommitmentSignedBytesV1(envelope);
  expect(createHash("sha256").update(bytes).digest("hex")).toBe(expected);
}

describe("passive device enrollment reader pair proposal", () => {
  it("matches the paired bytes and existing v1 frame without reclassifying ordinary bytes", async () => {
    const v = await vector();
    const paired = Buffer.from(v.paired.raw);
    expect(decodePairedProposal(paired)).toEqual(v.expected);
    expect(Buffer.from(encodePairedProposal(v.expected))).toEqual(paired);
    expect(pairedProposalDigest(paired)).toBe(v.pairedEnvelope.bodyDigest);
    expect(() => matchPairedCommitment(paired, v.pairedEnvelope, v.expected)).not.toThrow();
    checkFrame(v.pairedEnvelope, v.paired.signedBytesSha256);

    const ordinary = Buffer.from(v.ordinary.raw);
    expect(decodeDeviceEnrollmentPlatformPrefixProposalV1(ordinary)).toEqual({
      platform: "macos",
      homebrewPrefix: "/opt/homebrew",
    });
    expect(() =>
      decodeDeviceEnrollmentPlatformPrefixProposalV2(Buffer.from(v.custodyV2Raw)),
    ).not.toThrow();
    expect(() => decodeDeviceEnrollmentPlatformPrefixProposalV1(paired)).toThrow();
    expect(() => decodeDeviceEnrollmentPlatformPrefixProposalV2(paired)).toThrow();
    const bodyDigest = createHash("sha256").update(ordinary).digest("base64url");
    expect(bodyDigest).toBe(v.ordinary.bodyDigest);
    const ordinaryEnvelope = { ...v.pairedEnvelope, bodyDigest };
    checkFrame(ordinaryEnvelope, v.ordinary.signedBytesSha256);
    expect(() => matchPairedCommitment(ordinary, ordinaryEnvelope, v.expected)).toThrow(
      DeviceEnrollmentCommitmentProtocolError,
    );
  });

  it("refuses to decode, hash or match noncanonical or legacy bytes", async () => {
    const v = await vector();
    const refuse = (raw: Uint8Array, name: string) => {
      expect(() => decodePairedProposal(raw), name).toThrow(
        DeviceEnrollmentCommitmentProtocolError,
      );
      expect(() => pairedProposalDigest(raw), name).toThrow(
        DeviceEnrollmentCommitmentProtocolError,
      );
      const bodyDigest = createHash("sha256").update(raw).digest("base64url");
      const envelope = { ...v.pairedEnvelope, bodyDigest };
      expect(() => matchPairedCommitment(raw, envelope, v.expected), name).toThrow(
        DeviceEnrollmentCommitmentProtocolError,
      );
    };
    for (const { name, from, to } of v.refusals) {
      expect(v.paired.raw.split(from), name).toHaveLength(2);
      expect(to, name).not.toBe(from);
      refuse(Buffer.from(v.paired.raw.replace(from, () => to)), name);
    }
    refuse(Buffer.concat([Buffer.from(v.invalidUtf8Prefix), Buffer.from(v.paired.raw)]), "UTF-8");
    refuse(Buffer.from(v.ordinary.raw), "ordinary v1");
    refuse(Buffer.from(v.custodyV2Raw), "custody v2");
  });

  it("requires the independently held UUIDs and matching envelope coordinates", async () => {
    const v = await vector();
    const raw = Buffer.from(v.paired.raw);
    const other = "00112233-4455-6677-8899-aabbccddeefe";
    for (const field of [
      "authenticationGeneration",
      "claimId",
      "deviceId",
      "enrolmentId",
      "instanceId",
      "keyId",
    ]) {
      expect(
        () => matchPairedCommitment(raw, v.pairedEnvelope, { ...v.expected, [field]: other }),
        field,
      ).toThrow(DeviceEnrollmentCommitmentProtocolError);
    }
    expect(() =>
      matchPairedCommitment(raw, v.pairedEnvelope, {} as DeviceEnrollmentReaderPairProposalV1),
    ).toThrow(DeviceEnrollmentCommitmentProtocolError);
    for (const claimId of [
      "",
      "00000000-0000-0000-0000-000000000000",
      other.toUpperCase(),
      `${other}\n`,
    ]) {
      expect(() => encodePairedProposal({ ...v.expected, claimId })).toThrow(
        DeviceEnrollmentCommitmentProtocolError,
      );
    }
    const alterations: Partial<
      Omit<DeviceEnrollmentCommitmentSignedEnvelopeV1, "protocolVersion"> & {
        protocolVersion: number;
      }
    >[] = [
      { protocolVersion: 2 },
      { instanceId: other },
      { deviceId: other },
      { keyId: other },
      { homebrewPrefix: "/opt/other" },
      { platform: "linux", homebrewPrefix: "/home/linuxbrew/.linuxbrew" },
      { bodyDigest: v.ordinary.bodyDigest },
      { expectedPolicyKeyEpoch: null },
    ];
    for (const alteration of alterations) {
      const envelope = {
        ...v.pairedEnvelope,
        ...alteration,
      } as DeviceEnrollmentCommitmentSignedEnvelopeV1;
      expect(
        () => matchPairedCommitment(raw, envelope, v.expected),
        JSON.stringify(alteration),
      ).toThrow(DeviceEnrollmentCommitmentProtocolError);
    }
  });
});
