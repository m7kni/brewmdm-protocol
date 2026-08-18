import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  buildDeviceEnrollmentCommitmentSignedBytesV1,
  decodeDeviceEnrollmentCommitmentChallengeV1,
  decodeDeviceEnrollmentCommitmentSubmissionV1,
  decodeDeviceEnrollmentPlatformPrefixProposalV1,
  parseDeviceEnrollmentCommitmentSignedBytesV1,
  verifyDeviceEnrollmentCommitmentSignatureV1,
  type DeviceEnrollmentCommitmentSignedEnvelopeV1,
} from "../src/index.js";

async function vector() {
  return JSON.parse(
    await readFile(
      new URL("../../vectors/valid/device-enrollment-commitment-v1.json", import.meta.url),
      "utf8",
    ),
  ) as {
    publicKey: string;
    cases: {
      envelope: DeviceEnrollmentCommitmentSignedEnvelopeV1;
      framedHex: string;
      signedBytesSha256: string;
      signature: string;
    }[];
  };
}

describe("device enrollment commitment v1", () => {
  it("matches both nullable epoch vectors and genuine signatures", async () => {
    const value = await vector();
    for (const item of value.cases) {
      const bytes = buildDeviceEnrollmentCommitmentSignedBytesV1(item.envelope);
      expect(Buffer.from(bytes).toString("hex")).toBe(item.framedHex);
      expect(createHash("sha256").update(bytes).digest("hex")).toBe(item.signedBytesSha256);
      expect(parseDeviceEnrollmentCommitmentSignedBytesV1(bytes)).toEqual(item.envelope);
      expect(
        verifyDeviceEnrollmentCommitmentSignatureV1(value.publicKey, item.signature, item.envelope),
      ).toBe(true);
    }
  });

  it("rejects every signed frame substitution", async () => {
    const value = await vector();
    const item = value.cases[0]!;
    const substitutions: Partial<DeviceEnrollmentCommitmentSignedEnvelopeV1>[] = [
      { instanceId: "10112233-4455-6677-8899-aabbccddeeff" },
      { challenge: "AQECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8" },
      { challengeId: "21223344-5566-7788-99aa-bbccddeeff00" },
      { deviceId: "32334455-6677-8899-aabb-ccddeeff0011" },
      { keyId: "43445566-7788-99aa-bbcc-ddeeff001122" },
      { deviceAuthorityVersion: 8 },
      { expectedPolicyKeyEpoch: 4 },
      { expectedPolicyKeyEpoch: null },
      { platform: "linux", homebrewPrefix: "/home/linuxbrew/.linuxbrew" },
      { issuedAt: item.envelope.issuedAt + 1 },
      { expiresAt: item.envelope.expiresAt + 1 },
      { bodyDigest: "MCEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8" },
    ];
    for (const substitution of substitutions)
      expect(
        verifyDeviceEnrollmentCommitmentSignatureV1(value.publicKey, item.signature, {
          ...item.envelope,
          ...substitution,
        }),
      ).toBe(false);
    const linuxItem = value.cases[1];
    if (linuxItem === undefined) throw new Error("missing Linux commitment vector");
    expect(
      verifyDeviceEnrollmentCommitmentSignatureV1(value.publicKey, linuxItem.signature, {
        ...linuxItem.envelope,
        homebrewPrefix: "/home/linuxbrew/alternative",
      }),
    ).toBe(false);
  });

  it("strictly decodes closed transports and rejects duplicate or noncanonical null values", async () => {
    const value = await vector();
    const item = value.cases[1]!;
    const challenge = { messageType: "enrollment-commitment-challenge", ...item.envelope };
    expect(
      decodeDeviceEnrollmentCommitmentChallengeV1(Buffer.from(JSON.stringify(challenge))),
    ).toEqual(challenge);
    const submission = {
      messageType: "enrollment-commitment-submission",
      protocolVersion: 1,
      challenge: item.envelope.challenge,
      challengeId: item.envelope.challengeId,
      deviceId: item.envelope.deviceId,
      keyId: item.envelope.keyId,
      deviceAuthorityVersion: item.envelope.deviceAuthorityVersion,
      expectedPolicyKeyEpoch: null,
      platform: item.envelope.platform,
      homebrewPrefix: item.envelope.homebrewPrefix,
      bodyDigest: item.envelope.bodyDigest,
      signature: item.signature,
    };
    expect(
      decodeDeviceEnrollmentCommitmentSubmissionV1(Buffer.from(JSON.stringify(submission))),
    ).toEqual(submission);
    const duplicate = await readFile(
      new URL(
        "../../vectors/invalid/device-enrollment-commitment-duplicate-key.raw",
        import.meta.url,
      ),
    );
    expect(() => decodeDeviceEnrollmentCommitmentSubmissionV1(duplicate)).toThrow();
    for (const invalid of [
      { ...submission, expectedPolicyKeyEpoch: 0 },
      { ...submission, expectedPolicyKeyEpoch: "" },
      { ...submission, platform: "other" },
      { ...submission, homebrewPrefix: "opt/homebrew" },
      { ...submission, extra: true },
    ])
      expect(() =>
        decodeDeviceEnrollmentCommitmentSubmissionV1(Buffer.from(JSON.stringify(invalid))),
      ).toThrow();
  });

  it("strictly decodes proposal vectors and enforces the UTF-8 byte bound", async () => {
    const vectors = JSON.parse(
      await readFile(
        new URL(
          "../../vectors/valid/device-enrollment-platform-prefix-proposal-v1.json",
          import.meta.url,
        ),
        "utf8",
      ),
    ) as {
      valid: { platform: "macos" | "linux"; homebrewPrefix: string }[];
      invalid: Record<string, unknown>[];
    };
    for (const value of vectors.valid)
      expect(
        decodeDeviceEnrollmentPlatformPrefixProposalV1(Buffer.from(JSON.stringify(value))),
      ).toEqual(value);
    for (const value of vectors.invalid)
      expect(() =>
        decodeDeviceEnrollmentPlatformPrefixProposalV1(Buffer.from(JSON.stringify(value))),
      ).toThrow();
    expect(() =>
      decodeDeviceEnrollmentPlatformPrefixProposalV1(
        Buffer.from(
          JSON.stringify({ platform: "linux", homebrewPrefix: `/home/${"é".repeat(510)}` }),
        ),
      ),
    ).toThrow();
  });
});
