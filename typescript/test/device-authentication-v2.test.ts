import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { fileURLToPath } from "node:url";

import { describe, expect, it } from "vitest";

import {
  buildDeviceAuthenticationSignedBytesV2,
  decodeDeviceAuthenticationTransportV2,
  decodeDeviceEnrollmentTransportV2,
  parseDeviceAuthenticationSignedBytesV2,
  verifyDeviceAuthenticationSignatureV2,
} from "../src/device-authentication-v2.js";
import {
  deviceAuthenticationLimitsV2,
  endpointUpdateVariantsV1,
} from "../src/device-authentication-v2-generated.js";

describe("device authentication v2", () => {
  it("requires the closed endpoint update variant on claim initiation only", () => {
    const initiation = {
      messageType: "interactive-claim-initiation",
      protocolVersion: deviceAuthenticationLimitsV2.protocolVersion,
      endpointUpdateVariant: "test",
      proposedDeviceName: "Camden Mac mini",
      proposedPlacement: null,
      publicKey:
        "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW" +
        "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU",
    } as const;
    expect(endpointUpdateVariantsV1).toEqual(["test", "production"]);
    expect(decodeDeviceEnrollmentTransportV2(Buffer.from(JSON.stringify(initiation)))).toEqual(
      initiation,
    );
    expect(
      decodeDeviceEnrollmentTransportV2(
        Buffer.from(JSON.stringify({ ...initiation, endpointUpdateVariant: "production" })),
      ),
    ).toEqual({ ...initiation, endpointUpdateVariant: "production" });
    const { endpointUpdateVariant: _variant, ...missing } = initiation;
    for (const candidate of [missing, { ...initiation, endpointUpdateVariant: "development" }]) {
      expect(() =>
        decodeDeviceEnrollmentTransportV2(Buffer.from(JSON.stringify(candidate))),
      ).toThrow(expect.objectContaining({ code: "invalid-transport" }));
    }
  });

  it("uses the checked-in limits source for every generated v2 numeric bound", async () => {
    const source = JSON.parse(
      await readFile(
        fileURLToPath(
          new URL("../../schema/device-authentication-limits.v2.json", import.meta.url),
        ),
        "utf8",
      ),
    ) as Record<string, unknown>;
    expect(deviceAuthenticationLimitsV2).toEqual(source);

    const atLimit = new Uint8Array(deviceAuthenticationLimitsV2.authenticationIngressBytes).fill(
      " ".charCodeAt(0),
    );
    const overLimit = new Uint8Array(
      deviceAuthenticationLimitsV2.authenticationIngressBytes +
        deviceAuthenticationLimitsV2.protocolVersion,
    ).fill(" ".charCodeAt(0));
    expect(() => decodeDeviceAuthenticationTransportV2(atLimit)).not.toThrow(
      expect.objectContaining({ code: "limit-exceeded" }),
    );
    expect(() => decodeDeviceAuthenticationTransportV2(overLimit)).toThrow(
      expect.objectContaining({ code: "limit-exceeded" }),
    );
  });

  it("conforms exactly to each signed-frame vector", async () => {
    const vector = JSON.parse(
      await readFile(
        fileURLToPath(
          new URL("../../vectors/valid/device-authentication-v2.json", import.meta.url),
        ),
        "utf8",
      ),
    ) as {
      readonly envelopes: readonly {
        readonly envelope: Parameters<typeof buildDeviceAuthenticationSignedBytesV2>[0];
        readonly signedBytesHex: string;
        readonly signedBytesSha256Hex: string;
        readonly signature: string;
      }[];
      readonly publicKey: string;
    };
    for (const item of vector.envelopes) {
      const signed = buildDeviceAuthenticationSignedBytesV2(item.envelope);
      expect(Buffer.from(signed).toString("hex"), item.envelope.proofKind).toBe(
        item.signedBytesHex,
      );
      expect(createHash("sha256").update(signed).digest("hex"), item.envelope.proofKind).toBe(
        item.signedBytesSha256Hex,
      );
      expect(parseDeviceAuthenticationSignedBytesV2(signed), item.envelope.proofKind).toEqual(
        item.envelope,
      );
      expect(
        verifyDeviceAuthenticationSignatureV2(vector.publicKey, item.signature, item.envelope),
        item.envelope.proofKind,
      ).toBe(true);
    }
  });
});

describe("device authentication v2 transport", () => {
  const protocolVersion = deviceAuthenticationLimitsV2.protocolVersion;
  const instanceId = "00112233-4455-6677-8899-aabbccddeeff";
  const challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
  const bodyDigest = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
  const publicKey =
    "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW" + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";
  const proof = {
    proofKind: "enrollment-key-possession",
    challenge,
    challengeId: "11223344-5566-7788-99aa-bbccddeeff00",
    deviceId: "10213243-5465-7687-98a9-bacbdcedfe0f",
    keyId: "ffeeddcc-bbaa-9988-7766-554433221100",
    method: "POST",
    registeredRoute: "/agent/v1/enrollment/complete",
    issuedAt: 1785753600,
    challengeExpiresAt: 1785753900,
    bodyDigest,
    instanceId,
  } as const;

  it("requires instanceId in every proof shape and uses it for owner approval", () => {
    const { challengeExpiresAt, ...challengeProof } = proof;
    const authentication = {
      messageType: "proof-challenge",
      protocolVersion,
      ...challengeProof,
      expiresAt: challengeExpiresAt,
    } as const;
    const created = {
      messageType: "interactive-claim-created",
      protocolVersion,
      claimId: "33445566-7788-99aa-bbcc-ddeeff001122",
      claimSecret: challenge,
      locatorCode: "01ABCDEF",
      verificationUri: "https://brewmdm.example/claim/01ABCDEF",
      expiresAt: 1785754200,
      ...proof,
    } as const;
    const ownerApproval = {
      messageType: "owner-approval-projection",
      protocolVersion,
      claimId: created.claimId,
      locatorCode: created.locatorCode,
      instanceId,
      deviceId: proof.deviceId,
      keyId: proof.keyId,
      keyFingerprint: bodyDigest,
      approvedDeviceName: "Camden Mac mini",
      approvedPlacement: "lab/camden",
      expiresAt: created.expiresAt,
    } as const;

    expect(
      decodeDeviceAuthenticationTransportV2(Buffer.from(JSON.stringify(authentication))),
    ).toEqual(authentication);
    expect(decodeDeviceEnrollmentTransportV2(Buffer.from(JSON.stringify(created)))).toEqual(
      created,
    );
    expect(decodeDeviceEnrollmentTransportV2(Buffer.from(JSON.stringify(ownerApproval)))).toEqual(
      ownerApproval,
    );

    const { instanceId: _authenticationInstanceId, ...authenticationWithoutInstanceId } =
      authentication;
    const { instanceId: _createdInstanceId, ...createdWithoutInstanceId } = created;
    const { instanceId: _ownerApprovalInstanceId, ...ownerApprovalWithoutInstanceId } =
      ownerApproval;
    expect(() =>
      decodeDeviceAuthenticationTransportV2(
        Buffer.from(JSON.stringify(authenticationWithoutInstanceId)),
      ),
    ).toThrow();
    for (const message of [
      createdWithoutInstanceId,
      ownerApprovalWithoutInstanceId,
      { ...ownerApproval, organizationId: instanceId },
    ]) {
      expect(() =>
        decodeDeviceEnrollmentTransportV2(Buffer.from(JSON.stringify(message))),
      ).toThrow();
    }
  });

  it("rejects duplicate and unknown keys before accepting transport JSON", () => {
    const duplicate = `{"messageType":"proof-challenge","messageType":"proof-challenge","protocolVersion":${protocolVersion}}`;
    expect(() => decodeDeviceAuthenticationTransportV2(Buffer.from(duplicate))).toThrow(
      expect.objectContaining({ code: "duplicate-key" }),
    );
    expect(() =>
      decodeDeviceEnrollmentTransportV2(
        Buffer.from(
          JSON.stringify({
            messageType: "interactive-claim-initiation",
            protocolVersion,
            endpointUpdateVariant: "test",
            proposedDeviceName: "Camden Mac mini",
            proposedPlacement: null,
            publicKey,
            unknown: true,
          }),
        ),
      ),
    ).toThrow(expect.objectContaining({ code: "invalid-transport" }));
    const { challengeExpiresAt, ...challengeProof } = proof;
    expect(() =>
      decodeDeviceAuthenticationTransportV2(
        Buffer.from(
          JSON.stringify({
            messageType: "proof-challenge",
            protocolVersion,
            ...challengeProof,
            challenge: `${challenge.slice(0, -1)}=`,
            expiresAt: challengeExpiresAt,
          }),
        ),
      ),
    ).toThrow(expect.objectContaining({ code: "invalid-transport" }));
  });

  it("requires the raw challenge in compact proof submissions", () => {
    const submission = {
      messageType: "proof-submission",
      protocolVersion,
      challenge,
      challengeId: proof.challengeId,
      deviceId: proof.deviceId,
      keyId: proof.keyId,
      bodyDigest,
      signature:
        "kxG4oPi4phkLPPVGB5HN1d1YIlkqPn72m8EWuS274YNGTQkLoaBQPy5DDjZmu9nXmjMBKLvAr0y_5Wti36DjqQ",
    } as const;
    expect(decodeDeviceAuthenticationTransportV2(Buffer.from(JSON.stringify(submission)))).toEqual(
      submission,
    );
    const { challenge: _challenge, ...withoutChallenge } = submission;
    expect(() =>
      decodeDeviceAuthenticationTransportV2(Buffer.from(JSON.stringify(withoutChallenge))),
    ).toThrow(expect.objectContaining({ code: "invalid-transport" }));
  });

  it("consumes every v2 malformed-frame and instance identity vector", async () => {
    const invalid = JSON.parse(
      await readFile(
        fileURLToPath(
          new URL("../../vectors/invalid/device-authentication-v2.json", import.meta.url),
        ),
        "utf8",
      ),
    ) as { readonly cases: readonly Record<string, unknown>[] };
    const { challengeExpiresAt, ...challengeProof } = proof;
    const authentication = {
      messageType: "proof-challenge",
      protocolVersion,
      ...challengeProof,
      expiresAt: challengeExpiresAt,
    } as const;
    const enrollment = {
      messageType: "claim-consumption-challenge",
      protocolVersion,
      claimId: "33445566-7788-99aa-bbcc-ddeeff001122",
      ...proof,
    } as const;
    const ownerApproval = {
      messageType: "owner-approval-projection",
      protocolVersion,
      claimId: enrollment.claimId,
      locatorCode: "01ABCDEF",
      instanceId,
      deviceId: proof.deviceId,
      keyId: proof.keyId,
      keyFingerprint: bodyDigest,
      approvedDeviceName: "Camden Mac mini",
      approvedPlacement: null,
      expiresAt: 1785754200,
    } as const;
    const signedBaseline = buildDeviceAuthenticationSignedBytesV2(authentication);
    for (const vector of invalid.cases) {
      const operation = String(vector.operation);
      if (operation === "decode-base64url") {
        expect(() =>
          decodeDeviceAuthenticationTransportV2(
            Buffer.from(JSON.stringify({ ...authentication, challenge: vector.value })),
          ),
        ).toThrow();
      } else if (operation === "validate-public-key") {
        expect(() =>
          decodeDeviceEnrollmentTransportV2(
            Buffer.from(
              JSON.stringify({
                messageType: "interactive-claim-initiation",
                protocolVersion,
                endpointUpdateVariant: "test",
                proposedDeviceName: "Mac",
                proposedPlacement: null,
                publicKey: vector.value,
              }),
            ),
          ),
        ).toThrow();
      } else if (operation === "validate-signature") {
        expect(() =>
          decodeDeviceAuthenticationTransportV2(
            Buffer.from(
              JSON.stringify({
                messageType: "proof-submission",
                protocolVersion,
                challenge,
                challengeId: proof.challengeId,
                deviceId: proof.deviceId,
                keyId: proof.keyId,
                signature: vector.value,
                bodyDigest,
              }),
            ),
          ),
        ).toThrow();
      } else if (operation === "parse-signed-bytes") {
        const malformedFrame = vector.valueHex;
        if (typeof malformedFrame !== "string") throw new Error("missing malformed frame bytes");
        expect(() =>
          parseDeviceAuthenticationSignedBytesV2(Buffer.from(malformedFrame, "hex")),
        ).toThrow();
      } else if (operation === "substitute") {
        const candidate = { ...authentication, [String(vector.field)]: vector.value };
        try {
          expect(
            Buffer.from(buildDeviceAuthenticationSignedBytesV2(candidate)).equals(signedBaseline),
          ).toBe(false);
        } catch (error) {
          expect(error).toBeInstanceOf(Error);
        }
      } else if (operation === "expiry-equality") {
        expect(() =>
          buildDeviceAuthenticationSignedBytesV2({
            ...authentication,
            expiresAt: authentication.issuedAt,
          }),
        ).toThrow();
      } else if (
        operation === "decode-authentication-raw" ||
        operation === "decode-enrollment-raw"
      ) {
        const source = vector.source as Record<string, unknown>;
        let bytes: Uint8Array;
        if (source.kind === "raw-file") {
          bytes = await readFile(
            fileURLToPath(new URL(`../../vectors/invalid/${String(source.file)}`, import.meta.url)),
          );
        } else if (source.kind === "hex-bytes") {
          bytes = Buffer.from(String(source.hex), "hex");
        } else if (source.kind === "inline-text") {
          bytes = Buffer.from(String(source.text), "utf8");
        } else if (source.kind === "generated-spaces") {
          bytes = new Uint8Array(Number(source.encodedBytes)).fill(0x20);
        } else if (source.kind === "nested-arrays") {
          bytes = Buffer.from(
            `${"[".repeat(Number(source.depth))}null${"]".repeat(Number(source.depth))}`,
          );
        } else if (source.kind === "flat-zero-array") {
          bytes = Buffer.from(`[${Array(Number(source.scalarNodes)).fill("0").join(",")}]`);
        } else {
          throw new Error(`unknown raw source: ${String(source.kind)}`);
        }
        const decode =
          operation === "decode-authentication-raw"
            ? decodeDeviceAuthenticationTransportV2
            : decodeDeviceEnrollmentTransportV2;
        expect(() => decode(bytes)).toThrow(
          expect.objectContaining({ code: vector.expectedError }),
        );
      } else if (operation === "reject-verification-uri") {
        const created = {
          messageType: "interactive-claim-created",
          protocolVersion,
          claimId: enrollment.claimId,
          claimSecret: challenge,
          locatorCode: "01ABCDEF",
          verificationUri: vector.value,
          expiresAt: proof.challengeExpiresAt,
          ...proof,
        };
        expect(() =>
          decodeDeviceEnrollmentTransportV2(Buffer.from(JSON.stringify(created))),
        ).toThrow(expect.objectContaining({ code: vector.expectedError }));
      } else if (operation === "mutate-instance-id") {
        if (typeof vector.instanceId !== "string")
          throw new Error("missing mutated instance identity");
        expect(
          verifyDeviceAuthenticationSignatureV2(
            publicKey,
            "kxG4oPi4phkLPPVGB5HN1d1YIlkqPn72m8EWuS274YNGTQkLoaBQPy5DDjZmu9nXmjMBKLvAr0y_5Wti36DjqQ",
            { ...authentication, instanceId: vector.instanceId },
          ),
        ).toBe(false);
      } else if (operation === "reject-authentication-transport") {
        const { instanceId: _instanceId, ...withoutInstanceId } = authentication;
        expect(() =>
          decodeDeviceAuthenticationTransportV2(Buffer.from(JSON.stringify(withoutInstanceId))),
        ).toThrow();
      } else if (operation === "reject-enrollment-proof-transport") {
        const { instanceId: _instanceId, ...withoutInstanceId } = enrollment;
        expect(() =>
          decodeDeviceEnrollmentTransportV2(Buffer.from(JSON.stringify(withoutInstanceId))),
        ).toThrow();
      } else if (operation === "reject-owner-projection-transport") {
        const { instanceId: _instanceId, ...withoutInstanceId } = ownerApproval;
        expect(() =>
          decodeDeviceEnrollmentTransportV2(
            Buffer.from(JSON.stringify({ ...withoutInstanceId, organizationId: instanceId })),
          ),
        ).toThrow();
      } else if (operation === "duplicate-authentication-key") {
        const text = JSON.stringify(authentication).replace(
          '"instanceId":"00112233-4455-6677-8899-aabbccddeeff",',
          '"instanceId":"00112233-4455-6677-8899-aabbccddeeff","instanceId":"00112233-4455-6677-8899-aabbccddeeff",',
        );
        expect(() => decodeDeviceAuthenticationTransportV2(Buffer.from(text))).toThrow(
          expect.objectContaining({ code: "duplicate-key" }),
        );
      } else {
        throw new Error(`unknown v2 invalid vector operation: ${operation}`);
      }
    }
  });
});
