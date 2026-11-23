import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { deviceLifecycleLimitsV1 } from "../src/device-lifecycle-limits-v1-generated.js";
import {
  buildDeviceLifecycleSignedBytesV1,
  computeDeviceLifecycleKeyFingerprintV1,
  type DeviceLifecycleSignedEnvelopeV1,
  decodeDeviceKeyRotationTransportV1,
  decodeDeviceReEnrollmentTransportV1,
  isDeviceLifecycleProofFreshV1,
  parseDeviceLifecycleSignedBytesV1,
  validateDeviceKeyRotationChallengePairV1,
  verifyDeviceLifecycleSignatureV1,
} from "../src/device-lifecycle.js";
import {
  decodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "../src/device-authentication.js";

interface EnvelopeVector {
  readonly id: string;
  readonly envelope: DeviceLifecycleSignedEnvelopeV1;
  readonly signedBytesHex: string;
  readonly signedBytesSha256Hex: string;
  readonly signature: string;
  readonly frames: ReadonlyArray<{ readonly name: string; readonly length: number }>;
}

interface ValidVectors {
  readonly domain: string;
  readonly currentPublicKey: string;
  readonly proposedPublicKey: string;
  readonly proposedKeyFingerprint: string;
  readonly messages: Readonly<Record<string, Readonly<Record<string, unknown>>>>;
  readonly envelopes: readonly EnvelopeVector[];
}

const vectors = JSON.parse(
  readFileSync(resolve(process.cwd(), "vectors/device-lifecycle-v1.json"), "utf8"),
) as ValidVectors;
const byId = new Map(vectors.envelopes.map((vector) => [vector.id, vector]));

function requiredVector(id: string): EnvelopeVector {
  const vector = byId.get(id);
  if (vector === undefined) throw new Error(`missing lifecycle vector ${id}`);
  return vector;
}

describe("device lifecycle v1 signed envelope", () => {
  it("builds and parses exactly 17 fixed-order frames from literal shared bytes", () => {
    expect(vectors.domain).toBe("brewmdm.device-lifecycle");
    for (const vector of vectors.envelopes) {
      expect(vector.frames).toHaveLength(17);
      const bytes = buildDeviceLifecycleSignedBytesV1(vector.envelope);
      expect(Buffer.from(bytes).toString("hex"), vector.id).toBe(vector.signedBytesHex);
      expect(parseDeviceLifecycleSignedBytesV1(bytes), vector.id).toEqual(vector.envelope);
      expect(createHash("sha256").update(bytes).digest("hex"), vector.id).toBe(
        vector.signedBytesSha256Hex,
      );
    }
  });

  it("verifies each genuine low-S proof only with its stage-authorized key", () => {
    for (const vector of vectors.envelopes) {
      const publicKey =
        vector.envelope.proofKind === "device-key-rotation-authorize"
          ? vectors.currentPublicKey
          : vectors.proposedPublicKey;
      expect(() => validateP256PublicKeyV1(publicKey)).not.toThrow();
      expect(() => validateP1363SignatureV1(vector.signature)).not.toThrow();
      expect(
        verifyDeviceLifecycleSignatureV1(publicKey, vector.signature, vector.envelope),
        vector.id,
      ).toBe(true);
    }

    const possession = requiredVector("rotation-possession");
    expect(
      verifyDeviceLifecycleSignatureV1(
        vectors.currentPublicKey,
        possession.signature,
        possession.envelope,
      ),
    ).toBe(false);
  });

  it("derives the proposed-key fingerprint from the exact 65-byte SEC1 key", () => {
    expect(computeDeviceLifecycleKeyFingerprintV1(vectors.proposedPublicKey)).toBe(
      vectors.proposedKeyFingerprint,
    );
    expect(
      decodeCanonicalBase64urlV1(
        computeDeviceLifecycleKeyFingerprintV1(vectors.proposedPublicKey),
        32,
      ),
    ).toHaveLength(32);
  });

  it("binds both stages to the exact stored initiation bytes, never completion signatures", () => {
    const rotationDigest = createHash("sha256")
      .update(Buffer.from(JSON.stringify(vectors.messages.rotationInitiation)))
      .digest("base64url");
    expect(requiredVector("rotation-authorize").envelope.bodyDigest).toBe(rotationDigest);
    expect(requiredVector("rotation-possession").envelope.bodyDigest).toBe(rotationDigest);

    const reEnrollmentDigest = createHash("sha256")
      .update(Buffer.from(JSON.stringify(vectors.messages.reEnrollmentInitiation)))
      .digest("base64url");
    expect(requiredVector("re-enrollment-possession").envelope.bodyDigest).toBe(reEnrollmentDigest);
    expect(requiredVector("re-enrollment-completion").envelope.bodyDigest).toBe(reEnrollmentDigest);
  });

  it("requires distinct rotation challenges with every shared binding identical", () => {
    const authorize = requiredVector("rotation-authorize").envelope;
    const possession = requiredVector("rotation-possession").envelope;
    expect(() => validateDeviceKeyRotationChallengePairV1(authorize, possession)).not.toThrow();
    expect(() =>
      validateDeviceKeyRotationChallengePairV1(authorize, {
        ...possession,
        expectedGeneration: possession.expectedGeneration + 1,
      }),
    ).toThrow();
    expect(() =>
      validateDeviceKeyRotationChallengePairV1(authorize, {
        ...possession,
        challenge: authorize.challenge,
        challengeId: authorize.challengeId,
      }),
    ).toThrow();
  });

  it("enforces tenant-neutral possession, selected-device completion, routes, and five minutes", () => {
    const possession = requiredVector("re-enrollment-possession").envelope;
    const completion = requiredVector("re-enrollment-completion").envelope;
    expect(possession.deviceId).toBe("00000000-0000-0000-0000-000000000000");
    expect(possession.currentKeyId).toBe("00000000-0000-0000-0000-000000000000");
    expect(possession.expectedAuthorityVersion).toBe(0);
    expect(possession.expectedGeneration).toBe(0);
    expect(completion.deviceId).not.toBe(possession.deviceId);
    expect(completion.currentKeyId).not.toBe(possession.currentKeyId);

    for (const invalid of [
      { ...possession, deviceId: completion.deviceId },
      { ...completion, currentKeyId: possession.currentKeyId },
      { ...completion, registeredRoute: "/agent/v1/device-key-rotation/complete" },
      { ...completion, expiresAt: completion.expiresAt + 1 },
    ]) {
      expect(() => buildDeviceLifecycleSignedBytesV1(invalid)).toThrow();
    }
  });

  it("allows zero structural authority counters outside tenant-neutral possession", () => {
    const rotation = requiredVector("rotation-authorize").envelope;
    expect(() =>
      buildDeviceLifecycleSignedBytesV1({
        ...rotation,
        expectedAuthorityVersion: 0,
        expectedGeneration: 0,
      }),
    ).not.toThrow();
  });

  it("uses a half-open server freshness interval", () => {
    const envelope = requiredVector("rotation-authorize").envelope;
    expect(isDeviceLifecycleProofFreshV1(envelope, envelope.issuedAt)).toBe(true);
    expect(isDeviceLifecycleProofFreshV1(envelope, envelope.expiresAt - 1)).toBe(true);
    expect(isDeviceLifecycleProofFreshV1(envelope, envelope.expiresAt)).toBe(false);
  });
});

describe("device lifecycle v1 strict transport", () => {
  it("accepts every closed valid rotation and re-enrollment message", () => {
    for (const [id, message] of Object.entries(vectors.messages)) {
      const bytes = Buffer.from(JSON.stringify(message));
      const decode = id.startsWith("reEnrollment")
        ? decodeDeviceReEnrollmentTransportV1
        : decodeDeviceKeyRotationTransportV1;
      expect(decode(bytes), id).toEqual(message);
    }
  });

  it("rejects unknown members, claim secrets in JSON, and credential replay with a session", () => {
    const initiation = vectors.messages.reEnrollmentInitiation;
    expect(() =>
      decodeDeviceReEnrollmentTransportV1(
        Buffer.from(JSON.stringify({ ...initiation, claimSecret: "not-json-authority" })),
      ),
    ).toThrow();
    const replay = vectors.messages.rotationReplay;
    expect(() =>
      decodeDeviceKeyRotationTransportV1(
        Buffer.from(
          JSON.stringify({ ...replay, session: vectors.messages.rotationIssued?.session }),
        ),
      ),
    ).toThrow();
  });

  it("requires claim expiry exactly ten minutes after its possession proof issuance", () => {
    const claim = vectors.messages.reEnrollmentClaimCreated;
    if (claim === undefined) throw new Error("missing re-enrollment claim fixture");
    const proof = claim.possessionProof as Readonly<Record<string, unknown>>;
    expect(Number(claim.expiresAt) - Number(proof.issuedAt)).toBe(600);
    for (const expiresAt of [Number(proof.issuedAt) + 599, Number(proof.issuedAt) + 601]) {
      expect(() =>
        decodeDeviceReEnrollmentTransportV1(Buffer.from(JSON.stringify({ ...claim, expiresAt }))),
      ).toThrow();
    }
  });

  it("consumes every shared malformed encoding and substitution vector", () => {
    const invalid = JSON.parse(
      readFileSync(resolve(process.cwd(), "vectors/device-lifecycle-invalid-v1.json"), "utf8"),
    ) as { cases: Array<Record<string, unknown>> };
    for (const vectorCase of invalid.cases) {
      const id = String(vectorCase.id);
      const operation = String(vectorCase.operation);
      const source = (): EnvelopeVector => requiredVector(String(vectorCase.sourceEnvelope));
      if (operation === "decode-base64url") {
        expect(() =>
          decodeCanonicalBase64urlV1(
            String(vectorCase.value),
            Number(vectorCase.expectedByteCount),
          ),
        ).toThrow();
      } else if (operation === "validate-public-key") {
        expect(() => validateP256PublicKeyV1(String(vectorCase.value))).toThrow();
      } else if (operation === "validate-signature") {
        expect(() => validateP1363SignatureV1(String(vectorCase.value))).toThrow();
      } else if (operation === "parse-signed-bytes") {
        let bytes = Buffer.from(source().signedBytesHex, "hex");
        if (vectorCase.dropBytes !== undefined)
          bytes = bytes.subarray(0, -Number(vectorCase.dropBytes));
        if (vectorCase.appendHex !== undefined)
          bytes = Buffer.concat([bytes, Buffer.from(String(vectorCase.appendHex), "hex")]);
        expect(() => parseDeviceLifecycleSignedBytesV1(bytes), id).toThrow();
      } else if (operation === "verify-wrong-key") {
        expect(
          verifyDeviceLifecycleSignatureV1(
            vectors.currentPublicKey,
            source().signature,
            source().envelope,
          ),
          id,
        ).toBe(false);
      } else if (operation === "substitute") {
        const candidate = {
          ...source().envelope,
          [String(vectorCase.field)]: vectorCase.value,
        } as DeviceLifecycleSignedEnvelopeV1;
        try {
          expect(
            verifyDeviceLifecycleSignatureV1(
              source().envelope.proofKind === "device-key-rotation-authorize"
                ? vectors.currentPublicKey
                : vectors.proposedPublicKey,
              source().signature,
              candidate,
            ),
            id,
          ).toBe(false);
        } catch (error) {
          expect(error, id).toBeInstanceOf(Error);
        }
      } else if (operation === "expiry-equality") {
        expect(() =>
          buildDeviceLifecycleSignedBytesV1({
            ...source().envelope,
            expiresAt: source().envelope.issuedAt,
          }),
        ).toThrow();
      } else if (operation === "reject-verification-uri") {
        const claim = {
          ...vectors.messages.reEnrollmentClaimCreated,
          verificationUri: vectorCase.value,
        };
        try {
          decodeDeviceReEnrollmentTransportV1(Buffer.from(JSON.stringify(claim)));
          throw new Error("expected verification URI rejection");
        } catch (error) {
          expect(error, id).toMatchObject({ code: vectorCase.expectedError });
        }
      } else if (operation.startsWith("decode-")) {
        const rawSource = vectorCase.source as Record<string, unknown>;
        let bytes: Uint8Array;
        if (rawSource.kind === "raw-file") {
          bytes = readFileSync(resolve(process.cwd(), "vectors", String(rawSource.file)));
        } else if (rawSource.kind === "hex-bytes") {
          bytes = Buffer.from(String(rawSource.hex), "hex");
        } else if (rawSource.kind === "generated-spaces") {
          bytes = new Uint8Array(Number(rawSource.encodedBytes)).fill(0x20);
        } else if (rawSource.kind === "nested-arrays") {
          const depth = Number(rawSource.depth);
          bytes = Buffer.from(`${"[".repeat(depth)}null${"]".repeat(depth)}`);
        } else if (rawSource.kind === "flat-zero-array") {
          bytes = Buffer.from(`[${Array(Number(rawSource.scalarNodes)).fill("0").join(",")}]`);
        } else {
          throw new Error(`unknown raw vector ${id}`);
        }
        const decode =
          operation === "decode-rotation-raw"
            ? decodeDeviceKeyRotationTransportV1
            : decodeDeviceReEnrollmentTransportV1;
        try {
          decode(bytes);
          throw new Error("expected strict transport rejection");
        } catch (error) {
          expect(error, id).toMatchObject({ code: vectorCase.expectedError });
        }
      } else {
        throw new Error(`unknown invalid vector operation ${operation}`);
      }
    }
  });
});

describe("device-lifecycle generated limits", () => {
  it("equal the limits file", () => {
    const source = JSON.parse(
      readFileSync(
        resolve(import.meta.dirname, "../../schema/device-lifecycle-limits.v1.json"),
        "utf8",
      ),
    ) as Record<string, number>;
    expect(deviceLifecycleLimitsV1).toEqual(source);
  });
});

function codeOf(run: () => unknown): string | undefined {
  try {
    run();
  } catch (error) {
    return (error as { code?: string }).code;
  }
  return undefined;
}

const encodeText = (text: string): Uint8Array => new TextEncoder().encode(text);

const limits = deviceLifecycleLimitsV1;

describe("v1 decoders apply the limits file values", () => {
  const cases = [
    ["rotation", decodeDeviceKeyRotationTransportV1, "rotationIngressBytes"],
    ["re-enrollment", decodeDeviceReEnrollmentTransportV1, "reEnrollmentIngressBytes"],
  ] as const;
  for (const [label, decode, ingressKey] of cases) {
    it(`${label} ingress bytes`, () => {
      const limit: number = limits[ingressKey];
      const padded = (bytes: number): Uint8Array => encodeText(`{}${" ".repeat(bytes - 2)}`);
      expect(codeOf(() => decode(padded(limit + 1)))).toBe("limit-exceeded");
      expect(codeOf(() => decode(padded(limit)))).not.toBe("limit-exceeded");
    });
    it(`${label} nesting depth`, () => {
      const nest = (depth: number): Uint8Array =>
        encodeText(`{"a":${"[".repeat(depth - 1)}${"]".repeat(depth - 1)}}`);
      expect(codeOf(() => decode(nest(limits.nestingDepth + 1)))).toBe("limit-exceeded");
      expect(codeOf(() => decode(nest(limits.nestingDepth)))).not.toBe("limit-exceeded");
    });
    it(`${label} aggregate JSON nodes`, () => {
      // The smallest document of N nodes is about 2N bytes, so a decoder whose ingress
      // bound is below that rejects on bytes first and cannot show the node bound.
      if (2 * limits.aggregateJsonNodes + 8 > limits[ingressKey]) return;
      const flat = (nodes: number): Uint8Array =>
        encodeText(`{"a":[${Array.from({ length: nodes - 2 }, () => "0").join(",")}]}`);
      expect(codeOf(() => decode(flat(limits.aggregateJsonNodes + 1)))).toBe("limit-exceeded");
      expect(codeOf(() => decode(flat(limits.aggregateJsonNodes)))).not.toBe("limit-exceeded");
    });
  }
});
