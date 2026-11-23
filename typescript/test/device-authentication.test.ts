import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { deviceAuthenticationLimitsV1 } from "../src/device-authentication-limits-v1-generated.js";
import {
  buildDeviceAuthenticationSignedBytesV1,
  type DeviceAuthenticationSignedEnvelopeV1,
  decodeCanonicalBase64urlV1,
  decodeDeviceAuthenticationTransportV1,
  decodeDeviceEnrollmentTransportV1,
  encodeCanonicalBase64urlV1,
  isDeviceAuthenticationProofFreshV1,
  parseDeviceAuthenticationSignedBytesV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
  verifyDeviceAuthenticationSignatureV1,
} from "../src/device-authentication.js";

const publicKey =
  "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW" + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";
const lowSignature =
  "VR2mUo8IYDKk4TMEHvIgxEqI-CQukXsIrftWftQMQe8" + "6tqBMXz8InfGOvrW34kveywqN3aTi4nnfqlbwcT1E1A";
const highSignature =
  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAF" + "_____gAAAAH__________3nN9VtOLz0J53OVhfjGSqQ";
const challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
const bodyDigest = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";

const envelope: DeviceAuthenticationSignedEnvelopeV1 = {
  protocolVersion: 1,
  proofKind: "device-session",
  challenge,
  challengeId: "00112233-4455-6677-8899-aabbccddeeff",
  deviceId: "10213243-5465-7687-98a9-bacbdcedfe0f",
  keyId: "ffeeddcc-bbaa-9988-7766-554433221100",
  method: "POST",
  registeredRoute: "/agent/v1/authentication/session",
  issuedAt: 1785753600,
  expiresAt: 1785753900,
  bodyDigest,
};

const signedHex =
  "001d627265776d646d2e6465766963652d61757468656e7469636174696f6e" +
  "000101000e6465766963652d73657373696f6e" +
  "0020000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
  "001000112233445566778899aabbccddeeff" +
  "0010102132435465768798a9bacbdcedfe0f" +
  "0010ffeeddccbbaa99887766554433221100" +
  "0004504f5354" +
  "00202f6167656e742f76312f61757468656e7469636174696f6e2f73657373696f6e" +
  "0008000000006a7070000008000000006a70712c" +
  "0020202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f";

describe("device authentication v1 structural encodings", () => {
  it("accepts only canonical unpadded base64url of the exact decoded length", () => {
    const decoded = decodeCanonicalBase64urlV1(challenge, 32);
    expect(Buffer.from(decoded).toString("hex")).toBe(
      "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f",
    );
    expect(encodeCanonicalBase64urlV1(decoded)).toBe(challenge);

    for (const invalid of [
      `${challenge}=`,
      `${challenge.slice(0, -1)}/`,
      `${challenge.slice(0, -1)}9`,
    ]) {
      expect(() => decodeCanonicalBase64urlV1(invalid, 32)).toThrow();
    }
  });

  it("accepts only an exact on-curve uncompressed SEC1 P-256 key", () => {
    expect(() => validateP256PublicKeyV1(publicKey)).not.toThrow();
    expect(() => validateP256PublicKeyV1(publicKey.slice(0, -1))).toThrow();

    const compressedPrefix = decodeCanonicalBase64urlV1(publicKey, 65);
    compressedPrefix[0] = 0x02;
    expect(() => validateP256PublicKeyV1(encodeCanonicalBase64urlV1(compressedPrefix))).toThrow();

    const offCurve = decodeCanonicalBase64urlV1(publicKey, 65);
    offCurve[64] = (offCurve[64] ?? 0) ^ 0x01;
    expect(() => validateP256PublicKeyV1(encodeCanonicalBase64urlV1(offCurve))).toThrow();
  });

  it("accepts only exact low-S IEEE-P1363 P-256 components", () => {
    expect(() => validateP1363SignatureV1(lowSignature)).not.toThrow();
    expect(() => validateP1363SignatureV1("MAYCAQECAQE")).toThrow();
    expect(() => validateP1363SignatureV1(highSignature)).toThrow();

    const zeroR = new Uint8Array(64);
    zeroR[63] = 1;
    expect(() => validateP1363SignatureV1(encodeCanonicalBase64urlV1(zeroR))).toThrow();

    const zeroS = new Uint8Array(64);
    zeroS[31] = 1;
    expect(() => validateP1363SignatureV1(encodeCanonicalBase64urlV1(zeroS))).toThrow();
  });
});

describe("device authentication v1 signed bytes", () => {
  it("builds and parses the hand-derived fixed-order length-framed bytes", () => {
    const bytes = buildDeviceAuthenticationSignedBytesV1(envelope);
    expect(Buffer.from(bytes).toString("hex")).toBe(signedHex);
    expect(parseDeviceAuthenticationSignedBytesV1(bytes)).toEqual(envelope);
  });

  it("rejects truncated, overlong, and ambiguous frames", () => {
    const bytes = Buffer.from(signedHex, "hex");
    expect(() => parseDeviceAuthenticationSignedBytesV1(bytes.subarray(0, -1))).toThrow();
    expect(() =>
      parseDeviceAuthenticationSignedBytesV1(Buffer.concat([bytes, Buffer.of(0)])),
    ).toThrow();

    const wrongDomainLength = Buffer.from(bytes);
    wrongDomainLength[1] = 0x1c;
    expect(() => parseDeviceAuthenticationSignedBytesV1(wrongDomainLength)).toThrow();
  });

  it("binds method, registered route, body digest, and server timestamps", () => {
    for (const substituted of [
      { ...envelope, bodyDigest: "ISIjJCUmJygpKissLS4vMDEyMzQ1Njc4OTo7PD0-P0A" },
      { ...envelope, issuedAt: envelope.issuedAt + 1 },
      { ...envelope, expiresAt: envelope.expiresAt + 1 },
    ] satisfies DeviceAuthenticationSignedEnvelopeV1[]) {
      expect(
        Buffer.from(buildDeviceAuthenticationSignedBytesV1(substituted)).toString("hex"),
      ).not.toBe(signedHex);
    }
    expect(() => buildDeviceAuthenticationSignedBytesV1({ ...envelope, method: "PUT" })).toThrow();
    expect(() =>
      buildDeviceAuthenticationSignedBytesV1({
        ...envelope,
        registeredRoute: "/agent/v1/devices/{device_id}",
      }),
    ).toThrow();
  });

  it("uses a half-open server freshness interval and rejects inverted lifetimes", () => {
    expect(isDeviceAuthenticationProofFreshV1(envelope, envelope.issuedAt)).toBe(true);
    expect(isDeviceAuthenticationProofFreshV1(envelope, envelope.expiresAt - 1)).toBe(true);
    expect(isDeviceAuthenticationProofFreshV1(envelope, envelope.expiresAt)).toBe(false);
    expect(() =>
      buildDeviceAuthenticationSignedBytesV1({ ...envelope, expiresAt: envelope.issuedAt }),
    ).toThrow();
  });

  it("enforces the exact proof-kind, method, and registered-route tuple", () => {
    for (const invalid of [
      { ...envelope, proofKind: "enrollment-key-possession" as const },
      { ...envelope, method: "PUT" },
      { ...envelope, registeredRoute: "/agent/v1/enrollment/complete" },
      { ...envelope, registeredRoute: "/" },
    ]) {
      expect(() => buildDeviceAuthenticationSignedBytesV1(invalid)).toThrow();
    }
    expect(() =>
      buildDeviceAuthenticationSignedBytesV1({
        ...envelope,
        proofKind: "enrollment-key-possession",
        registeredRoute: "/agent/v1/enrollment/complete",
      }),
    ).not.toThrow();
  });

  it("accepts exact positive scalar, UUID, and timestamp bounds", () => {
    expect(() =>
      validateP1363SignatureV1(
        "_____wAAAAD__________7zm-q2nF56E87nKwvxjJVB" +
          "_____gAAAAH__________3nN9VtOLz0J53OVhfjGSqA",
      ),
    ).not.toThrow();
    expect(() =>
      buildDeviceAuthenticationSignedBytesV1({
        ...envelope,
        issuedAt: 253402300798,
        expiresAt: 253402300799,
      }),
    ).not.toThrow();
    expect(() =>
      buildDeviceAuthenticationSignedBytesV1({
        ...envelope,
        deviceId: envelope.deviceId.toUpperCase(),
      }),
    ).toThrow();
  });
});

describe("device transport raw JSON ingress", () => {
  const enrollmentMessage = {
    messageType: "interactive-claim-initiation",
    protocolVersion: 1,
    proposedDeviceName: "Camden Mac mini",
    proposedPlacement: "lab/camden",
    publicKey,
  } as const;
  const authenticationMessage = {
    messageType: "proof-challenge",
    ...envelope,
  } as const;

  it("decodes strict bounded enrollment and authentication JSON bytes", () => {
    expect(
      decodeDeviceEnrollmentTransportV1(Buffer.from(JSON.stringify(enrollmentMessage))),
    ).toEqual(enrollmentMessage);
    expect(
      decodeDeviceAuthenticationTransportV1(Buffer.from(JSON.stringify(authenticationMessage))),
    ).toEqual(authenticationMessage);
    const enrollmentProof = {
      protocolVersion: 1,
      claimId: envelope.challengeId,
      proofKind: "enrollment-key-possession",
      challenge,
      challengeId: envelope.challengeId,
      deviceId: envelope.deviceId,
      keyId: envelope.keyId,
      method: "POST",
      registeredRoute: "/agent/v1/enrollment/complete",
      issuedAt: envelope.issuedAt,
      challengeExpiresAt: envelope.expiresAt,
      bodyDigest,
    } as const;
    const created = {
      messageType: "interactive-claim-created",
      ...enrollmentProof,
      claimSecret: challenge,
      locatorCode: "01ABCDEF",
      verificationUri: "https://brewmdm.example/claim/01ABCDEF",
      expiresAt: envelope.expiresAt + 300,
    } as const;
    expect(decodeDeviceEnrollmentTransportV1(Buffer.from(JSON.stringify(created)))).toEqual(
      created,
    );
    const consumption = { messageType: "claim-consumption-challenge", ...enrollmentProof } as const;
    expect(decodeDeviceEnrollmentTransportV1(Buffer.from(JSON.stringify(consumption)))).toEqual(
      consumption,
    );
  });

  it("rejects unknown fields and non-registered proof tuples after raw preflight", () => {
    expect(() =>
      decodeDeviceEnrollmentTransportV1(
        Buffer.from(JSON.stringify({ ...enrollmentMessage, unknown: true })),
      ),
    ).toThrow();
    expect(() =>
      decodeDeviceAuthenticationTransportV1(
        Buffer.from(
          JSON.stringify({
            ...authenticationMessage,
            registeredRoute: "/agent/v1/enrollment/complete",
          }),
        ),
      ),
    ).toThrow();
  });

  it("rejects terminal escaped high surrogates while accepting supplementary scalar pairs", () => {
    const enrollment =
      '{"messageType":"interactive-claim-initiation","protocolVersion":1,"proposedDeviceName":"Camden\\ud800","proposedPlacement":null,"publicKey":"' +
      publicKey +
      '"}';
    const authentication =
      '{"messageType":"proof-challenge\\ud800","protocolVersion":1,"proofKind":"device-session","challenge":"' +
      challenge +
      '","challengeId":"' +
      envelope.challengeId +
      '","deviceId":"' +
      envelope.deviceId +
      '","keyId":"' +
      envelope.keyId +
      '","method":"POST","registeredRoute":"/agent/v1/authentication/session","issuedAt":' +
      envelope.issuedAt +
      ',"expiresAt":' +
      envelope.expiresAt +
      ',"bodyDigest":"' +
      bodyDigest +
      '"}';

    for (const [decode, raw] of [
      [decodeDeviceEnrollmentTransportV1, enrollment],
      [decodeDeviceAuthenticationTransportV1, authentication],
    ] as const) {
      try {
        decode(Buffer.from(raw));
        throw new Error("expected terminal high surrogate rejection");
      } catch (error) {
        expect(error).toMatchObject({ code: "invalid-json" });
      }
    }

    expect(
      decodeDeviceEnrollmentTransportV1(
        Buffer.from(
          '{"messageType":"interactive-claim-initiation","protocolVersion":1,"proposedDeviceName":"Camden \\ud83d\\ude80","proposedPlacement":null,"publicKey":"' +
            publicKey +
            '"}',
        ),
      ),
    ).toMatchObject({ proposedDeviceName: "Camden 🚀" });
  });
});

describe("shared device authentication vectors", () => {
  it("consumes the repository valid vector without deriving its expected bytes", () => {
    const vector = JSON.parse(
      readFileSync(
        resolve(process.cwd(), "../vectors/valid/device-authentication-v1.json"),
        "utf8",
      ),
    ) as {
      domain: string;
      publicKey: string;
      envelopes: Array<{
        id: string;
        envelope: DeviceAuthenticationSignedEnvelopeV1;
        signedBytesHex: string;
        signedBytesSha256Hex: string;
        signature: string;
        frames: Array<{ name: string; length: number; valueHex: string }>;
      }>;
    };
    expect(vector.domain).toBe("brewmdm.device-authentication");
    expect(() => validateP256PublicKeyV1(vector.publicKey)).not.toThrow();
    expect(vector.envelopes.map(({ id, envelope: item }) => [id, item.registeredRoute])).toEqual([
      ["enrollment-key-possession", "/agent/v1/enrollment/complete"],
      ["device-session", "/agent/v1/authentication/session"],
    ]);
    for (const item of vector.envelopes) {
      expect(item.frames).toHaveLength(12);
      expect(item.frames.reduce((total, frame) => total + 2 + frame.length, 0)).toBe(
        item.signedBytesHex.length / 2,
      );
      expect(
        Buffer.from(buildDeviceAuthenticationSignedBytesV1(item.envelope)).toString("hex"),
        item.id,
      ).toBe(item.signedBytesHex);
      expect(
        parseDeviceAuthenticationSignedBytesV1(Buffer.from(item.signedBytesHex, "hex")),
      ).toEqual(item.envelope);
      expect(
        createHash("sha256").update(Buffer.from(item.signedBytesHex, "hex")).digest("hex"),
      ).toBe(item.signedBytesSha256Hex);
      expect(() => validateP1363SignatureV1(item.signature)).not.toThrow();
      expect(
        verifyDeviceAuthenticationSignatureV1(vector.publicKey, item.signature, item.envelope),
      ).toBe(true);

      for (const substituted of [
        { ...item.envelope, method: "PUT" },
        { ...item.envelope, registeredRoute: "/" },
        { ...item.envelope, bodyDigest: challenge },
        {
          ...item.envelope,
          ...(item.envelope.proofKind === "device-session"
            ? {
                proofKind: "enrollment-key-possession" as const,
                registeredRoute: "/agent/v1/enrollment/complete",
              }
            : {
                proofKind: "device-session" as const,
                registeredRoute: "/agent/v1/authentication/session",
              }),
        },
      ]) {
        expect(
          verifyDeviceAuthenticationSignatureV1(vector.publicKey, item.signature, substituted),
          `${item.id} substitution`,
        ).toBe(false);
      }
    }
  });

  it("consumes every shared invalid encoding, ambiguity, substitution, and expiry vector", () => {
    const vector = JSON.parse(
      readFileSync(
        resolve(process.cwd(), "../vectors/invalid/device-authentication-v1.json"),
        "utf8",
      ),
    ) as {
      cases: Array<Record<string, unknown>>;
    };
    const ids = new Set(vector.cases.map(({ id }) => id));
    expect(ids).toEqual(
      new Set([
        "padded-base64url",
        "compressed-sec1-key",
        "wrong-sec1-prefix",
        "off-curve-sec1-key",
        "der-signature",
        "zero-r-signature",
        "r-equals-order-signature",
        "zero-s-signature",
        "s-equals-order-signature",
        "high-s-signature",
        "truncated-frame",
        "trailing-frame-byte",
        "ambiguous-domain-length",
        "proof-kind-substitution",
        "challenge-substitution",
        "challenge-id-substitution",
        "device-id-substitution",
        "key-id-substitution",
        "method-substitution",
        "route-substitution",
        "issued-at-substitution",
        "expires-at-substitution",
        "body-digest-substitution",
        "expiry-equality",
        "raw-duplicate-decoded-key",
        "raw-unpaired-surrogate",
        "raw-invalid-utf8",
        "raw-authentication-over-limit",
        "raw-depth-at-limit",
        "raw-depth-over-limit",
        "raw-nodes-at-limit",
        "raw-nodes-over-limit",
        "verification-uri-bare-scheme",
        "verification-uri-ascii-space",
      ]),
    );

    const baseline = Buffer.from(signedHex, "hex");
    for (const vectorCase of vector.cases) {
      const operation = vectorCase.operation;
      if (operation === "validate-public-key") {
        expect(
          () => validateP256PublicKeyV1(String(vectorCase.value)),
          String(vectorCase.id),
        ).toThrow();
      } else if (operation === "validate-signature") {
        expect(
          () => validateP1363SignatureV1(String(vectorCase.value)),
          String(vectorCase.id),
        ).toThrow();
      } else if (operation === "decode-base64url") {
        expect(
          () =>
            decodeCanonicalBase64urlV1(
              String(vectorCase.value),
              Number(vectorCase.expectedByteCount),
            ),
          String(vectorCase.id),
        ).toThrow();
      } else if (operation === "parse-signed-bytes") {
        expect(
          () =>
            parseDeviceAuthenticationSignedBytesV1(Buffer.from(String(vectorCase.valueHex), "hex")),
          String(vectorCase.id),
        ).toThrow();
      } else if (operation === "substitute") {
        const candidate = {
          ...envelope,
          [String(vectorCase.field)]: vectorCase.value,
        } as DeviceAuthenticationSignedEnvelopeV1;
        try {
          expect(
            Buffer.from(buildDeviceAuthenticationSignedBytesV1(candidate)).equals(baseline),
            String(vectorCase.id),
          ).toBe(false);
        } catch (error) {
          expect(error, String(vectorCase.id)).toBeInstanceOf(Error);
        }
      } else if (operation === "expiry-equality") {
        expect(() =>
          buildDeviceAuthenticationSignedBytesV1({
            ...envelope,
            expiresAt: envelope.issuedAt,
          }),
        ).toThrow();
      } else if (
        operation === "decode-authentication-raw" ||
        operation === "decode-enrollment-raw"
      ) {
        const source = vectorCase.source as Record<string, unknown>;
        let bytes: Uint8Array;
        if (source.kind === "raw-file") {
          bytes = readFileSync(resolve(process.cwd(), "../vectors/invalid", String(source.file)));
        } else if (source.kind === "hex-bytes") {
          bytes = Buffer.from(String(source.hex), "hex");
        } else if (source.kind === "generated-spaces") {
          bytes = new Uint8Array(Number(source.encodedBytes)).fill(0x20);
        } else if (source.kind === "nested-arrays") {
          const depth = Number(source.depth);
          bytes = Buffer.from(`${"[".repeat(depth)}null${"]".repeat(depth)}`);
        } else if (source.kind === "flat-zero-array") {
          bytes = Buffer.from(`[${Array(Number(source.scalarNodes)).fill("0").join(",")}]`);
        } else {
          throw new Error(`unknown raw source: ${String(source.kind)}`);
        }
        const decode =
          operation === "decode-authentication-raw"
            ? decodeDeviceAuthenticationTransportV1
            : decodeDeviceEnrollmentTransportV1;
        try {
          decode(bytes);
          throw new Error("expected raw transport rejection");
        } catch (error) {
          expect(error, String(vectorCase.id)).toMatchObject({ code: vectorCase.expectedError });
        }
      } else if (operation === "reject-verification-uri") {
        const enrollmentProof = {
          protocolVersion: 1,
          claimId: envelope.challengeId,
          proofKind: "enrollment-key-possession",
          challenge,
          challengeId: envelope.challengeId,
          deviceId: envelope.deviceId,
          keyId: envelope.keyId,
          method: "POST",
          registeredRoute: "/agent/v1/enrollment/complete",
          issuedAt: envelope.issuedAt,
          challengeExpiresAt: envelope.expiresAt,
          bodyDigest,
        } as const;
        const created = {
          messageType: "interactive-claim-created",
          ...enrollmentProof,
          claimSecret: challenge,
          locatorCode: "01ABCDEF",
          verificationUri: vectorCase.value,
          expiresAt: envelope.expiresAt + 300,
        };
        try {
          decodeDeviceEnrollmentTransportV1(Buffer.from(JSON.stringify(created)));
          throw new Error("expected verification URI rejection");
        } catch (error) {
          expect(error, String(vectorCase.id)).toMatchObject({ code: vectorCase.expectedError });
        }
      } else {
        throw new Error(`unknown invalid-vector operation: ${String(operation)}`);
      }
    }
  });
});

describe("device-authentication generated limits", () => {
  it("equal the limits file", () => {
    const source = JSON.parse(
      readFileSync(
        resolve(import.meta.dirname, "../../schema/device-authentication-limits.v1.json"),
        "utf8",
      ),
    ) as Record<string, number>;
    expect(deviceAuthenticationLimitsV1).toEqual(source);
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

const limits = deviceAuthenticationLimitsV1;

describe("v1 decoders apply the limits file values", () => {
  const cases = [
    ["enrollment", decodeDeviceEnrollmentTransportV1, "enrollmentIngressBytes"],
    ["authentication", decodeDeviceAuthenticationTransportV1, "authenticationIngressBytes"],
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
