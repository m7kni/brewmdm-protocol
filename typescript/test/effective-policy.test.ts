import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  decodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "../src/device-authentication.js";
import {
  authenticatedEffectivePolicyEnvelopeDigestV1,
  buildEffectivePolicySignedBytesV1,
  buildPolicyTrustBootstrapSignedBytesV1,
  buildPolicyTrustTransitionNewKeyProofBytesV1,
  buildPolicyTrustTransitionSignedBytesV1,
  canonicalizeEffectivePolicyPayloadV1,
  decodeEffectivePolicyTransportV1,
  decodePolicyTrustBootstrapTransportV1,
  decodePolicyTrustTransitionTransportV1,
  type EffectivePolicyBundleV1,
  type EffectivePolicyPayloadV1,
  type EffectivePolicyTrustContextV1,
  effectivePolicyProtocolLimitsV1,
  effectivePolicyProtocolSchemaIdsV1,
  evaluateEffectivePolicyPackageV1,
  evaluateEffectivePolicyResolvedCollectionV1,
  evaluateEffectivePolicyV1,
  parseEffectivePolicySignedBytesV1,
  validateEffectivePolicyMonotonicityV1,
  validatePolicyTrustBootstrapV1,
  validatePolicyTrustTransitionV1,
  verifyEffectivePolicyBundleV1,
  verifyPolicyTrustBootstrapSignatureV1,
  verifyPolicyTrustTransitionV1,
} from "../src/effective-policy.js";

const vectors = JSON.parse(
  readFileSync(resolve(process.cwd(), "../vectors/valid/effective-policy-v1.json"), "utf8"),
) as {
  readonly rootPublicKey: string;
  readonly nextRootPublicKey: string;
  readonly rootFingerprint: string;
  readonly nextRootFingerprint: string;
  readonly pinnedTrust: {
    readonly organizationId: string;
    readonly deviceId: string;
    readonly policyKeyEpoch: number;
    readonly policyRootPublicKey: string;
    readonly policyRootFingerprint: string;
  };
  readonly postTransitionTrust: {
    readonly organizationId: string;
    readonly deviceId: string;
    readonly policyKeyEpoch: number;
    readonly policyRootPublicKey: string;
    readonly policyRootFingerprint: string;
  };
  readonly bundle: EffectivePolicyBundleV1;
  readonly bootstrap: Parameters<typeof buildPolicyTrustBootstrapSignedBytesV1>[0];
  readonly transition: Parameters<typeof buildPolicyTrustTransitionSignedBytesV1>[0];
  readonly signedEnvelope: { readonly canonicalPayload: string; readonly signedBytesHex: string };
  readonly bootstrapSignedBytes: { readonly signedBytesHex: string };
  readonly transitionSignedBytes: {
    readonly rootSignedBytesHex: string;
    readonly newKeyProofBytesHex: string;
  };
};

const publicKey =
  "BFZAT9TlAGdaXki3RPVKk2jqoMnKUO7cVyDc_ju0lGks" + "VpyNh1XoJDo6BSQVNXZs8ZmpbgcSS1_wfqHKMAhmQok";
const publicKeyFingerprint = "WKL9LGmV-FjaC9p6iBfYraFsIUFVMyfWyF7cteK0FZ4";
const nextPublicKey =
  "BAxmGUp99lQHETZ5O49D8rpBacfO2Xahvbu8uAHmOZhI" + "USgo_BWABiePBwZXWMyYQI0zsiUNdYdgKxO34xR_sTI";
const nextPublicKeyFingerprint = "317tBm-cuwinSeybhRiDvFk45zbyPefutMzSh5W53J4";
const signature =
  "To5y0cv30nSxp7xCrOqSao5RHD7ZuP_vsVHhIXT3-BRI" + "3iPZdsLSFuWyMFWGbuNagrEs7mOOSNC5Ww82szdeug";
const organizationId = "00112233-4455-6677-8899-aabbccddeeff";
const deviceId = "10213243-5465-7687-98a9-bacbdcedfe0f";

const pinnedTrust: EffectivePolicyTrustContextV1 = {
  organizationId,
  deviceId,
  signingKeyEpoch: 3,
  policyRootPublicKey: publicKey,
  policyRootFingerprint: publicKeyFingerprint,
};

function trustFromVector(value: {
  readonly organizationId: string;
  readonly deviceId: string;
  readonly policyKeyEpoch: number;
  readonly policyRootPublicKey: string;
  readonly policyRootFingerprint: string;
}): EffectivePolicyTrustContextV1 {
  return {
    organizationId: value.organizationId,
    deviceId: value.deviceId,
    signingKeyEpoch: value.policyKeyEpoch,
    policyRootPublicKey: value.policyRootPublicKey,
    policyRootFingerprint: value.policyRootFingerprint,
  };
}

const payload: EffectivePolicyPayloadV1 = {
  schemaRevision: "brewmdm.effective-policy/v1",
  formulae: {
    admission: "allowlist",
    allowed: ["homebrew/core/wget"],
    required: ["homebrew/core/wget"],
    prohibited: [],
  },
  casks: {
    admission: "open",
    allowed: [],
    required: [],
    prohibited: ["homebrew/cask/bad-cask"],
  },
};

const canonicalPayload = canonicalizeEffectivePolicyPayloadV1(payload);
const bundle: EffectivePolicyBundleV1 = {
  schemaId: "urn:brewmdm:protocol:effective-policy:v1",
  protocolVersion: 1,
  organizationId,
  deviceId,
  baselineRevision: 7,
  effectiveRevision: 11,
  signingKeyEpoch: 3,
  issuedAt: 1_785_753_600,
  payload,
  canonicalPayloadSha256: createHash("sha256").update(canonicalPayload).digest("base64url"),
  canonicalPayloadLength: canonicalPayload.byteLength,
  signatures: [{ epoch: 3, signature }],
};

describe("effective-policy v1 canonical payload and fixed signed frame", () => {
  it("exports the immutable schema IDs and portable limits", () => {
    expect(effectivePolicyProtocolSchemaIdsV1).toEqual({
      effectivePolicy: "urn:brewmdm:protocol:effective-policy:v1",
      trustBootstrap: "urn:brewmdm:protocol:policy-trust-bootstrap:v1",
      trustTransition: "urn:brewmdm:protocol:policy-trust-transition:v1",
    });
    expect(effectivePolicyProtocolLimitsV1).toEqual({
      maximumWireBytes: 1_048_576,
      maximumCanonicalPayloadBytes: 1_048_576,
      maximumDepth: 8,
      maximumNodes: 4_096,
      maximumSignatures: 16,
    });
  });

  it("canonicalizes the number-free payload independently of wire member order", () => {
    expect(Buffer.from(canonicalPayload).toString("utf8")).toBe(
      '{"casks":{"admission":"open","allowed":[],"prohibited":["homebrew/cask/bad-cask"],"required":[]},"formulae":{"admission":"allowlist","allowed":["homebrew/core/wget"],"prohibited":[],"required":["homebrew/core/wget"]},"schemaRevision":"brewmdm.effective-policy/v1"}',
    );
    expect(
      canonicalizeEffectivePolicyPayloadV1({
        casks: payload.casks,
        schemaRevision: payload.schemaRevision,
        formulae: payload.formulae,
      }),
    ).toEqual(canonicalPayload);
  });

  it("binds all effective-policy envelope fields, payload digest and payload length", () => {
    const signed = buildEffectivePolicySignedBytesV1(bundle);
    expect(parseEffectivePolicySignedBytesV1(signed)).toEqual({
      protocolVersion: 1,
      organizationId,
      deviceId,
      baselineRevision: 7,
      effectiveRevision: 11,
      signingKeyEpoch: 3,
      issuedAt: 1_785_753_600,
      canonicalPayloadSha256: bundle.canonicalPayloadSha256,
      canonicalPayloadLength: canonicalPayload.byteLength,
    });
    for (const substituted of [
      { ...bundle, organizationId: deviceId },
      { ...bundle, deviceId: organizationId },
      { ...bundle, baselineRevision: 8 },
      { ...bundle, effectiveRevision: 12 },
      { ...bundle, signingKeyEpoch: 4, signatures: [{ epoch: 4, signature }] },
      { ...bundle, issuedAt: bundle.issuedAt + 1 },
    ] satisfies EffectivePolicyBundleV1[]) {
      expect(Buffer.from(buildEffectivePolicySignedBytesV1(substituted))).not.toEqual(
        Buffer.from(signed),
      );
    }
    expect(() =>
      buildEffectivePolicySignedBytesV1({
        ...bundle,
        canonicalPayloadLength: bundle.canonicalPayloadLength + 1,
      }),
    ).toThrow();
    expect(() =>
      buildEffectivePolicySignedBytesV1({
        ...bundle,
        canonicalPayloadSha256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }),
    ).toThrow();
  });
});

describe("effective-policy v1 strict raw ingress", () => {
  it("accepts a valid closed envelope while rejecting byte-first and structural attacks", () => {
    const wire = { ...bundle, signatures: [{ epoch: 3, signature }] };
    expect(decodeEffectivePolicyTransportV1(Buffer.from(JSON.stringify(wire)))).toEqual(wire);
    for (const raw of [
      `\ufeff${JSON.stringify(wire)}`,
      JSON.stringify({ ...wire, unexpected: true }),
      JSON.stringify({
        ...wire,
        signatures: [
          { epoch: 3, signature },
          { epoch: 3, signature },
        ],
      }),
      '{"schemaId":"urn:brewmdm:protocol:effective-policy:v1","schemaId":"urn:brewmdm:protocol:effective-policy:v1"}',
    ]) {
      expect(() => decodeEffectivePolicyTransportV1(Buffer.from(raw))).toThrow();
    }
    expect(() => decodeEffectivePolicyTransportV1(new Uint8Array(1_048_577))).toThrow();
    expect(() =>
      canonicalizeEffectivePolicyPayloadV1({
        ...payload,
        formulae: { ...payload.formulae, allowed: [] },
      }),
    ).toThrow();
    const identities = Array.from(
      { length: 4_096 },
      (_, index) => `a/a/${"x".repeat(122)}${index.toString().padStart(5, "0")}`,
    );
    expect(() =>
      canonicalizeEffectivePolicyPayloadV1({
        ...payload,
        formulae: {
          admission: "allowlist",
          allowed: identities,
          required: identities,
          prohibited: [],
        },
      }),
    ).toThrow();
  });
});

describe("effective-policy v1 evaluator", () => {
  it("keeps formula/cask namespaces separate and defensively denies prohibited, non-admitted and local-path operations", () => {
    expect(
      evaluateEffectivePolicyV1(payload, {
        installed: { formulae: ["homebrew/core/wget"], casks: ["homebrew/cask/bad-cask"] },
        requested: { formulae: ["homebrew/core/wget"], casks: ["homebrew/cask/bad-cask"] },
        localPathInstall: true,
      }),
    ).toEqual({
      formulae: { missingRequired: [], prohibitedPresent: [], deniedRequested: [] },
      casks: {
        missingRequired: [],
        prohibitedPresent: ["homebrew/cask/bad-cask"],
        deniedRequested: ["homebrew/cask/bad-cask"],
      },
      localPathDenied: true,
    });
  });

  it("rejects non-protocol kinds and malformed local-path flags at runtime", () => {
    for (const input of [
      { kind: "formulae", identity: "homebrew/core/wget", isLocalPath: false },
      { kind: "cask", identity: "homebrew/core/wget", isLocalPath: 1 },
      { kind: "formula", identity: "homebrew/core/wget", isLocalPath: null },
      { kind: "formula", identity: 9, isLocalPath: false },
    ]) {
      expect(() =>
        evaluateEffectivePolicyPackageV1(
          payload,
          input as unknown as Parameters<typeof evaluateEffectivePolicyPackageV1>[1],
        ),
      ).toThrow();
    }
  });
});

describe("effective-policy v1 monotonic acceptance", () => {
  it("permits an exact retry and rejects lower coordinates or same-coordinate equivocation", () => {
    const current = {
      signingKeyEpoch: bundle.signingKeyEpoch,
      baselineRevision: bundle.baselineRevision,
      effectiveRevision: bundle.effectiveRevision,
      authenticatedEnvelopeDigest: authenticatedEffectivePolicyEnvelopeDigestV1(bundle),
      canonicalPayloadSha256: bundle.canonicalPayloadSha256,
    };
    expect(validateEffectivePolicyMonotonicityV1(bundle, current)).toBe("retry");
    expect(() =>
      validateEffectivePolicyMonotonicityV1(
        { ...bundle, effectiveRevision: bundle.effectiveRevision - 1 },
        current,
      ),
    ).toThrow();
    expect(() =>
      validateEffectivePolicyMonotonicityV1(
        { ...bundle, baselineRevision: bundle.baselineRevision + 1 },
        current,
      ),
    ).toThrow();
    expect(() =>
      validateEffectivePolicyMonotonicityV1(
        {
          ...bundle,
          signingKeyEpoch: bundle.signingKeyEpoch + 1,
          signatures: [{ epoch: bundle.signingKeyEpoch + 1, signature }],
        },
        current,
      ),
    ).toThrow();
    expect(() =>
      validateEffectivePolicyMonotonicityV1(
        {
          ...bundle,
          signatures: [
            {
              epoch: bundle.signingKeyEpoch,
              signature:
                "aA5y0cv30nSxp7xCrOqSao5RHD7ZuP_vsVHhIXT3-BRI3iPZdsLSFuWyMFWGbuNagrEs7mOOSNC5Ww82szdeug",
            },
          ],
        },
        current,
      ),
    ).toThrow();
  });
});

describe("policy trust bootstrap and transition v1 context binding", () => {
  const bootstrap = {
    schemaId: "urn:brewmdm:protocol:policy-trust-bootstrap:v1",
    protocolVersion: 1,
    organizationId,
    deviceId,
    deviceKeyFingerprint: publicKeyFingerprint,
    deviceAuthorityVersion: 5,
    canonicalOrigin: "https://brewmdm.example",
    policyKeyEpoch: 3,
    policyRootPublicKey: publicKey,
    policyRootFingerprint: publicKeyFingerprint,
    signature,
  } as const;
  const transition = {
    schemaId: "urn:brewmdm:protocol:policy-trust-transition:v1",
    protocolVersion: 1,
    organizationId,
    currentKeyEpoch: 3,
    currentKeyFingerprint: publicKeyFingerprint,
    nextKeyEpoch: 4,
    nextPolicyRootPublicKey: nextPublicKey,
    nextKeyFingerprint: nextPublicKeyFingerprint,
    schemaRevision: "brewmdm.policy-trust-transition/v1",
    rootSignature: signature,
    newKeyProof: signature,
  } as const;

  it("decodes closed documents and rejects context/epoch/key substitutions before any caller authority claim", () => {
    expect(decodePolicyTrustBootstrapTransportV1(Buffer.from(JSON.stringify(bootstrap)))).toEqual(
      bootstrap,
    );
    expect(decodePolicyTrustTransitionTransportV1(Buffer.from(JSON.stringify(transition)))).toEqual(
      transition,
    );
    expect(() =>
      decodePolicyTrustTransitionTransportV1(
        Buffer.from(
          JSON.stringify({
            ...transition,
            nextPolicyRootPublicKey: publicKey,
            nextKeyFingerprint: publicKeyFingerprint,
          }),
        ),
      ),
    ).toThrow();
    expect(() =>
      decodePolicyTrustBootstrapTransportV1(
        Buffer.from(
          JSON.stringify({ ...bootstrap, canonicalOrigin: "https://brewmdm.example:443" }),
        ),
      ),
    ).toThrow();
    expect(() =>
      validatePolicyTrustBootstrapV1(bootstrap, {
        organizationId,
        deviceId,
        deviceKeyFingerprint: publicKeyFingerprint,
        deviceAuthorityVersion: 5,
        canonicalOrigin: "https://brewmdm.example",
        policyKeyEpoch: 3,
      }),
    ).not.toThrow();
    expect(() =>
      validatePolicyTrustBootstrapV1(bootstrap, {
        organizationId,
        deviceId,
        deviceKeyFingerprint: publicKeyFingerprint,
        deviceAuthorityVersion: 6,
        canonicalOrigin: "https://brewmdm.example",
        policyKeyEpoch: 3,
      }),
    ).toThrow();
    expect(() =>
      validatePolicyTrustTransitionV1(transition, {
        organizationId,
        currentKeyEpoch: 3,
        currentKeyFingerprint: publicKeyFingerprint,
      }),
    ).not.toThrow();
    expect(() =>
      validatePolicyTrustTransitionV1(transition, {
        organizationId,
        currentKeyEpoch: 2,
        currentKeyFingerprint: publicKeyFingerprint,
      }),
    ).toThrow();
  });
});

describe("effective-policy v1 literal cross-language vectors", () => {
  it("uses the independent canonical bytes and genuine ES256 signatures", () => {
    expect(
      Buffer.from(canonicalizeEffectivePolicyPayloadV1(vectors.bundle.payload)).toString("utf8"),
    ).toBe(vectors.signedEnvelope.canonicalPayload);
    expect(Buffer.from(buildEffectivePolicySignedBytesV1(vectors.bundle)).toString("hex")).toBe(
      vectors.signedEnvelope.signedBytesHex,
    );
    expect(verifyEffectivePolicyBundleV1(pinnedTrust, vectors.bundle)).toBe(true);

    expect(
      Buffer.from(buildPolicyTrustBootstrapSignedBytesV1(vectors.bootstrap)).toString("hex"),
    ).toBe(vectors.bootstrapSignedBytes.signedBytesHex);
    expect(verifyPolicyTrustBootstrapSignatureV1(vectors.bootstrap)).toBe(true);

    expect(
      Buffer.from(buildPolicyTrustTransitionSignedBytesV1(vectors.transition)).toString("hex"),
    ).toBe(vectors.transitionSignedBytes.rootSignedBytesHex);
    expect(
      Buffer.from(buildPolicyTrustTransitionNewKeyProofBytesV1(vectors.transition)).toString("hex"),
    ).toBe(vectors.transitionSignedBytes.newKeyProofBytesHex);
    expect(verifyPolicyTrustTransitionV1(vectors.rootPublicKey, vectors.transition)).toBe(true);
  });

  it("consumes policy vector evaluator cases at the immutable package-resolution seam", () => {
    const invalid = JSON.parse(
      readFileSync(resolve(process.cwd(), "../vectors/invalid/effective-policy-v1.json"), "utf8"),
    ) as {
      readonly payloads: Record<string, EffectivePolicyPayloadV1>;
    };
    const payloadFor = (id: string): EffectivePolicyPayloadV1 => {
      const payload = invalid.payloads[id];
      if (payload === undefined) throw new Error(`missing policy payload ${id}`);
      return payload;
    };
    expect(
      evaluateEffectivePolicyPackageV1(payloadFor("open-open"), {
        kind: "formula",
        identity: "homebrew/core/wget",
        isLocalPath: false,
      }),
    ).toBe("admitted");
    expect(
      evaluateEffectivePolicyPackageV1(payloadFor("allowlist-empty"), {
        kind: "formula",
        identity: "homebrew/core/wget",
        isLocalPath: false,
      }),
    ).toBe("denied");
    expect(
      evaluateEffectivePolicyResolvedCollectionV1(payloadFor("formula-allow-wget"), [
        { kind: "formula", identity: "homebrew/core/wget", isLocalPath: false },
        { kind: "formula", identity: "homebrew/core/libidn2", isLocalPath: false },
      ]),
    ).toEqual(["admitted", "denied"]);
    expect(() =>
      canonicalizeEffectivePolicyPayloadV1(payloadFor("required-prohibited-overlap")),
    ).toThrow();
  });

  it("rejects the literal crypto, frame and raw-ingress negatives", () => {
    const invalid = JSON.parse(
      readFileSync(resolve(process.cwd(), "../vectors/invalid/effective-policy-v1.json"), "utf8"),
    ) as {
      readonly cases: readonly {
        readonly id: string;
        readonly value?: string;
      }[];
    };
    const valueFor = (id: string): string => {
      const value = invalid.cases.find((candidate) => candidate.id === id)?.value;
      if (value === undefined) throw new Error(`missing policy vector ${id}`);
      return value;
    };
    expect(() => decodeCanonicalBase64urlV1(valueFor("padded-base64url"), 32)).toThrow();
    expect(() => validateP1363SignatureV1(valueFor("der-signature"))).toThrow();
    expect(() => validateP1363SignatureV1(valueFor("high-s-signature"))).toThrow();
    expect(() => validateP256PublicKeyV1(valueFor("compressed-sec1-key"))).toThrow();
    expect(() => validateP256PublicKeyV1(valueFor("off-curve-sec1-key"))).toThrow();
    expect(
      verifyEffectivePolicyBundleV1(pinnedTrust, {
        ...vectors.bundle,
        signatures: [{ epoch: 3, signature: valueFor("signature-substitution") }],
      }),
    ).toBe(false);
    const signed = buildEffectivePolicySignedBytesV1(vectors.bundle);
    expect(() => parseEffectivePolicySignedBytesV1(signed.subarray(0, -1))).toThrow();
    expect(() =>
      parseEffectivePolicySignedBytesV1(Buffer.concat([signed, Buffer.of(0)])),
    ).toThrow();
  });

  it("accepts only the exact pinned organization, device, epoch, root and fingerprint", () => {
    const oldRootSignature = vectors.bundle.signatures[0];
    if (oldRootSignature === undefined) throw new Error("missing effective-policy signature");
    for (const trust of [
      { ...pinnedTrust, organizationId: "ffffffff-ffff-ffff-ffff-ffffffffffff" },
      { ...pinnedTrust, deviceId: "ffffffff-ffff-ffff-ffff-ffffffffffff" },
      { ...pinnedTrust, signingKeyEpoch: 4 },
      { ...pinnedTrust, policyRootFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
      {
        ...pinnedTrust,
        policyRootPublicKey: vectors.nextRootPublicKey,
        policyRootFingerprint: vectors.nextRootFingerprint,
      },
    ] satisfies EffectivePolicyTrustContextV1[]) {
      expect(verifyEffectivePolicyBundleV1(trust, vectors.bundle)).toBe(false);
    }

    const postTransitionTrust: EffectivePolicyTrustContextV1 = {
      ...pinnedTrust,
      signingKeyEpoch: 4,
      policyRootPublicKey: vectors.nextRootPublicKey,
      policyRootFingerprint: vectors.nextRootFingerprint,
    };
    expect(verifyEffectivePolicyBundleV1(postTransitionTrust, vectors.bundle)).toBe(false);
    expect(
      verifyEffectivePolicyBundleV1(
        { ...pinnedTrust, signingKeyEpoch: 4 },
        {
          ...vectors.bundle,
          signingKeyEpoch: 4,
          signatures: [
            {
              epoch: 4,
              signature: oldRootSignature.signature,
            },
          ],
        },
      ),
    ).toBe(false);
  });

  it("consumes the pinned pre/post-transition and same-root successor vectors", () => {
    const invalid = JSON.parse(
      readFileSync(resolve(process.cwd(), "../vectors/invalid/effective-policy-v1.json"), "utf8"),
    ) as {
      readonly cases: readonly {
        readonly id: string;
        readonly value?: string;
        readonly pairedValue?: string;
      }[];
    };
    const successorEqualsCurrent = invalid.cases.find(
      (vectorCase) => vectorCase.id === "transition-successor-equals-current-root",
    );
    if (
      successorEqualsCurrent?.value === undefined ||
      successorEqualsCurrent.pairedValue === undefined
    ) {
      throw new Error("missing same-root transition vector");
    }
    expect(() =>
      decodePolicyTrustTransitionTransportV1(
        Buffer.from(
          JSON.stringify({
            ...vectors.transition,
            nextPolicyRootPublicKey: successorEqualsCurrent.value,
            nextKeyFingerprint: successorEqualsCurrent.pairedValue,
          }),
        ),
      ),
    ).toThrow();

    const vectorPinnedTrust = trustFromVector(vectors.pinnedTrust);
    const vectorPostTransitionTrust = trustFromVector(vectors.postTransitionTrust);
    expect(verifyEffectivePolicyBundleV1(vectorPinnedTrust, vectors.bundle)).toBe(true);
    expect(verifyEffectivePolicyBundleV1(vectorPostTransitionTrust, vectors.bundle)).toBe(false);
  });
});
