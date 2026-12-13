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
  authenticatedEffectivePolicyEnvelopeDigestV2,
  buildEffectivePolicySignedBytesV2,
  buildPolicyTrustBootstrapSignedBytesV2,
  buildPolicyTrustTransitionNewKeyProofBytesV2,
  buildPolicyTrustTransitionSignedBytesV2,
  canonicalizeEffectivePolicyPayloadV2,
  decodeEffectivePolicyPayloadV2,
  decodeEffectivePolicyTransportV2,
  decodePolicyTrustBootstrapTransportV2,
  decodePolicyTrustTransitionTransportV2,
  type EffectivePolicyBundleV2,
  type EffectivePolicyPayloadV2,
  type EffectivePolicyTrustContextV2,
  effectivePolicyProtocolLimitsV2,
  effectivePolicyProtocolSchemaIdsV2,
  evaluateEffectivePolicyPackageV2,
  evaluateEffectivePolicyResolvedCollectionV2,
  evaluateEffectivePolicyV2,
  parseEffectivePolicySignedBytesV2,
  validateEffectivePolicyMonotonicityV2,
  validatePolicyTrustBootstrapV2,
  validatePolicyTrustTransitionV2,
  verifyEffectivePolicyBundleV2,
  verifyPolicyTrustBootstrapSignatureV2,
  verifyPolicyTrustTransitionV2,
} from "../src/effective-policy.js";

const vectors = JSON.parse(
  readFileSync(resolve(process.cwd(), "../vectors/valid/effective-policy-v2.json"), "utf8"),
) as {
  readonly rootPublicKey: string;
  readonly nextRootPublicKey: string;
  readonly rootFingerprint: string;
  readonly nextRootFingerprint: string;
  readonly pinnedTrust: {
    readonly instanceId: string;
    readonly deviceId: string;
    readonly policyKeyEpoch: number;
    readonly policyRootPublicKey: string;
    readonly policyRootFingerprint: string;
  };
  readonly postTransitionTrust: {
    readonly instanceId: string;
    readonly deviceId: string;
    readonly policyKeyEpoch: number;
    readonly policyRootPublicKey: string;
    readonly policyRootFingerprint: string;
  };
  readonly upgradeSafetyCanonicalization: {
    readonly payload: EffectivePolicyPayloadV2;
    readonly canonicalPayload: string;
    readonly canonicalPayloadSha256: string;
    readonly canonicalPayloadLength: number;
  };
  readonly canonicalQuoting: {
    readonly cases: readonly {
      readonly id: string;
      readonly targetVersion: string;
      readonly canonicalPayload: string;
      readonly canonicalPayloadSha256: string;
      readonly canonicalPayloadLength: number;
    }[];
  };
  readonly bundle: EffectivePolicyBundleV2;
  readonly bootstrap: Parameters<typeof buildPolicyTrustBootstrapSignedBytesV2>[0];
  readonly transition: Parameters<typeof buildPolicyTrustTransitionSignedBytesV2>[0];
  readonly signedEnvelope: { readonly canonicalPayload: string; readonly signedBytesHex: string };
  readonly bootstrapSignedBytes: { readonly signedBytesHex: string };
  readonly splitOriginBootstrap: {
    readonly cases: readonly {
      readonly id: string;
      readonly accepted: boolean;
      readonly bootstrap: Parameters<typeof buildPolicyTrustBootstrapSignedBytesV2>[0];
      readonly signedBytesHex: string;
    }[];
  };
  readonly transitionSignedBytes: {
    readonly rootSignedBytesHex: string;
    readonly newKeyProofBytesHex: string;
  };
};

describe("split-origin enrollment bootstrap", () => {
  it("applies the normative origin byte bound before signing/decoding", () => {
    const limits = JSON.parse(
      readFileSync(resolve(process.cwd(), "../schema/effective-policy-limits.v1.json"), "utf8"),
    ) as { canonicalOriginUtf8Bytes: number };
    expect(effectivePolicyProtocolLimitsV2.canonicalOriginUtf8Bytes).toBe(
      limits.canonicalOriginUtf8Bytes,
    );
    for (const delta of [-1, 0, 1]) {
      const size = limits.canonicalOriginUtf8Bytes + delta;
      const prefix = `https://${"a".repeat(63)}.${"b".repeat(63)}.${"c".repeat(63)}.`;
      const canonicalOrigin = prefix + "d".repeat(size - prefix.length);
      const bootstrap = { ...vectors.bootstrap, canonicalOrigin };
      if (delta <= 0) {
        expect(() => buildPolicyTrustBootstrapSignedBytesV2(bootstrap)).not.toThrow();
        expect(() =>
          decodePolicyTrustBootstrapTransportV2(Buffer.from(JSON.stringify(bootstrap))),
        ).not.toThrow();
      } else {
        expect(() => buildPolicyTrustBootstrapSignedBytesV2(bootstrap)).toThrow();
        expect(() =>
          decodePolicyTrustBootstrapTransportV2(Buffer.from(JSON.stringify(bootstrap))),
        ).toThrow();
      }
    }
  });
  // Local binding context is independent of the signed response and approval URL.
  const context = {
    instanceId: "00112233-4455-6677-8899-aabbccddeeff",
    deviceId: "10213243-5465-7687-98a9-bacbdcedfe0f",
    deviceKeyFingerprint: "H4b9N5Y3edC-Hkk-S0DCgh9EK_QTth1dsZWowRfAQU0",
    deviceAuthorityVersion: 9,
    canonicalOrigin: "https://device.brewmdm.example",
    policyKeyEpoch: 3,
  };
  for (const entry of vectors.splitOriginBootstrap.cases) {
    it(`${entry.id}: valid signature is separate from exact API context`, () => {
      const bootstrap = decodePolicyTrustBootstrapTransportV2(
        Buffer.from(JSON.stringify(entry.bootstrap)),
      );
      expect(Buffer.from(buildPolicyTrustBootstrapSignedBytesV2(bootstrap)).toString("hex")).toBe(
        entry.signedBytesHex,
      );
      expect(verifyPolicyTrustBootstrapSignatureV2(bootstrap)).toBe(true);
      if (entry.accepted) {
        expect(() => validatePolicyTrustBootstrapV2(bootstrap, context)).not.toThrow();
        for (const canonicalOrigin of [
          "https://control.brewmdm.example",
          "https://foreign.brewmdm.example",
          "https://device.brewmdm.example:8443",
        ]) {
          expect(() =>
            validatePolicyTrustBootstrapV2(bootstrap, { ...context, canonicalOrigin }),
          ).toThrow("context-mismatch");
        }
      } else {
        expect(() => validatePolicyTrustBootstrapV2(bootstrap, context)).toThrow(
          "context-mismatch",
        );
      }
    });
  }
});

const publicKey =
  "BFZAT9TlAGdaXki3RPVKk2jqoMnKUO7cVyDc_ju0lGks" + "VpyNh1XoJDo6BSQVNXZs8ZmpbgcSS1_wfqHKMAhmQok";
const publicKeyFingerprint = "WKL9LGmV-FjaC9p6iBfYraFsIUFVMyfWyF7cteK0FZ4";
const nextPublicKey =
  "BAxmGUp99lQHETZ5O49D8rpBacfO2Xahvbu8uAHmOZhI" + "USgo_BWABiePBwZXWMyYQI0zsiUNdYdgKxO34xR_sTI";
const nextPublicKeyFingerprint = "317tBm-cuwinSeybhRiDvFk45zbyPefutMzSh5W53J4";
const signature =
  "To5y0cv30nSxp7xCrOqSao5RHD7ZuP_vsVHhIXT3-BRI" + "3iPZdsLSFuWyMFWGbuNagrEs7mOOSNC5Ww82szdeug";
const instanceId = "00112233-4455-6677-8899-aabbccddeeff";
const deviceId = "10213243-5465-7687-98a9-bacbdcedfe0f";

const pinnedTrust: EffectivePolicyTrustContextV2 = {
  instanceId,
  deviceId,
  signingKeyEpoch: 3,
  policyRootPublicKey: publicKey,
  policyRootFingerprint: publicKeyFingerprint,
};

function trustFromVector(value: {
  readonly instanceId: string;
  readonly deviceId: string;
  readonly policyKeyEpoch: number;
  readonly policyRootPublicKey: string;
  readonly policyRootFingerprint: string;
}): EffectivePolicyTrustContextV2 {
  return {
    instanceId: value.instanceId,
    deviceId: value.deviceId,
    signingKeyEpoch: value.policyKeyEpoch,
    policyRootPublicKey: value.policyRootPublicKey,
    policyRootFingerprint: value.policyRootFingerprint,
  };
}

const payload: EffectivePolicyPayloadV2 = {
  schemaRevision: "brewmdm.effective-policy/v2",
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

const canonicalPayload = canonicalizeEffectivePolicyPayloadV2(payload);
const bundle: EffectivePolicyBundleV2 = {
  schemaId: "urn:brewmdm:protocol:effective-policy:v2",
  protocolVersion: 2,
  instanceId,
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

describe("effective-policy v2 canonical payload and fixed signed frame", () => {
  it("exports the immutable schema IDs and portable limits", () => {
    expect(effectivePolicyProtocolSchemaIdsV2).toEqual({
      effectivePolicy: "urn:brewmdm:protocol:effective-policy:v2",
      trustBootstrap: "urn:brewmdm:protocol:policy-trust-bootstrap:v2",
      trustTransition: "urn:brewmdm:protocol:policy-trust-transition:v2",
    });
    expect(effectivePolicyProtocolLimitsV2).toEqual(
      JSON.parse(
        readFileSync(resolve(process.cwd(), "../schema/effective-policy-limits.v1.json"), "utf8"),
      ),
    );
  });

  it("canonicalizes the number-free payload independently of wire member order", () => {
    expect(Buffer.from(canonicalPayload).toString("utf8")).toBe(
      '{"casks":{"admission":"open","allowed":[],"prohibited":["homebrew/cask/bad-cask"],"required":[]},"formulae":{"admission":"allowlist","allowed":["homebrew/core/wget"],"prohibited":[],"required":["homebrew/core/wget"]},"schemaRevision":"brewmdm.effective-policy/v2"}',
    );
    expect(
      canonicalizeEffectivePolicyPayloadV2({
        casks: payload.casks,
        schemaRevision: payload.schemaRevision,
        formulae: payload.formulae,
      }),
    ).toEqual(canonicalPayload);
  });

  it("rejects non-string upgrade-safety blocking behavior without coercion", () => {
    const candidate = {
      ...payload,
      upgradeSafety: {
        quietHours: { startMinute: 60, endMinute: 120, timeZone: "Europe/London" },
        packages: [
          {
            package: { kind: "formula", identity: "homebrew/core/git" },
            targetVersion: "2.0",
            upgradeRequirementId: "00112233-4455-6677-8899-aabbccddeeff",
            deadlineAt: null,
            blockingBehavior: ["proceed"],
            blockingProcesses: [],
          },
        ],
      },
    } as unknown as EffectivePolicyPayloadV2;

    expect(() => canonicalizeEffectivePolicyPayloadV2(candidate)).toThrow();
  });

  it("binds all effective-policy envelope fields, payload digest and payload length", () => {
    const signed = buildEffectivePolicySignedBytesV2(bundle);
    expect(parseEffectivePolicySignedBytesV2(signed)).toEqual({
      protocolVersion: 2,
      instanceId,
      deviceId,
      baselineRevision: 7,
      effectiveRevision: 11,
      signingKeyEpoch: 3,
      issuedAt: 1_785_753_600,
      canonicalPayloadSha256: bundle.canonicalPayloadSha256,
      canonicalPayloadLength: canonicalPayload.byteLength,
    });
    for (const substituted of [
      { ...bundle, instanceId: deviceId },
      { ...bundle, deviceId: instanceId },
      { ...bundle, baselineRevision: 8 },
      { ...bundle, effectiveRevision: 12 },
      { ...bundle, signingKeyEpoch: 4, signatures: [{ epoch: 4, signature }] },
      { ...bundle, issuedAt: bundle.issuedAt + 1 },
    ] satisfies EffectivePolicyBundleV2[]) {
      expect(Buffer.from(buildEffectivePolicySignedBytesV2(substituted))).not.toEqual(
        Buffer.from(signed),
      );
    }
    expect(() =>
      buildEffectivePolicySignedBytesV2({
        ...bundle,
        canonicalPayloadLength: bundle.canonicalPayloadLength + 1,
      }),
    ).toThrow();
    expect(() =>
      buildEffectivePolicySignedBytesV2({
        ...bundle,
        canonicalPayloadSha256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }),
    ).toThrow();
  });
});

describe("effective-policy v2 strict raw ingress", () => {
  it("accepts a valid closed envelope while rejecting byte-first and structural attacks", () => {
    const wire = { ...bundle, signatures: [{ epoch: 3, signature }] };
    expect(decodeEffectivePolicyTransportV2(Buffer.from(JSON.stringify(wire)))).toEqual(wire);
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
      '{"schemaId":"urn:brewmdm:protocol:effective-policy:v2","schemaId":"urn:brewmdm:protocol:effective-policy:v2"}',
    ]) {
      expect(() => decodeEffectivePolicyTransportV2(Buffer.from(raw))).toThrow();
    }
    expect(() => decodeEffectivePolicyTransportV2(new Uint8Array(1_048_577))).toThrow();
    expect(() =>
      canonicalizeEffectivePolicyPayloadV2({
        ...payload,
        formulae: { ...payload.formulae, allowed: [] },
      }),
    ).toThrow();
    const identities = Array.from(
      { length: 4_096 },
      (_, index) => `a/a/${"x".repeat(122)}${index.toString().padStart(5, "0")}`,
    );
    expect(() =>
      canonicalizeEffectivePolicyPayloadV2({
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

  it("refuses non-canonical integer spellings and escaped member names across v2 decoders", () => {
    const invalid = JSON.parse(
      readFileSync(resolve(process.cwd(), "../vectors/invalid/effective-policy-v2.json"), "utf8"),
    ) as {
      readonly cases: readonly {
        readonly id: string;
        readonly operation: string;
        readonly expectedError?: string;
        readonly source?: { readonly kind: string; readonly text?: string };
      }[];
    };
    let executed = 0;
    for (const entry of invalid.cases) {
      if (
        entry.operation !== "decode-effective-policy-raw" ||
        entry.source?.kind !== "literal-utf8" ||
        entry.source.text === undefined
      ) {
        continue;
      }
      executed += 1;
      const text = entry.source.text;
      expect(() => decodeEffectivePolicyTransportV2(Buffer.from(text, "utf8")), entry.id).toThrow(
        entry.expectedError,
      );
    }
    expect(executed).toBe(7);

    const replaceOnce = (text: string, from: string, to: string): Uint8Array => {
      expect(text.split(from).length - 1, from).toBe(1);
      return Buffer.from(
        text.replace(from, () => to),
        "utf8",
      );
    };

    const bundleText = JSON.stringify(vectors.bundle);
    expect(() => decodeEffectivePolicyTransportV2(Buffer.from(bundleText, "utf8"))).not.toThrow();
    expect(() =>
      decodeEffectivePolicyTransportV2(
        replaceOnce(
          bundleText,
          '"schemaRevision":"brewmdm.effective-policy/v2"',
          '"schemaRevision":"brewmdm.\\u0065ffective-policy/v2"',
        ),
      ),
    ).not.toThrow();

    const payloadText = JSON.stringify(vectors.upgradeSafetyCanonicalization.payload);
    expect(() => decodeEffectivePolicyPayloadV2(Buffer.from(payloadText, "utf8"))).not.toThrow();
    for (const [from, to] of [
      ['"startMinute":60', '"startMinute":60.0'],
      ['"startMinute":60', '"startMinute":60e0'],
      ['"startMinute":60', '"startMinute":-0'],
      ['"deadlineAt":1785753600', '"deadlineAt":1785753600.0'],
      ['"schemaRevision":', '"\\u0073chemaRevision":'],
      ['"startMinute":60', '"\\u0073tartMinute":60'],
    ] as const) {
      expect(() => decodeEffectivePolicyPayloadV2(replaceOnce(payloadText, from, to)), to).toThrow(
        "invalid-json",
      );
    }

    const bootstrapText = JSON.stringify(vectors.bootstrap);
    expect(() =>
      decodePolicyTrustBootstrapTransportV2(Buffer.from(bootstrapText, "utf8")),
    ).not.toThrow();
    for (const [from, to] of [
      ['"deviceAuthorityVersion":9', '"deviceAuthorityVersion":9.0'],
      ['"policyKeyEpoch":3', '"policyKeyEpoch":3e0'],
      ['"policyKeyEpoch":3', '"\\u0070olicyKeyEpoch":3'],
    ] as const) {
      expect(
        () => decodePolicyTrustBootstrapTransportV2(replaceOnce(bootstrapText, from, to)),
        to,
      ).toThrow("invalid-json");
    }

    const transitionText = JSON.stringify(vectors.transition);
    expect(() =>
      decodePolicyTrustTransitionTransportV2(Buffer.from(transitionText, "utf8")),
    ).not.toThrow();
    for (const [from, to] of [
      ['"currentKeyEpoch":3', '"currentKeyEpoch":3.0'],
      ['"nextKeyEpoch":4', '"nextKeyEpoch":4e0'],
      ['"nextKeyEpoch":4', '"\\u006eextKeyEpoch":4'],
    ] as const) {
      expect(
        () => decodePolicyTrustTransitionTransportV2(replaceOnce(transitionText, from, to)),
        to,
      ).toThrow("invalid-json");
    }
  });
});

describe("effective-policy v2 evaluator", () => {
  it("keeps formula/cask namespaces separate and defensively denies prohibited, non-admitted and local-path operations", () => {
    expect(
      evaluateEffectivePolicyV2(payload, {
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
        evaluateEffectivePolicyPackageV2(
          payload,
          input as unknown as Parameters<typeof evaluateEffectivePolicyPackageV2>[1],
        ),
      ).toThrow();
    }
  });
});

describe("effective-policy v2 monotonic acceptance", () => {
  it("permits an exact retry and rejects lower coordinates or same-coordinate equivocation", () => {
    const current = {
      signingKeyEpoch: bundle.signingKeyEpoch,
      baselineRevision: bundle.baselineRevision,
      effectiveRevision: bundle.effectiveRevision,
      authenticatedEnvelopeDigest: authenticatedEffectivePolicyEnvelopeDigestV2(bundle),
      canonicalPayloadSha256: bundle.canonicalPayloadSha256,
    };
    expect(validateEffectivePolicyMonotonicityV2(bundle, current)).toBe("retry");
    expect(() =>
      validateEffectivePolicyMonotonicityV2(
        { ...bundle, effectiveRevision: bundle.effectiveRevision - 1 },
        current,
      ),
    ).toThrow();
    expect(() =>
      validateEffectivePolicyMonotonicityV2(
        { ...bundle, baselineRevision: bundle.baselineRevision + 1 },
        current,
      ),
    ).toThrow();
    expect(() =>
      validateEffectivePolicyMonotonicityV2(
        {
          ...bundle,
          signingKeyEpoch: bundle.signingKeyEpoch + 1,
          signatures: [{ epoch: bundle.signingKeyEpoch + 1, signature }],
        },
        current,
      ),
    ).toThrow();
    expect(() =>
      validateEffectivePolicyMonotonicityV2(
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

describe("policy trust bootstrap and transition v2 context binding", () => {
  const bootstrap = {
    schemaId: "urn:brewmdm:protocol:policy-trust-bootstrap:v2",
    protocolVersion: 2,
    instanceId,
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
    schemaId: "urn:brewmdm:protocol:policy-trust-transition:v2",
    protocolVersion: 2,
    instanceId,
    currentKeyEpoch: 3,
    currentKeyFingerprint: publicKeyFingerprint,
    nextKeyEpoch: 4,
    nextPolicyRootPublicKey: nextPublicKey,
    nextKeyFingerprint: nextPublicKeyFingerprint,
    schemaRevision: "brewmdm.policy-trust-transition/v2",
    rootSignature: signature,
    newKeyProof: signature,
  } as const;

  it("decodes closed documents and rejects context/epoch/key substitutions before any caller authority claim", () => {
    expect(decodePolicyTrustBootstrapTransportV2(Buffer.from(JSON.stringify(bootstrap)))).toEqual(
      bootstrap,
    );
    expect(decodePolicyTrustTransitionTransportV2(Buffer.from(JSON.stringify(transition)))).toEqual(
      transition,
    );
    expect(() =>
      decodePolicyTrustTransitionTransportV2(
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
      decodePolicyTrustBootstrapTransportV2(
        Buffer.from(
          JSON.stringify({ ...bootstrap, canonicalOrigin: "https://brewmdm.example:443" }),
        ),
      ),
    ).toThrow();
    expect(() =>
      decodePolicyTrustBootstrapTransportV2(
        Buffer.from(
          JSON.stringify({ ...bootstrap, canonicalOrigin: "https://brewmdm.example:65536" }),
        ),
      ),
    ).toThrow();
    expect(() =>
      validatePolicyTrustBootstrapV2(bootstrap, {
        instanceId,
        deviceId,
        deviceKeyFingerprint: publicKeyFingerprint,
        deviceAuthorityVersion: 5,
        canonicalOrigin: "https://brewmdm.example",
        policyKeyEpoch: 3,
      }),
    ).not.toThrow();
    expect(() =>
      validatePolicyTrustBootstrapV2(bootstrap, {
        instanceId,
        deviceId,
        deviceKeyFingerprint: publicKeyFingerprint,
        deviceAuthorityVersion: 6,
        canonicalOrigin: "https://brewmdm.example",
        policyKeyEpoch: 3,
      }),
    ).toThrow();
    expect(() =>
      validatePolicyTrustTransitionV2(transition, {
        instanceId,
        currentKeyEpoch: 3,
        currentKeyFingerprint: publicKeyFingerprint,
      }),
    ).not.toThrow();
    expect(() =>
      validatePolicyTrustTransitionV2(transition, {
        instanceId,
        currentKeyEpoch: 2,
        currentKeyFingerprint: publicKeyFingerprint,
      }),
    ).toThrow();
  });
});

describe("effective-policy v2 literal cross-language vectors", () => {
  it("uses the independent canonical bytes and genuine ES256 signatures", () => {
    expect(
      Buffer.from(canonicalizeEffectivePolicyPayloadV2(vectors.bundle.payload)).toString("utf8"),
    ).toBe(vectors.signedEnvelope.canonicalPayload);
    expect(Buffer.from(buildEffectivePolicySignedBytesV2(vectors.bundle)).toString("hex")).toBe(
      vectors.signedEnvelope.signedBytesHex,
    );
    expect(
      verifyEffectivePolicyBundleV2(trustFromVector(vectors.pinnedTrust), vectors.bundle),
    ).toBe(true);

    expect(
      Buffer.from(buildPolicyTrustBootstrapSignedBytesV2(vectors.bootstrap)).toString("hex"),
    ).toBe(vectors.bootstrapSignedBytes.signedBytesHex);
    expect(verifyPolicyTrustBootstrapSignatureV2(vectors.bootstrap)).toBe(true);

    expect(
      Buffer.from(buildPolicyTrustTransitionSignedBytesV2(vectors.transition)).toString("hex"),
    ).toBe(vectors.transitionSignedBytes.rootSignedBytesHex);
    expect(
      Buffer.from(buildPolicyTrustTransitionNewKeyProofBytesV2(vectors.transition)).toString("hex"),
    ).toBe(vectors.transitionSignedBytes.newKeyProofBytesHex);
    expect(verifyPolicyTrustTransitionV2(vectors.rootPublicKey, vectors.transition)).toBe(true);
  });

  it("writes RFC 8785 targetVersion strings byte for byte with the shared quoting vector", () => {
    expect(vectors.canonicalQuoting.cases).toHaveLength(17);
    for (const entry of vectors.canonicalQuoting.cases) {
      const base = vectors.upgradeSafetyCanonicalization.payload;
      const [first, ...rest] = base.upgradeSafety?.packages ?? [];
      if (base.upgradeSafety === undefined || first === undefined) {
        throw new Error("shared payload has no upgrade-safety package");
      }
      const payload: EffectivePolicyPayloadV2 = {
        ...base,
        upgradeSafety: {
          ...base.upgradeSafety,
          packages: [{ ...first, targetVersion: entry.targetVersion }, ...rest],
        },
      };
      const encoded = canonicalizeEffectivePolicyPayloadV2(
        decodeEffectivePolicyPayloadV2(new TextEncoder().encode(JSON.stringify(payload))),
      );
      expect(Buffer.from(encoded).toString("utf8"), entry.id).toBe(entry.canonicalPayload);
      expect(encoded.byteLength, entry.id).toBe(entry.canonicalPayloadLength);
      expect(createHash("sha256").update(encoded).digest("base64url"), entry.id).toBe(
        entry.canonicalPayloadSha256,
      );
    }
  });

  it("canonicalizes escaped upgrade-safety fields from the shared vector", () => {
    const encoded = canonicalizeEffectivePolicyPayloadV2(
      vectors.upgradeSafetyCanonicalization.payload,
    );
    expect(Buffer.from(encoded).toString("utf8")).toBe(
      vectors.upgradeSafetyCanonicalization.canonicalPayload,
    );
    expect(encoded.byteLength).toBe(vectors.upgradeSafetyCanonicalization.canonicalPayloadLength);
    expect(createHash("sha256").update(encoded).digest("base64url")).toBe(
      vectors.upgradeSafetyCanonicalization.canonicalPayloadSha256,
    );

    const invalid = JSON.parse(
      readFileSync(resolve(process.cwd(), "../vectors/invalid/effective-policy-v2.json"), "utf8"),
    ) as { readonly payloads: Record<string, EffectivePolicyPayloadV2> };
    for (const name of [
      "upgrade-safety-blocking-behavior-unknown",
      "upgrade-safety-packages-null",
      "upgrade-safety-blocking-processes-null",
    ]) {
      const invalidPayload = invalid.payloads[name];
      if (invalidPayload === undefined)
        throw new Error(`missing shared upgrade-safety negative ${name}`);
      expect(() => canonicalizeEffectivePolicyPayloadV2(invalidPayload)).toThrow();
    }
  });

  it("consumes policy vector evaluator cases at the immutable package-resolution seam", () => {
    const invalid = JSON.parse(
      readFileSync(resolve(process.cwd(), "../vectors/invalid/effective-policy-v2.json"), "utf8"),
    ) as {
      readonly payloads: Record<string, EffectivePolicyPayloadV2>;
    };
    const payloadFor = (id: string): EffectivePolicyPayloadV2 => {
      const payload = invalid.payloads[id];
      if (payload === undefined) throw new Error(`missing policy payload ${id}`);
      return payload;
    };
    expect(
      evaluateEffectivePolicyPackageV2(payloadFor("open-open"), {
        kind: "formula",
        identity: "homebrew/core/wget",
        isLocalPath: false,
      }),
    ).toBe("admitted");
    expect(
      evaluateEffectivePolicyPackageV2(payloadFor("allowlist-empty"), {
        kind: "formula",
        identity: "homebrew/core/wget",
        isLocalPath: false,
      }),
    ).toBe("denied");
    expect(
      evaluateEffectivePolicyResolvedCollectionV2(payloadFor("formula-allow-wget"), [
        { kind: "formula", identity: "homebrew/core/wget", isLocalPath: false },
        { kind: "formula", identity: "homebrew/core/libidn2", isLocalPath: false },
      ]),
    ).toEqual(["admitted", "denied"]);
    expect(() =>
      canonicalizeEffectivePolicyPayloadV2(payloadFor("required-prohibited-overlap")),
    ).toThrow();
  });

  it("rejects the literal crypto, frame and raw-ingress negatives", () => {
    const invalid = JSON.parse(
      readFileSync(resolve(process.cwd(), "../vectors/invalid/effective-policy-v2.json"), "utf8"),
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
      verifyEffectivePolicyBundleV2(pinnedTrust, {
        ...vectors.bundle,
        signatures: [{ epoch: 3, signature: valueFor("signature-substitution") }],
      }),
    ).toBe(false);
    const signed = buildEffectivePolicySignedBytesV2(vectors.bundle);
    expect(() => parseEffectivePolicySignedBytesV2(signed.subarray(0, -1))).toThrow();
    expect(() =>
      parseEffectivePolicySignedBytesV2(Buffer.concat([signed, Buffer.of(0)])),
    ).toThrow();
  });

  it("accepts only the exact pinned instance, device, epoch, root and fingerprint", () => {
    const oldRootSignature = vectors.bundle.signatures[0];
    if (oldRootSignature === undefined) throw new Error("missing effective-policy signature");
    for (const trust of [
      { ...pinnedTrust, instanceId: "ffffffff-ffff-ffff-ffff-ffffffffffff" },
      { ...pinnedTrust, deviceId: "ffffffff-ffff-ffff-ffff-ffffffffffff" },
      { ...pinnedTrust, signingKeyEpoch: 4 },
      { ...pinnedTrust, policyRootFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA" },
      {
        ...pinnedTrust,
        policyRootPublicKey: vectors.nextRootPublicKey,
        policyRootFingerprint: vectors.nextRootFingerprint,
      },
    ] satisfies EffectivePolicyTrustContextV2[]) {
      expect(verifyEffectivePolicyBundleV2(trust, vectors.bundle)).toBe(false);
    }

    const postTransitionTrust: EffectivePolicyTrustContextV2 = {
      ...pinnedTrust,
      signingKeyEpoch: 4,
      policyRootPublicKey: vectors.nextRootPublicKey,
      policyRootFingerprint: vectors.nextRootFingerprint,
    };
    expect(verifyEffectivePolicyBundleV2(postTransitionTrust, vectors.bundle)).toBe(false);
    expect(
      verifyEffectivePolicyBundleV2(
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
      readFileSync(resolve(process.cwd(), "../vectors/invalid/effective-policy-v2.json"), "utf8"),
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
      decodePolicyTrustTransitionTransportV2(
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
    expect(verifyEffectivePolicyBundleV2(vectorPinnedTrust, vectors.bundle)).toBe(true);
    expect(verifyEffectivePolicyBundleV2(vectorPostTransitionTrust, vectors.bundle)).toBe(false);
  });
});
