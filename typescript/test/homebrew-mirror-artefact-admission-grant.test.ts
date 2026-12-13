import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  buildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1,
  decodeHomebrewMirrorArtefactAdmissionGrantV1,
  type EffectivePolicyTrustContextV2,
  encodeCanonicalBase64urlV1,
  encodeHomebrewMirrorArtefactAdmissionGrantV1,
  type HomebrewMirrorArtefactAdmissionGrantV1,
  homebrewMirrorArtefactAdmissionGrantDomainV1,
  homebrewMirrorArtefactAdmissionGrantLimitsV1,
  validateP1363SignatureV1,
  validateP256PublicKeyV1,
  validHomebrewMirrorArtefactAdmissionGrantV1,
  verifyHomebrewMirrorArtefactAdmissionGrantSignatureV1,
  verifyHomebrewMirrorArtefactAdmissionGrantV1,
} from "../src/index.js";

type GrantEntry = {
  readonly grant: HomebrewMirrorArtefactAdmissionGrantV1;
  readonly grantBodyUTF8: string;
  readonly signedFramesHex: readonly string[];
  readonly signedBytesHex: string;
  readonly signedBytesSha256: string;
};

type VectorTrust = {
  readonly instanceId: string;
  readonly deviceId: string;
  readonly policyKeyEpoch: number;
  readonly policyRootPublicKey: string;
  readonly policyRootFingerprint: string;
};

type ValidVector = {
  readonly domain: string;
  readonly rootPublicKey: string;
  readonly rootFingerprint: string;
  readonly pinnedTrust: VectorTrust;
  readonly boundaryPinnedTrust: VectorTrust;
  readonly install: GrantEntry;
  readonly upgrade: GrantEntry;
  readonly boundary: GrantEntry;
};

type InvalidVector = {
  readonly requiredMembers: readonly string[];
  readonly decodeInvalidCases: readonly {
    readonly id: string;
    readonly schemaAccepts?: boolean;
    readonly mutation: Readonly<Record<string, unknown>>;
  }[];
  readonly tamperSignatureCases: readonly {
    readonly frame: number;
    readonly id: string;
    readonly mutation: Readonly<Record<string, unknown>>;
  }[];
  readonly crossDomainEffectivePolicySignature: string;
};

const read = (path: string): Buffer => readFileSync(new URL(`../../${path}`, import.meta.url));
const valid = JSON.parse(
  read("vectors/valid/homebrew-mirror-artefact-admission-grant-v1.json").toString("utf8"),
) as ValidVector;
const invalid = JSON.parse(
  read("vectors/invalid/homebrew-mirror-artefact-admission-grant-v1.json").toString("utf8"),
) as InvalidVector;
const utf8 = (value: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(value));

function toTrustContext(trust: VectorTrust): EffectivePolicyTrustContextV2 {
  return {
    instanceId: trust.instanceId,
    deviceId: trust.deviceId,
    signingKeyEpoch: trust.policyKeyEpoch,
    policyRootPublicKey: trust.policyRootPublicKey,
    policyRootFingerprint: trust.policyRootFingerprint,
  };
}

function splitFrames(bytes: Uint8Array, expectedCount: number): Uint8Array[] {
  const frames: Uint8Array[] = [];
  let offset = 0;
  while (offset < bytes.byteLength) {
    expect(offset + 2).toBeLessThanOrEqual(bytes.byteLength);
    const length = ((bytes[offset] ?? 0) << 8) | (bytes[offset + 1] ?? 0);
    offset += 2;
    expect(offset + length).toBeLessThanOrEqual(bytes.byteLength);
    frames.push(bytes.subarray(offset, offset + length));
    offset += length;
  }
  expect(frames).toHaveLength(expectedCount);
  return frames;
}

describe("homebrew mirror artefact admission grant v1", () => {
  it("decodes, encodes, frames and verifies all shared valid vectors", () => {
    expect(valid.domain).toBe(homebrewMirrorArtefactAdmissionGrantDomainV1);
    const rawRootKey = validateP256PublicKeyV1(valid.rootPublicKey);
    expect(createHash("sha256").update(rawRootKey).digest("base64url")).toBe(valid.rootFingerprint);

    const cases = [
      ["install", valid.install, toTrustContext(valid.pinnedTrust)],
      ["upgrade", valid.upgrade, toTrustContext(valid.pinnedTrust)],
      ["boundary", valid.boundary, toTrustContext(valid.boundaryPinnedTrust)],
    ] as const;

    for (const [name, entry, trust] of cases) {
      const decoded = decodeHomebrewMirrorArtefactAdmissionGrantV1(
        new TextEncoder().encode(entry.grantBodyUTF8),
      );
      expect(decoded, name).toEqual(entry.grant);
      expect(validHomebrewMirrorArtefactAdmissionGrantV1(decoded), name).toBe(true);
      expect(
        new TextDecoder().decode(encodeHomebrewMirrorArtefactAdmissionGrantV1(decoded)),
        name,
      ).toBe(entry.grantBodyUTF8);

      const signedBytes = buildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(decoded);
      expect(Buffer.from(signedBytes).toString("hex"), name).toBe(entry.signedBytesHex);
      expect(createHash("sha256").update(signedBytes).digest("base64url"), name).toBe(
        entry.signedBytesSha256,
      );
      const frames = splitFrames(
        signedBytes,
        homebrewMirrorArtefactAdmissionGrantLimitsV1.signedFrames,
      );
      expect(
        frames.map((frame) => Buffer.from(frame).toString("hex")),
        name,
      ).toEqual(entry.signedFramesHex);

      // Unsigned object builds the exact same preimage while valid/encode refuse it.
      const { signature: _omitted, ...unsigned } = decoded;
      expect(
        Buffer.from(buildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(unsigned)).toString(
          "hex",
        ),
        name,
      ).toBe(entry.signedBytesHex);
      expect(validHomebrewMirrorArtefactAdmissionGrantV1(unsigned), name).toBe(false);
      expect(() =>
        encodeHomebrewMirrorArtefactAdmissionGrantV1({ ...decoded, signature: "" }),
      ).toThrow();

      expect(
        verifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(valid.rootPublicKey, decoded),
        name,
      ).toBe(true);
      expect(
        verifyHomebrewMirrorArtefactAdmissionGrantV1(decoded, trust, decoded.expiresAt - 1),
        name,
      ).toBe(true);

      // Independent node:crypto ECDSA verification against the fixture preimage.
      const rawSig = validateP1363SignatureV1(decoded.signature);
      const cryptoKey = createPublicKey({
        key: {
          kty: "EC",
          crv: "P-256",
          x: encodeCanonicalBase64urlV1(rawRootKey.subarray(1, 33)),
          y: encodeCanonicalBase64urlV1(rawRootKey.subarray(33, 65)),
        },
        format: "jwk",
      });
      expect(
        verify("sha256", signedBytes, { key: cryptoKey, dsaEncoding: "ieee-p1363" }, rawSig),
        name,
      ).toBe(true);
    }
  });

  it("applies every value from the limits file and enforces offline trust and clock bounds", () => {
    const limits = JSON.parse(
      read("schema/homebrew-mirror-artefact-admission-grant-limits.v1.json").toString("utf8"),
    );
    expect(homebrewMirrorArtefactAdmissionGrantLimitsV1).toEqual(limits);

    const body = valid.install.grantBodyUTF8;
    const atBound = body + " ".repeat(limits.ingressBytes - Buffer.byteLength(body));
    const grant = decodeHomebrewMirrorArtefactAdmissionGrantV1(new TextEncoder().encode(atBound));
    expect(grant).toEqual(valid.install.grant);
    expect(() =>
      decodeHomebrewMirrorArtefactAdmissionGrantV1(new TextEncoder().encode(`${atBound} `)),
    ).toThrow();

    // Leading UTF-8 BOM and trailing token refused.
    const withBom = new Uint8Array([0xef, 0xbb, 0xbf, ...new TextEncoder().encode(body)]);
    expect(() => decodeHomebrewMirrorArtefactAdmissionGrantV1(withBom)).toThrow();
    expect(() =>
      decodeHomebrewMirrorArtefactAdmissionGrantV1(new TextEncoder().encode(`${body} {}`)),
    ).toThrow();

    // Offline clock bounds: half-open expiry and future-issue skew.
    const trust = toTrustContext(valid.pinnedTrust);
    expect(verifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.expiresAt - 1)).toBe(
      true,
    );
    expect(verifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.expiresAt)).toBe(false);
    expect(verifyHomebrewMirrorArtefactAdmissionGrantV1(grant, trust, grant.expiresAt + 1)).toBe(
      false,
    );
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantV1(
        grant,
        trust,
        grant.issuedAt - limits.maximumClockSkewSeconds,
      ),
    ).toBe(true);
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantV1(
        grant,
        trust,
        grant.issuedAt - limits.maximumClockSkewSeconds - 1,
      ),
    ).toBe(false);
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantV1(
        grant,
        trust,
        limits.maximumTimestampSeconds + 1,
      ),
    ).toBe(false);

    // Pinned trust mismatches fail closed.
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantV1(
        grant,
        { ...trust, instanceId: "018f3f66-2bd9-7b70-8000-0000000000ff" },
        grant.issuedAt,
      ),
    ).toBe(false);
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantV1(
        grant,
        { ...trust, deviceId: "018f3f66-2bd9-7b70-8000-0000000000fe" },
        grant.issuedAt,
      ),
    ).toBe(false);
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantV1(
        grant,
        { ...trust, signingKeyEpoch: trust.signingKeyEpoch + 1 },
        grant.issuedAt,
      ),
    ).toBe(false);
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantV1(
        grant,
        { ...trust, policyRootFingerprint: grant.offerDigest },
        grant.issuedAt,
      ),
    ).toBe(false);

    const otherKey =
      "BJwQv2nTGpeMFQg1DTLCf7xgTB82hpgFfhlYKQ3leExYcA0UzGKGdjIOuzTQatH7nr6gMK4DFsrrE4jzR0gZZVQ";
    const otherFingerprint = createHash("sha256")
      .update(validateP256PublicKeyV1(otherKey))
      .digest("base64url");
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantV1(
        grant,
        {
          ...trust,
          policyRootPublicKey: otherKey,
          policyRootFingerprint: otherFingerprint,
        },
        grant.issuedAt,
      ),
    ).toBe(false);
  });

  it("refuses every shared invalid vector, raw fixture, all 23 single-frame tampers and cross-domain signatures", () => {
    // Missing each required member.
    for (const member of invalid.requiredMembers) {
      const candidate: Record<string, unknown> = { ...valid.install.grant };
      delete candidate[member];
      expect(() => decodeHomebrewMirrorArtefactAdmissionGrantV1(utf8(candidate)), member).toThrow();
    }

    // All 56 decode-invalid cases (including lifetime > 900, expiresAt <= issuedAt, pad bits, high-S).
    expect(invalid.decodeInvalidCases).toHaveLength(56);
    let highSSig = "";
    for (const item of invalid.decodeInvalidCases) {
      if (item.id === "high-s-signature") {
        highSSig = item.mutation.signature as string;
      }
      expect(
        () =>
          decodeHomebrewMirrorArtefactAdmissionGrantV1(
            utf8({ ...valid.install.grant, ...item.mutation }),
          ),
        item.id,
      ).toThrow();
    }

    // High-S signature must also fail verification directly.
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(valid.rootPublicKey, {
        ...valid.install.grant,
        signature: highSSig,
      }),
    ).toBe(false);

    // All 6 raw wire fixtures.
    for (const name of [
      "homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
      "homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
      "homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
      "homebrew-mirror-artefact-admission-grant-escaped-member.raw",
      "homebrew-mirror-artefact-admission-grant-nested-member.raw",
      "homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
    ]) {
      expect(
        () => decodeHomebrewMirrorArtefactAdmissionGrantV1(read(`vectors/invalid/${name}`)),
        name,
      ).toThrow();
    }

    // All 23 single-frame tampering mutations must decode cleanly and fail signature verification.
    expect(invalid.tamperSignatureCases).toHaveLength(
      homebrewMirrorArtefactAdmissionGrantLimitsV1.signedFrames,
    );
    const originalHex = Buffer.from(
      buildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(valid.install.grant),
    ).toString("hex");
    for (const item of invalid.tamperSignatureCases) {
      const decoded = decodeHomebrewMirrorArtefactAdmissionGrantV1(
        utf8({ ...valid.install.grant, ...item.mutation }),
      );
      if (item.frame >= 3) {
        const mutatedHex = Buffer.from(
          buildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(decoded),
        ).toString("hex");
        expect(mutatedHex, item.id).not.toBe(originalHex);
      }
      expect(
        verifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(valid.rootPublicKey, decoded),
        item.id,
      ).toBe(false);
    }

    // Cross-domain effective-policy:v2 signature produced by the same key must decode and fail verification.
    const crossDomainBytes = encodeHomebrewMirrorArtefactAdmissionGrantV1({
      ...valid.install.grant,
      signature: invalid.crossDomainEffectivePolicySignature,
    });
    const decodedCross = decodeHomebrewMirrorArtefactAdmissionGrantV1(crossDomainBytes);
    expect(
      verifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(valid.rootPublicKey, decodedCross),
    ).toBe(false);
  });
});
