import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  buildVersionLockReceiptSignedBytesV1,
  buildEffectivePolicySignedBytesV3,
  canonicalizeEffectivePolicyPayloadV3,
  canonicalizeVersionLockManifestV1,
  decodeEffectivePolicyTransportV3,
  decodeVersionLockManifestV1,
  decodeVersionLockReceiptV1,
  verifyEffectivePolicySignatureV3,
  verifyVersionLockReceiptV1,
  versionLockManifestDigestV1,
  versionLockVisibilityLimitsV1,
} from "../src/version-lock.js";
import type {
  VersionLockApplicationReceiptV1,
  VersionLockVisibilityManifestV1,
} from "../src/version-lock-generated.js";
const root = resolve(import.meta.dirname, "../..");
const vector = JSON.parse(
  readFileSync(resolve(root, "vectors/valid/version-lock-visibility-v1.json"), "utf8"),
);
describe("version-lock visibility v1", () => {
  it("selects dependencies and availability by OS and architecture", () => {
    const manifest = vector.linuxManifest as VersionLockVisibilityManifestV1;
    const bytes = canonicalizeVersionLockManifestV1(manifest);
    expect(versionLockManifestDigestV1(manifest)).toBe(vector.linuxManifestDigest);
    expect(decodeVersionLockManifestV1(bytes)).toEqual(manifest);
    for (const invalid of vector.invalidLinuxManifests) {
      expect(() => decodeVersionLockManifestV1(new TextEncoder().encode(invalid))).toThrow();
    }
    const bad = structuredClone(vector.linuxManifest);
    bad.formulae[1].platformDetails[1].unavailableReason = "x".repeat(
      versionLockVisibilityLimitsV1.reasonUtf8Bytes + 1,
    );
    expect(() => canonicalizeVersionLockManifestV1(bad)).toThrow();
    bad.formulae[1].platformDetails[1].unavailableReason = "";
    expect(() => canonicalizeVersionLockManifestV1(bad)).toThrow();
    bad.formulae[1].platformDetails[1].unavailableReason = "missing";
    bad.formulae[1].dependencies = ["homebrew/core/libyaml"];
    expect(() => canonicalizeVersionLockManifestV1(bad)).toThrow();
  });
  it("canonicalizes strict manifests and excludes custody fields", () => {
    const manifest = vector.manifest as VersionLockVisibilityManifestV1;
    expect(versionLockManifestDigestV1(manifest)).toBe(vector.manifestDigest);
    const bytes = canonicalizeVersionLockManifestV1(manifest);
    expect(decodeVersionLockManifestV1(bytes)).toEqual(manifest);
    expect(() =>
      decodeVersionLockManifestV1(
        new TextEncoder().encode(JSON.stringify({ ...manifest, artifactClosure: "no" })),
      ),
    ).toThrow();
  });
  it("shares ampersand canonical bytes and rejects Unicode digits as ASCII hex", () => {
    const manifest = {
      ...(vector.manifest as VersionLockVisibilityManifestV1),
      generatorVersion: vector.ampersandGeneratorVersion,
    };
    const canonical = canonicalizeVersionLockManifestV1(manifest);
    expect(new TextDecoder().decode(canonical)).toContain(
      '"generatorVersion":"brewmdm-control-plane/1 & visibility"',
    );
    expect(new TextDecoder().decode(canonical)).not.toContain("\\u0026");
    expect(versionLockManifestDigestV1(manifest)).toBe(vector.ampersandManifestDigest);
    expect(() =>
      canonicalizeVersionLockManifestV1({
        ...manifest,
        brewfileSourceDigest: "١".repeat(64),
      }),
    ).toThrow();
    expect(() =>
      canonicalizeVersionLockManifestV1({
        ...manifest,
        snapshot: { ...manifest.snapshot, tapCommit: "١".repeat(40) },
      }),
    ).toThrow();
  });
  it("freezes signed receipt frames and identity coverage", () => {
    const receipt = vector.receipt as VersionLockApplicationReceiptV1;
    expect(decodeVersionLockReceiptV1(new TextEncoder().encode(JSON.stringify(receipt)))).toEqual(
      receipt,
    );
    expect(Buffer.from(buildVersionLockReceiptSignedBytesV1(receipt)).toString("hex")).toBe(
      vector.signedBytesHex,
    );
    expect(verifyVersionLockReceiptV1(receipt, vector.publicKey)).toBe(true);
    expect(
      verifyVersionLockReceiptV1({ ...receipt, effectiveRevision: 81 }, vector.publicKey),
    ).toBe(false);
    expect(() =>
      decodeVersionLockReceiptV1(
        new TextEncoder().encode(
          JSON.stringify({
            ...receipt,
            deviceKeyFingerprint: `${receipt.deviceKeyFingerprint.slice(0, -1)}5`,
          }),
        ),
      ),
    ).toThrow();
    expect(() =>
      decodeVersionLockReceiptV1(
        new TextEncoder().encode(
          JSON.stringify({
            ...receipt,
            signature: { ...receipt.signature, value: `${receipt.signature.value.slice(0, -1)}x` },
          }),
        ),
      ),
    ).toThrow();
  });
  it("requires the visibility capability for v3", () => {
    const rootVector = JSON.parse(
      readFileSync(resolve(root, "vectors/valid/effective-policy-v2.json"), "utf8"),
    );
    const payload = {
      ...rootVector.bundle.payload,
      schemaRevision: "brewmdm.effective-policy/v3",
      versionLockAssignment: {
        schemaId: "urn:brewmdm:protocol:version-lock-assignment:v1",
        schemaVersion: 1,
        semantic: "advisory-desired-state",
        requiredConsumerCapability: "version-locking-visibility/v1",
        effectiveRevision: rootVector.bundle.effectiveRevision,
        manifestDigest: "a".repeat(64),
        snapshotId: "snapshot-1",
        issuedAt: "2026-08-29T21:00:00Z",
      },
    };
    const canonicalPayload = canonicalizeEffectivePolicyPayloadV3(payload);
    expect(() =>
      canonicalizeEffectivePolicyPayloadV3({
        ...payload,
        schemaRevision: "brewmdm.effective-policy/v2",
      }),
    ).toThrow();
    expect(
      canonicalizeEffectivePolicyPayloadV3({ ...payload, administratorContact: undefined }),
    ).toEqual(canonicalPayload);
    const bundle = {
      ...rootVector.bundle,
      schemaId: "urn:brewmdm:protocol:effective-policy:v3",
      protocolVersion: 3,
      payload,
      canonicalPayloadSha256: createHash("sha256").update(canonicalPayload).digest("base64url"),
      canonicalPayloadLength: canonicalPayload.byteLength,
    };
    const bytes = new TextEncoder().encode(JSON.stringify(bundle));
    expect(() => decodeEffectivePolicyTransportV3(bytes, [])).toThrow();
    expect(
      decodeEffectivePolicyTransportV3(bytes, ["version-locking-visibility/v1"]).protocolVersion,
    ).toBe(3);
    const signed = buildEffectivePolicySignedBytesV3(bundle, ["version-locking-visibility/v1"]);
    expect(signed["brewmdm.effective-policy".length + 4]).toBe(3);
    const selected = bundle.signatures.at(-1);
    if (selected === undefined) throw new Error("shared bundle must contain a signature");
    const otherSignature = vector.receipt.signature.value;
    expect(() =>
      verifyEffectivePolicySignatureV3(vector.publicKey, otherSignature, bundle, [
        "version-locking-visibility/v1",
      ]),
    ).toThrow();
    expect(() =>
      verifyEffectivePolicySignatureV3(
        vector.publicKey,
        selected.signature,
        { ...bundle, signatures: [{ ...selected, epoch: bundle.signingKeyEpoch - 1 }] },
        ["version-locking-visibility/v1"],
      ),
    ).toThrow();
    const multiSignatureBundle = {
      ...bundle,
      signatures: [{ epoch: bundle.signingKeyEpoch - 1, signature: otherSignature }, selected],
    };
    expect(() =>
      verifyEffectivePolicySignatureV3(vector.publicKey, otherSignature, multiSignatureBundle, [
        "version-locking-visibility/v1",
      ]),
    ).toThrow();
    expect(
      verifyEffectivePolicySignatureV3(vector.publicKey, selected.signature, multiSignatureBundle, [
        "version-locking-visibility/v1",
      ]),
    ).toBe(false);
    for (const invalid of [
      { ...bundle, unknown: true },
      {
        ...bundle,
        payload: { ...payload, formulae: { ...payload.formulae, admission: "invalid" } },
      },
      { ...bundle, canonicalPayloadLength: 1 },
      {
        ...bundle,
        signatures: [{ ...bundle.signatures[0], signature: "AA" }, ...bundle.signatures.slice(1)],
      },
    ]) {
      expect(() =>
        decodeEffectivePolicyTransportV3(new TextEncoder().encode(JSON.stringify(invalid)), [
          "version-locking-visibility/v1",
        ]),
      ).toThrow();
    }
    const bundleText = JSON.stringify(bundle);
    for (const [from, to] of [
      ['"protocolVersion":3', '"protocolVersion":3.0'],
      ['"baselineRevision":7', '"baselineRevision":7e0'],
      ['"baselineRevision":7', '"baselineRevision":-0'],
      ['"schemaVersion":1', '"schemaVersion":1.0'],
      ['"protocolVersion":3', '"\\u0070rotocolVersion":3'],
      ['"schemaVersion":1', '"\\u0073chemaVersion":1'],
    ] as const) {
      expect(bundleText.split(from).length - 1, from).toBe(1);
      expect(
        () =>
          decodeEffectivePolicyTransportV3(
            new TextEncoder().encode(bundleText.replace(from, () => to)),
            ["version-locking-visibility/v1"],
          ),
        to,
      ).toThrow();
    }
  });
});
describe("effective-policy v3 canonical strings", () => {
  it("writes the shared RFC 8785 quoting vector with only schemaRevision changed", () => {
    const policy = JSON.parse(
      readFileSync(resolve(root, "vectors/valid/effective-policy-v2.json"), "utf8"),
    );
    const cases = policy.canonicalQuoting.cases as readonly {
      readonly id: string;
      readonly targetVersion: string;
      readonly canonicalPayload: string;
    }[];
    expect(cases).toHaveLength(17);
    const base = policy.upgradeSafetyCanonicalization.payload;
    const [first, ...rest] = base.upgradeSafety.packages;
    for (const entry of cases) {
      const payload = {
        ...base,
        schemaRevision: "brewmdm.effective-policy/v3",
        upgradeSafety: {
          ...base.upgradeSafety,
          packages: [{ ...first, targetVersion: entry.targetVersion }, ...rest],
        },
      };
      const expected = entry.canonicalPayload.replace(
        '"schemaRevision":"brewmdm.effective-policy/v2"',
        '"schemaRevision":"brewmdm.effective-policy/v3"',
      );
      expect(expected, entry.id).not.toBe(entry.canonicalPayload);
      expect(
        Buffer.from(canonicalizeEffectivePolicyPayloadV3(payload)).toString("utf8"),
        entry.id,
      ).toBe(expected);
    }
  });
});
