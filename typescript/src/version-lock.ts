import { createHash, createPublicKey, verify } from "node:crypto";
import { validateP256PublicKeyV1, validateP1363SignatureV1 } from "./device-authentication.js";
import { decodeStrictJSONValue } from "./strict-json-preflight.js";
import {
  canonicalizeEffectivePolicyPayloadV2,
  decodeEffectivePolicyTransportV2,
  effectivePolicyDomainV2,
  effectivePolicyProtocolLimitsV2,
} from "./effective-policy.js";
import type {
  EffectivePolicyBundleV2,
  EffectivePolicyPayloadV2,
} from "./effective-policy-generated.js";
import {
  versionLockApplicationReceiptSchemaIdV1,
  versionLockAssignmentSchemaIdV1,
  versionLockVisibilityLimitsV1,
  versionLockVisibilityManifestSchemaIdV1,
  versionLockVisibilityPatternsV1,
  type VersionLockApplicationReceiptV1,
  type VersionLockAssignmentV1,
  type VersionLockVisibilityManifestV1,
} from "./version-lock-generated.js";

export * from "./version-lock-generated.js";
export const versionLockVisibilityCapabilityV1 = "version-locking-visibility/v1" as const;
export const versionLockReceiptDomainV1 = "brewmdm version-lock-application-receipt v1" as const;
export class VersionLockProtocolError extends Error {}
const encoder = new TextEncoder();
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const digest = new RegExp(`^[0-9a-f]{${versionLockVisibilityLimitsV1.digestBytes * 2}}$`);
const identity = new RegExp(versionLockVisibilityPatternsV1.packageIdentity);
const base64URL32 = new RegExp(versionLockVisibilityPatternsV1.base64URL32);
const base64URL64 = new RegExp(versionLockVisibilityPatternsV1.base64URL64);
const fail = (): never => {
  throw new VersionLockProtocolError("invalid version-lock visibility protocol");
};
const object = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const exact = (v: Record<string, unknown>, keys: readonly string[]) =>
  Object.keys(v).length === keys.length && keys.every((k) => Object.hasOwn(v, k));
const safe = (v: unknown): v is number =>
  typeof v === "number" &&
  Number.isSafeInteger(v) &&
  v >= 0 &&
  v <= versionLockVisibilityLimitsV1.maximumSafeInteger;
const printable = (
  v: unknown,
  max: number = versionLockVisibilityLimitsV1.textUtf8Bytes,
): v is string =>
  typeof v === "string" &&
  encoder.encode(v).length > 0 &&
  encoder.encode(v).length <= max &&
  /^[\x20-\x7e]+$/.test(v);
const timestampPattern = new RegExp(versionLockVisibilityPatternsV1.timestamp);
const timestamp = (v: unknown): v is string =>
  typeof v === "string" && timestampPattern.test(v) && !Number.isNaN(Date.parse(v));

export type EffectivePolicyPayloadV3 = Omit<EffectivePolicyPayloadV2, "schemaRevision"> & {
  readonly schemaRevision: "brewmdm.effective-policy/v3";
  readonly versionLockAssignment?: VersionLockAssignmentV1;
};
export type EffectivePolicyBundleV3 = Omit<
  EffectivePolicyBundleV2,
  "schemaId" | "protocolVersion" | "payload"
> & {
  readonly schemaId: "urn:brewmdm:protocol:effective-policy:v3";
  readonly protocolVersion: 3;
  readonly payload: EffectivePolicyPayloadV3;
};

export function decodeEffectivePolicyTransportV3(
  bytes: Uint8Array,
  capabilities: readonly string[],
): EffectivePolicyBundleV3 {
  const value: any = parse(bytes, versionLockVisibilityLimitsV1.manifestIngressBytes, true);
  if (!object(value)) fail();
  if (
    !exact(value, [
      "schemaId",
      "protocolVersion",
      "instanceId",
      "deviceId",
      "baselineRevision",
      "effectiveRevision",
      "signingKeyEpoch",
      "issuedAt",
      "payload",
      "canonicalPayloadSha256",
      "canonicalPayloadLength",
      "signatures",
    ]) ||
    value.schemaId !== "urn:brewmdm:protocol:effective-policy:v3" ||
    value.protocolVersion !== 3 ||
    !object(value.payload) ||
    value.payload.schemaRevision !== "brewmdm.effective-policy/v3"
  )
    fail();
  const assignment = value.payload.versionLockAssignment;
  if (assignment !== undefined) {
    if (
      !validAssignment(assignment, value.effectiveRevision) ||
      !capabilities.includes(versionLockVisibilityCapabilityV1)
    )
      fail();
  }
  const payload = value.payload as Record<string, unknown>;
  const v2Payload: Record<string, unknown> = {
    ...withoutUndefined(payload),
    schemaRevision: "brewmdm.effective-policy/v2",
  };
  delete v2Payload.versionLockAssignment;
  const v2Canonical = canonicalizeEffectivePolicyPayloadV2(
    v2Payload as unknown as EffectivePolicyPayloadV2,
  );
  const v2Bundle = {
    ...value,
    schemaId: "urn:brewmdm:protocol:effective-policy:v2",
    protocolVersion: 2,
    payload: v2Payload,
    canonicalPayloadSha256: createHash("sha256").update(v2Canonical).digest("base64url"),
    canonicalPayloadLength: v2Canonical.byteLength,
  };
  decodeEffectivePolicyTransportV2(encoder.encode(JSON.stringify(v2Bundle)));
  const canonicalPayload = canonicalizeEffectivePolicyPayloadV3(
    payload as EffectivePolicyPayloadV3,
  );
  if (
    canonicalPayload.byteLength > effectivePolicyProtocolLimitsV2.canonicalPayloadBytes ||
    value.canonicalPayloadLength !== canonicalPayload.byteLength ||
    value.canonicalPayloadSha256 !==
      createHash("sha256").update(canonicalPayload).digest("base64url")
  )
    fail();
  return value as EffectivePolicyBundleV3;
}
export function canonicalizeEffectivePolicyPayloadV3(
  payload: EffectivePolicyPayloadV3,
): Uint8Array {
  if (payload.schemaRevision !== "brewmdm.effective-policy/v3") fail();
  const assignment = payload.versionLockAssignment;
  if (assignment !== undefined && !validAssignment(assignment, assignment.effectiveRevision))
    fail();
  const v2Payload: Record<string, unknown> = {
    ...withoutUndefined(payload as unknown as Record<string, unknown>),
    schemaRevision: "brewmdm.effective-policy/v2",
  };
  delete v2Payload.versionLockAssignment;
  canonicalizeEffectivePolicyPayloadV2(v2Payload as unknown as EffectivePolicyPayloadV2);
  const bytes = encoder.encode(canonical(payload));
  if (bytes.byteLength > effectivePolicyProtocolLimitsV2.canonicalPayloadBytes) fail();
  return bytes;
}
export function buildEffectivePolicySignedBytesV3(
  value: EffectivePolicyBundleV3,
  capabilities: readonly string[],
): Uint8Array {
  decodeEffectivePolicyTransportV3(encoder.encode(JSON.stringify(value)), capabilities);
  return frame([
    encoder.encode(effectivePolicyDomainV2),
    Uint8Array.of(3),
    uuidBytes(value.instanceId),
    uuidBytes(value.deviceId),
    u64(value.baselineRevision),
    u64(value.effectiveRevision),
    u64(value.signingKeyEpoch),
    u64(value.issuedAt),
    fixedBase64(value.canonicalPayloadSha256, versionLockVisibilityLimitsV1.digestBytes),
    u64(value.canonicalPayloadLength),
  ]);
}
export function verifyEffectivePolicySignatureV3(
  publicKey: string,
  signature: string,
  value: EffectivePolicyBundleV3,
  capabilities: readonly string[],
): boolean {
  const selected = value.signatures.at(-1);
  if (
    selected === undefined ||
    selected.epoch !== value.signingKeyEpoch ||
    selected.signature !== signature
  )
    fail();
  const sec1 = validateP256PublicKeyV1(publicKey);
  validateP1363SignatureV1(signature);
  const key = createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: Buffer.from(sec1.slice(1, 33)).toString("base64url"),
      y: Buffer.from(sec1.slice(33)).toString("base64url"),
    },
    format: "jwk",
  });
  return verify(
    "sha256",
    buildEffectivePolicySignedBytesV3(value, capabilities),
    { key, dsaEncoding: "ieee-p1363" },
    Buffer.from(signature, "base64url"),
  );
}
function validAssignment(v: unknown, revision: unknown): v is VersionLockAssignmentV1 {
  if (
    !object(v) ||
    !exact(v, [
      "schemaId",
      "schemaVersion",
      "semantic",
      "requiredConsumerCapability",
      "effectiveRevision",
      "manifestDigest",
      "snapshotId",
      "issuedAt",
    ])
  )
    return false;
  return (
    v.schemaId === versionLockAssignmentSchemaIdV1 &&
    v.schemaVersion === versionLockVisibilityLimitsV1.formatVersion &&
    v.semantic === "advisory-desired-state" &&
    v.requiredConsumerCapability === versionLockVisibilityCapabilityV1 &&
    safe(v.effectiveRevision) &&
    v.effectiveRevision > 0 &&
    v.effectiveRevision === revision &&
    typeof v.manifestDigest === "string" &&
    digest.test(v.manifestDigest) &&
    printable(v.snapshotId) &&
    timestamp(v.issuedAt)
  );
}

export function canonicalizeVersionLockManifestV1(
  input: VersionLockVisibilityManifestV1,
): Uint8Array {
  validateManifest(input);
  const value: any = structuredClone(input);
  value.platforms.sort((a: any, b: any) => platformKey(a).localeCompare(platformKey(b)));
  // Preserve the original macOS writer. Cross-platform digests use ASCII order.
  const linux = input.platforms.some((p) => p.os === "linux");
  value.formulae.sort((a: any, b: any) =>
    linux
      ? a.identity < b.identity
        ? -1
        : a.identity > b.identity
          ? 1
          : 0
      : a.identity.localeCompare(b.identity),
  );
  for (const f of value.formulae) {
    f.dependencies.sort();
    f.platformDetails?.sort((a: any, b: any) => platformKey(a).localeCompare(platformKey(b)));
    for (const detail of f.platformDetails ?? []) detail.dependencies.sort();
    f.bottles.sort((a: any, b: any) => bottleKey(a).localeCompare(bottleKey(b)));
  }
  return encoder.encode(canonical(value));
}
export function versionLockManifestDigestV1(input: VersionLockVisibilityManifestV1): string {
  return createHash("sha256").update(canonicalizeVersionLockManifestV1(input)).digest("hex");
}
export function decodeVersionLockManifestV1(bytes: Uint8Array): VersionLockVisibilityManifestV1 {
  const v = parse(bytes, versionLockVisibilityLimitsV1.manifestIngressBytes);
  validateManifest(v);
  const canonicalBytes = canonicalizeVersionLockManifestV1(v);
  if (Buffer.compare(Buffer.from(bytes), Buffer.from(canonicalBytes)) !== 0) fail();
  return v;
}
function validateManifest(v: any): asserts v is VersionLockVisibilityManifestV1 {
  if (
    !object(v) ||
    !exact(v, [
      "schemaId",
      "schemaVersion",
      "manifestId",
      "createdAt",
      "generatorVersion",
      "brewfileSourceDigest",
      "snapshot",
      "platforms",
      "formulae",
    ]) ||
    v.schemaId !== versionLockVisibilityManifestSchemaIdV1 ||
    v.schemaVersion !== versionLockVisibilityLimitsV1.formatVersion ||
    typeof v.manifestId !== "string" ||
    !uuid.test(v.manifestId) ||
    !timestamp(v.createdAt) ||
    !printable(v.generatorVersion) ||
    typeof v.brewfileSourceDigest !== "string" ||
    !digest.test(v.brewfileSourceDigest) ||
    !object(v.snapshot) ||
    !exact(v.snapshot, ["id", "tapCommit"]) ||
    !printable(v.snapshot.id) ||
    typeof v.snapshot.tapCommit !== "string" ||
    !new RegExp(`^[0-9a-f]{${versionLockVisibilityLimitsV1.tapCommitHexCharacters}}$`).test(
      v.snapshot.tapCommit,
    ) ||
    !Array.isArray(v.platforms) ||
    v.platforms.length < 1 ||
    v.platforms.length > versionLockVisibilityLimitsV1.platformEntries ||
    !Array.isArray(v.formulae) ||
    v.formulae.length < 1 ||
    v.formulae.length > versionLockVisibilityLimitsV1.formulaEntries
  )
    fail();
  const ps = new Set<string>();
  for (const p of v.platforms) {
    if (
      !object(p) ||
      !exact(p, ["os", "architecture"]) ||
      (p.os !== "macos" && p.os !== "linux") ||
      (p.architecture !== "arm64" && p.architecture !== "x86_64")
    )
      fail();
    const k = platformKey(p as never);
    if (ps.has(k)) fail();
    ps.add(k);
  }
  const linux = v.platforms.some((p: any) => p.os === "linux");
  const fields = ["identity", "version", "revision", "dependencies", "bottles"];
  if (linux) fields.push("platformDetails");
  const bottles = new Map<string, Set<string>>();
  for (const f of v.formulae) {
    if (
      !object(f) ||
      !exact(f, fields) ||
      typeof f.identity !== "string" ||
      !identity.test(f.identity) ||
      !printable(f.version) ||
      !safe(f.revision) ||
      !Array.isArray(f.dependencies) ||
      f.dependencies.length > versionLockVisibilityLimitsV1.dependencyEntriesPerFormula ||
      !Array.isArray(f.bottles) ||
      f.bottles.length > versionLockVisibilityLimitsV1.bottleEntriesPerFormula ||
      (!linux && f.bottles.length !== ps.size) ||
      (linux && f.dependencies.length !== 0) ||
      bottles.has(f.identity)
    )
      fail();
    const bs = new Set<string>();
    for (const b of f.bottles) {
      if (
        !object(b) ||
        !exact(b, ["os", "architecture", "tag", "sha256"]) ||
        (b.os !== "macos" && b.os !== "linux") ||
        (b.architecture !== "arm64" && b.architecture !== "x86_64") ||
        !printable(b.tag) ||
        typeof b.sha256 !== "string" ||
        !digest.test(b.sha256)
      )
        fail();
      const k = `${b.os}/${b.architecture}`;
      if (!ps.has(k) || bs.has(k)) fail();
      bs.add(k);
    }
    bottles.set(f.identity, bs);
  }
  for (const f of v.formulae) {
    const checkDependencies = (deps: unknown, platform?: string) => {
      if (
        !Array.isArray(deps) ||
        deps.length > versionLockVisibilityLimitsV1.dependencyEntriesPerFormula ||
        new Set(deps).size !== deps.length
      )
        return fail();
      for (const dep of deps) {
        const available = bottles.get(dep);
        if (dep === f.identity || !available || (platform && !available.has(platform))) fail();
      }
    };
    checkDependencies(f.dependencies);
    if (!linux) continue;
    if (!Array.isArray(f.platformDetails) || f.platformDetails.length !== ps.size) fail();
    const remaining = new Set(ps);
    for (const detail of f.platformDetails) {
      if (
        !object(detail) ||
        (detail.os !== "macos" && detail.os !== "linux") ||
        (detail.architecture !== "arm64" && detail.architecture !== "x86_64")
      )
        fail();
      const key = platformKey(detail);
      const available = bottles.get(f.identity)?.has(key);
      const keys = ["os", "architecture", "dependencies"];
      if (!available) keys.push("unavailableReason");
      if (
        !remaining.delete(key) ||
        !exact(detail, keys) ||
        (!available &&
          !printable(detail.unavailableReason, versionLockVisibilityLimitsV1.reasonUtf8Bytes))
      )
        fail();
      checkDependencies(detail.dependencies, available ? key : undefined);
    }
  }
}

export function buildVersionLockReceiptSignedBytesV1(
  v: VersionLockApplicationReceiptV1,
): Uint8Array {
  validateReceipt(v);
  const parts = [
    encoder.encode(versionLockReceiptDomainV1),
    Uint8Array.of(versionLockVisibilityLimitsV1.protocolVersion),
    uuidBytes(v.instanceId),
    uuidBytes(v.deviceId),
    uuidBytes(v.deviceKeyId),
    fixedBase64(v.deviceKeyFingerprint, versionLockVisibilityLimitsV1.digestBytes),
    u64(v.deviceAuthorityVersion),
    uuidBytes(v.receiptId),
    u64(v.effectiveRevision),
    Uint8Array.from(Buffer.from(v.manifestDigest, "hex")),
    encoder.encode(v.outcome),
    encoder.encode(v.reason ?? ""),
    encoder.encode(v.occurredAt),
  ];
  if (parts.length !== versionLockVisibilityLimitsV1.signedFrames) fail();
  return frame(parts);
}
export function decodeVersionLockReceiptV1(bytes: Uint8Array): VersionLockApplicationReceiptV1 {
  const value = parse(bytes, versionLockVisibilityLimitsV1.receiptIngressBytes);
  validateReceipt(value);
  return value;
}
export function verifyVersionLockReceiptV1(
  v: VersionLockApplicationReceiptV1,
  publicKey: string,
): boolean {
  validateReceipt(v);
  validateP1363SignatureV1(v.signature.value);
  const sec1 = validateP256PublicKeyV1(publicKey);
  const key = createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: Buffer.from(sec1.slice(1, 33)).toString("base64url"),
      y: Buffer.from(sec1.slice(33)).toString("base64url"),
    },
    format: "jwk",
  });
  return verify(
    "sha256",
    buildVersionLockReceiptSignedBytesV1(v),
    { key, dsaEncoding: "ieee-p1363" },
    Buffer.from(v.signature.value, "base64url"),
  );
}
function validateReceipt(v: any): asserts v is VersionLockApplicationReceiptV1 {
  if (
    !object(v) ||
    !exact(v, [
      "schemaId",
      "protocolVersion",
      "instanceId",
      "deviceId",
      "deviceKeyId",
      "deviceKeyFingerprint",
      "deviceAuthorityVersion",
      "receiptId",
      "effectiveRevision",
      "manifestDigest",
      "outcome",
      ...(v.reason === undefined ? [] : ["reason"]),
      "occurredAt",
      "signature",
    ]) ||
    v.schemaId !== versionLockApplicationReceiptSchemaIdV1 ||
    v.protocolVersion !== versionLockVisibilityLimitsV1.protocolVersion
  )
    fail();
  for (const k of ["instanceId", "deviceId", "deviceKeyId", "receiptId"] as const)
    if (typeof v[k] !== "string" || !uuid.test(v[k])) fail();
  if (
    !safe(v.deviceAuthorityVersion) ||
    v.deviceAuthorityVersion === 0 ||
    !safe(v.effectiveRevision) ||
    v.effectiveRevision === 0 ||
    typeof v.deviceKeyFingerprint !== "string" ||
    fixedBase64(v.deviceKeyFingerprint, versionLockVisibilityLimitsV1.digestBytes).length !==
      versionLockVisibilityLimitsV1.digestBytes ||
    typeof v.manifestDigest !== "string" ||
    !digest.test(v.manifestDigest) ||
    !timestamp(v.occurredAt) ||
    !object(v.signature) ||
    !exact(v.signature, ["purpose", "domain", "algorithm", "value"]) ||
    v.signature.purpose !== "version-lock-application-receipt-v1" ||
    v.signature.domain !== versionLockReceiptDomainV1 ||
    v.signature.algorithm !== "p256-sha256-p1363" ||
    typeof v.signature.value !== "string"
  )
    fail();
  validateP1363SignatureV1(v.signature.value);
  fixedBase64(v.signature.value, versionLockVisibilityLimitsV1.signatureBytes);
  if (v.outcome === "applied") {
    if (v.reason !== undefined) fail();
  } else if (v.outcome === "refused" || v.outcome === "failed") {
    if (!printable(v.reason, versionLockVisibilityLimitsV1.reasonUtf8Bytes)) fail();
  } else fail();
}
function parse(bytes: Uint8Array, max: number, plainMemberNames = false): unknown {
  if (bytes.length > max || (bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf)) fail();
  try {
    return decodeStrictJSONValue(bytes, {
      maximumBytes: max,
      nestingDepth: versionLockVisibilityLimitsV1.nestingDepth,
      aggregateJsonNodes: versionLockVisibilityLimitsV1.aggregateJsonNodes,
      canonicalUnsignedIntegersEverywhere: true,
      plainMemberNames,
      rejectUnpairedSurrogates: false,
    });
  } catch {
    fail();
  }
}
function canonical(v: unknown): string {
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  if (object(v))
    return `{${Object.keys(v)
      .filter((k) => v[k] !== undefined)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(v[k])}`)
      .join(",")}}`;
  return JSON.stringify(v);
}
function withoutUndefined(value: Record<string, unknown>): Record<string, unknown> {
  return Object.fromEntries(Object.entries(value).filter(([, item]) => item !== undefined));
}
function platformKey(v: { os: string; architecture: string }) {
  return `${v.os}/${v.architecture}`;
}
function bottleKey(v: { os: string; architecture: string; tag: string }) {
  return `${v.os}/${v.architecture}/${v.tag}`;
}
function fixedBase64(s: string, n: number): Uint8Array {
  const pattern = n === versionLockVisibilityLimitsV1.digestBytes ? base64URL32 : base64URL64;
  if (!pattern.test(s)) fail();
  const b = Buffer.from(s, "base64url");
  if (b.length !== n || b.toString("base64url") !== s) fail();
  return b;
}
function uuidBytes(s: string): Uint8Array {
  if (!uuid.test(s)) fail();
  const bytes = Buffer.from(s.replaceAll("-", ""), "hex");
  if (bytes.length !== versionLockVisibilityLimitsV1.uuidBytes) fail();
  return bytes;
}
function u64(n: number): Uint8Array {
  if (!safe(n)) fail();
  const b = new Uint8Array(versionLockVisibilityLimitsV1.unsignedIntegerFrameBytes);
  new DataView(b.buffer).setBigUint64(0, BigInt(n));
  return b;
}
function frame(parts: readonly Uint8Array[]): Uint8Array {
  if (versionLockVisibilityLimitsV1.frameLengthBytes !== 2) fail();
  const n = parts.reduce(
    (a, p) => a + versionLockVisibilityLimitsV1.frameLengthBytes + p.length,
    0,
  );
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    const maximumFrameBytes = 2 ** (versionLockVisibilityLimitsV1.frameLengthBytes * 8) - 1;
    if (p.length > maximumFrameBytes) fail();
    new DataView(out.buffer).setUint16(o, p.length);
    o += versionLockVisibilityLimitsV1.frameLengthBytes;
    out.set(p, o);
    o += p.length;
  }
  return out;
}
