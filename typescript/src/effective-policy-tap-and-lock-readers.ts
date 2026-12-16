import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  validateP1363SignatureV1,
  validateP256PublicKeyV1,
} from "./device-authentication.js";
import { EffectivePolicyProtocolError, effectivePolicyDomainV2 } from "./effective-policy.js";
import {
  effectivePolicyProtocolLimitsV2 as limits,
  effectivePolicyProtocolSchemaPatternsV2 as patterns,
} from "./effective-policy-generated.js";
import { bundleShape, canonical, parse, type Shape, shape } from "./effective-policy-v4.js";
import {
  canonicalizeEffectivePolicyPayloadV6,
  effectivePolicyPayloadSchemaRevisionV6,
} from "./managed-script.js";
import type { PolicyIdentityV1 } from "./operation.js";
import { versionCeilingsEnforcementCapabilityV1 } from "./package-version-order-generated.js";
import { upgradeSafetyReaderCapabilityV1 } from "./reader-capabilities.js";
import {
  validatePrivateTapReaderSetV2,
  validateVersionLockProjectionReaderSetV1,
} from "./reader-capabilities-v2.js";
import {
  type EffectivePolicyBundleV10,
  type EffectivePolicyBundleV8,
  type EffectivePolicyPayloadV10,
  type EffectivePolicyPayloadV8,
  effectivePolicyPayloadSchemaRevisionV10,
  effectivePolicyPayloadSchemaRevisionV8,
  effectivePolicyProtocolVersionV10,
  effectivePolicySchemaIdV10,
  localHomebrewWritesDenyV10,
  versionLockProjectionAssignedV1,
  versionLockProjectionStatesV1,
} from "./tap-and-lock-readers-generated.js";
import { deriveTapTrustRepairRowsV2, tapTrustLimitsV1, validateTapTrustV1 } from "./tap-trust.js";
import {
  effectivePolicyProtocolVersionV8,
  effectivePolicySchemaIdV8,
} from "./tap-trust-generated.js";
import { versionLockVisibilityCapabilityV1 } from "./version-lock.js";

type TierBundle = EffectivePolicyBundleV8 | EffectivePolicyBundleV10;
type TierVersion = TierBundle["protocolVersion"];

/** The caller must establish the active policy key, current enrolment and winning GET context. */
export type EffectivePolicyTierVerificationContext = Readonly<{
  instanceId: string;
  deviceId: string;
  signingKeyEpoch: number;
  publicKey: string;
  readerCapabilities: readonly string[];
}>;

const encoder = new TextEncoder();
const uuidPattern = new RegExp(patterns.effectivePolicyUuid, "u");
const projectionStates: readonly string[] = versionLockProjectionStatesV1;
type ObjectShape = Extract<Shape, { required: Record<string, Shape> }>;
const { payload: _payloadShape, ...headerShape } = (bundleShape as ObjectShape).required;

function fail(): never {
  throw new EffectivePolicyProtocolError("invalid-transport");
}

function requireObject(value: unknown): void {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail();
}

function renderPayload(payload: EffectivePolicyPayloadV8 | EffectivePolicyPayloadV10): Uint8Array {
  const bytes = encoder.encode(canonical(payload));
  if (bytes.length > limits.canonicalPayloadBytes) fail();
  parse(bytes);
  return bytes;
}

/** Canonicalise the full v8 payload, including an explicit trust list and its provenance. */
export function canonicalizeEffectivePolicyPayloadV8(
  payload: EffectivePolicyPayloadV8,
): Uint8Array {
  requireObject(payload);
  if (
    payload.schemaRevision !== effectivePolicyPayloadSchemaRevisionV8 ||
    !Object.hasOwn(payload, "tapTrust")
  )
    fail();
  const { tapTrust, ...inherited } = payload;
  if (!Array.isArray(tapTrust) || tapTrust.length > tapTrustLimitsV1.maximumTaps) fail();
  validateTapTrustV1(tapTrust);
  // Reuse inherited data rules, never sign or authenticate the reduced payload.
  canonicalizeEffectivePolicyPayloadV6({
    ...inherited,
    schemaRevision: effectivePolicyPayloadSchemaRevisionV6,
  });
  return renderPayload(payload);
}

/** Canonicalise the full v10 payload; conflict and evaluated absence remain separate states. */
export function canonicalizeEffectivePolicyPayloadV10(
  payload: EffectivePolicyPayloadV10,
): Uint8Array {
  requireObject(payload);
  const { localHomebrewWrites, versionLockProjection, ...inherited } = payload;
  if (
    inherited.schemaRevision !== effectivePolicyPayloadSchemaRevisionV10 ||
    !Object.hasOwn(payload, "versionLockProjection") ||
    !projectionStates.includes(versionLockProjection) ||
    (versionLockProjection === versionLockProjectionAssignedV1) !==
      Object.hasOwn(payload, "versionLockAssignment") ||
    (Object.hasOwn(payload, "localHomebrewWrites") &&
      localHomebrewWrites !== localHomebrewWritesDenyV10) ||
    Object.hasOwn(payload, "versionCeilings") ||
    Object.hasOwn(payload, "managedScripts")
  )
    fail();
  canonicalizeEffectivePolicyPayloadV6({
    ...inherited,
    schemaRevision: effectivePolicyPayloadSchemaRevisionV6,
  });
  return renderPayload(payload);
}

function validateAssignmentTime(issuedAt: string, envelopeSeconds: number): void {
  // Inherited validation checks the RFC 3339 shape. Reject offsets and normalised invalid
  // dates, but retain the original fractional seconds in the signed payload.
  const wholeSecond = issuedAt.replace(/\.\d+Z$/u, "Z");
  const ms = Date.parse(wholeSecond);
  if (
    !Number.isFinite(ms) ||
    new Date(ms).toISOString().replace(".000Z", "Z") !== wholeSecond ||
    ms / 1000 !== envelopeSeconds
  )
    fail();
}

function checkPolicy(
  value: TierBundle,
  version: TierVersion,
  readerCapabilities: readonly string[],
  allowUnsigned: boolean,
): Uint8Array {
  requireObject(value);
  if (!Object.hasOwn(value, "payload")) fail();
  const { payload: _payload, ...header } = value;
  shape(header, { required: headerShape });
  if (value.protocolVersion !== version) fail();
  for (const id of [value.instanceId, value.deviceId])
    if (id.length !== limits.uuidTextBytes || !uuidPattern.test(id)) fail();
  const signature = value.signatures[0];
  if (value.signatures.length !== 1) {
    if (!allowUnsigned || value.signatures.length !== 0) fail();
  } else {
    if (signature === undefined || signature.epoch !== value.signingKeyEpoch) fail();
    validateP1363SignatureV1(signature.signature);
  }
  let bytes: Uint8Array;
  if (value.protocolVersion === effectivePolicyProtocolVersionV8) {
    if (value.schemaId !== effectivePolicySchemaIdV8) fail();
    validatePrivateTapReaderSetV2(readerCapabilities);
    bytes = canonicalizeEffectivePolicyPayloadV8(value.payload);
    if (
      value.payload.versionCeilings !== undefined &&
      !readerCapabilities.includes(versionCeilingsEnforcementCapabilityV1)
    )
      fail();
  } else {
    if (value.schemaId !== effectivePolicySchemaIdV10) fail();
    validateVersionLockProjectionReaderSetV1(readerCapabilities);
    bytes = canonicalizeEffectivePolicyPayloadV10(value.payload);
    if (value.payload.versionLockAssignment !== undefined)
      validateAssignmentTime(value.payload.versionLockAssignment.issuedAt, value.issuedAt);
  }
  if (
    (value.payload.upgradeSafety !== undefined &&
      !readerCapabilities.includes(upgradeSafetyReaderCapabilityV1)) ||
    (value.payload.versionLockAssignment !== undefined &&
      (!readerCapabilities.includes(versionLockVisibilityCapabilityV1) ||
        value.payload.versionLockAssignment.effectiveRevision !== value.effectiveRevision)) ||
    bytes.length !== value.canonicalPayloadLength ||
    createHash("sha256").update(bytes).digest("base64url") !== value.canonicalPayloadSha256
  )
    fail();
  // When signing, budget the final singleton as part of the whole envelope. The placeholder
  // only measures the wire; it is neither verified nor fed to the signature frame.
  const measured =
    value.signatures.length === 0
      ? {
          ...value,
          signatures: [
            { epoch: value.signingKeyEpoch, signature: "A".repeat(limits.p1363SignatureTextBytes) },
          ],
        }
      : value;
  const raw = encoder.encode(canonical(measured));
  parse(raw);
  return raw;
}

/** Encode only a complete v8 envelope with its single active signature. */
export function encodeEffectivePolicyTransportV8(
  value: EffectivePolicyBundleV8,
  capabilities: readonly string[],
): Uint8Array {
  return checkPolicy(value, effectivePolicyProtocolVersionV8, capabilities, false);
}

/** Decode bounded original bytes without selecting trust or accepting authority. */
export function decodeEffectivePolicyTransportV8(
  raw: Uint8Array,
  capabilities: readonly string[],
): EffectivePolicyBundleV8 {
  const value = parse(raw) as unknown as EffectivePolicyBundleV8;
  encodeEffectivePolicyTransportV8(value, capabilities);
  return value;
}

/** Encode only a complete v10 envelope with its single active signature. */
export function encodeEffectivePolicyTransportV10(
  value: EffectivePolicyBundleV10,
  capabilities: readonly string[],
): Uint8Array {
  return checkPolicy(value, effectivePolicyProtocolVersionV10, capabilities, false);
}

/** Decode bounded original bytes without selecting trust or accepting authority. */
export function decodeEffectivePolicyTransportV10(
  raw: Uint8Array,
  capabilities: readonly string[],
): EffectivePolicyBundleV10 {
  const value = parse(raw) as unknown as EffectivePolicyBundleV10;
  encodeEffectivePolicyTransportV10(value, capabilities);
  return value;
}

function signedBytes(value: TierBundle): Uint8Array {
  const uuid = (text: string) => Buffer.from(text.replaceAll("-", ""), "hex");
  const u64 = (number: number) => {
    const bytes = Buffer.alloc(limits.unsignedIntegerFrameBytes);
    bytes.writeBigUInt64BE(BigInt(number));
    return bytes;
  };
  const parts = [
    encoder.encode(effectivePolicyDomainV2),
    Uint8Array.of(value.protocolVersion),
    uuid(value.instanceId),
    uuid(value.deviceId),
    u64(value.baselineRevision),
    u64(value.effectiveRevision),
    u64(value.signingKeyEpoch),
    u64(value.issuedAt),
    decodeCanonicalBase64urlV1(value.canonicalPayloadSha256, limits.payloadDigestBytes),
    u64(value.canonicalPayloadLength),
  ];
  return Buffer.concat(
    parts.map((part) => {
      const header = Buffer.alloc(limits.frameLengthBytes);
      header.writeUInt16BE(part.length);
      return Buffer.concat([header, part]);
    }),
  );
}

/** Build the full v8 signature input; empty signatures are legal only at this step. */
export function buildEffectivePolicySignedBytesV8(
  value: EffectivePolicyBundleV8,
  capabilities: readonly string[],
): Uint8Array {
  checkPolicy(value, effectivePolicyProtocolVersionV8, capabilities, true);
  return signedBytes(value);
}

/** Build the full v10 signature input; empty signatures are legal only at this step. */
export function buildEffectivePolicySignedBytesV10(
  value: EffectivePolicyBundleV10,
  capabilities: readonly string[],
): Uint8Array {
  checkPolicy(value, effectivePolicyProtocolVersionV10, capabilities, true);
  return signedBytes(value);
}

function verifyIdentity(
  value: TierBundle,
  version: TierVersion,
  context: EffectivePolicyTierVerificationContext,
): PolicyIdentityV1 {
  checkPolicy(value, version, context.readerCapabilities, false);
  const signature = value.signatures[0];
  if (
    signature === undefined ||
    value.instanceId !== context.instanceId ||
    value.deviceId !== context.deviceId ||
    value.signingKeyEpoch !== context.signingKeyEpoch
  )
    fail();
  const point = validateP256PublicKeyV1(context.publicKey);
  const coordinates = (point.length - 1) / 2;
  const key = createPublicKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-256",
      x: Buffer.from(point.slice(1, 1 + coordinates)).toString("base64url"),
      y: Buffer.from(point.slice(1 + coordinates)).toString("base64url"),
    },
  });
  const bytes = signedBytes(value);
  if (
    !verify(
      "sha256",
      bytes,
      { key, dsaEncoding: "ieee-p1363" },
      validateP1363SignatureV1(signature.signature),
    )
  )
    fail();
  const identity = {
    effectiveRevision: value.effectiveRevision,
    authenticatedEnvelopeDigest: createHash("sha256")
      .update(bytes)
      .update(canonical(value.signatures), "utf8")
      .digest("base64url"),
  };
  if (value.protocolVersion === effectivePolicyProtocolVersionV8)
    deriveTapTrustRepairRowsV2(identity, value.payload.tapTrust);
  return identity;
}

/** Verify against the caller's trusted active key and only then derive the v8 operation identity. */
export function verifyEffectivePolicyIdentityV8(
  value: EffectivePolicyBundleV8,
  context: EffectivePolicyTierVerificationContext,
): PolicyIdentityV1 {
  return verifyIdentity(value, effectivePolicyProtocolVersionV8, context);
}

/** Verify against the caller's trusted active key and only then derive the v10 operation identity. */
export function verifyEffectivePolicyIdentityV10(
  value: EffectivePolicyBundleV10,
  context: EffectivePolicyTierVerificationContext,
): PolicyIdentityV1 {
  return verifyIdentity(value, effectivePolicyProtocolVersionV10, context);
}
