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
  validateManagedScriptsV3,
  effectivePolicyPayloadSchemaRevisionV6,
} from "./managed-script.js";
import type { PolicyIdentityV1 } from "./operation.js";
import { versionCeilingsEnforcementCapabilityV1 } from "./package-version-order-generated.js";
import { upgradeSafetyReaderCapabilityV1 } from "./reader-capabilities.js";
import {
  validateCombinedReaderSetV10,
  validatePrivateTapReaderSetV2,
  validateScriptReaderSetV9,
  validateVersionLockProjectionReaderSetV1,
} from "./reader-capabilities-v2.js";
import {
  type EffectivePolicyBundleV10,
  type EffectivePolicyBundleV8,
  type EffectivePolicyPayloadV10,
  type EffectivePolicyPayloadV8,
  type TapTrustApplicationReportV2,
  effectivePolicyPayloadSchemaRevisionV10,
  effectivePolicyPayloadSchemaRevisionV8,
  effectivePolicyProtocolVersionV10,
  effectivePolicySchemaIdV10,
  localHomebrewWritesDenyV10,
  versionLockProjectionAssignedV1,
  versionLockProjectionStatesV1,
} from "./tap-and-lock-readers-generated.js";
import {
  deriveTapTrustRepairRowsV2,
  tapTrustLimitsV1,
  validateTapTrustV1,
  verifyTapTrustApplicationReportBindingV2,
} from "./tap-trust.js";
import {
  effectivePolicyProtocolVersionV8,
  effectivePolicySchemaIdV8,
} from "./tap-trust-generated.js";
import { versionLockVisibilityCapabilityV1 } from "./version-lock.js";

import {
  type EffectivePolicyBundleV11,
  type EffectivePolicyPayloadV11,
  effectivePolicyPayloadSchemaRevisionV11,
  effectivePolicyProtocolVersionV11,
  effectivePolicySchemaIdV11,
  managedScriptMaximumLifetimeSecondsV3,
} from "./script-authority-generated.js";
import {
  type EffectivePolicyBundleV12,
  type EffectivePolicyPayloadV12,
  effectivePolicyPayloadSchemaRevisionV12,
  effectivePolicyProtocolVersionV12,
  effectivePolicySchemaIdV12,
} from "./combined-policy-generated.js";
type TierBundle =
  | EffectivePolicyBundleV8
  | EffectivePolicyBundleV10
  | EffectivePolicyBundleV11
  | EffectivePolicyBundleV12;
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

function renderPayload(payload: TierBundle["payload"]): Uint8Array {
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
  } else if (
    value.protocolVersion === effectivePolicyProtocolVersionV11 ||
    value.protocolVersion === effectivePolicyProtocolVersionV12
  ) {
    if ([value.instanceId, value.deviceId].includes("00000000-0000-0000-0000-000000000000")) fail();
    if (value.protocolVersion === effectivePolicyProtocolVersionV11) {
      if (value.schemaId !== effectivePolicySchemaIdV11) fail();
      validateScriptReaderSetV9(readerCapabilities);
      bytes = canonicalizeEffectivePolicyPayloadV11(value.payload);
    } else {
      if (value.schemaId !== effectivePolicySchemaIdV12) fail();
      validateCombinedReaderSetV10(readerCapabilities);
      bytes = canonicalizeEffectivePolicyPayloadV12(value.payload);
      if (value.payload.versionLockAssignment !== undefined)
        validateAssignmentTime(value.payload.versionLockAssignment.issuedAt, value.issuedAt);
    }
    for (const entry of value.payload.managedScripts ?? []) {
      if (
        entry.expiresAt <= value.issuedAt ||
        entry.expiresAt - value.issuedAt > managedScriptMaximumLifetimeSecondsV3
      )
        fail();
    }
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
  if (
    value.protocolVersion === effectivePolicyProtocolVersionV8 ||
    value.protocolVersion === effectivePolicyProtocolVersionV12
  )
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

/** Render the complete ordinary policy with exact script body bytes and no context defaults. */
export function canonicalizeEffectivePolicyPayloadV11(
  payload: EffectivePolicyPayloadV11,
): Uint8Array {
  requireObject(payload);
  const { localHomebrewWrites, managedScripts, ...inherited } = payload;
  if (
    inherited.schemaRevision !== effectivePolicyPayloadSchemaRevisionV11 ||
    (Object.hasOwn(payload, "localHomebrewWrites") && localHomebrewWrites !== "deny")
  )
    fail();
  if (Object.hasOwn(payload, "managedScripts")) {
    if (!managedScripts) fail();
    validateManagedScriptsV3(managedScripts);
  }
  canonicalizeEffectivePolicyPayloadV6({
    ...inherited,
    schemaRevision: effectivePolicyPayloadSchemaRevisionV6,
  });
  const lock = inherited.versionLockAssignment;
  if (lock !== undefined) {
    // The inherited grammar checks the fraction and zone, but Date.parse can roll an
    // impossible date or 24:00 into tomorrow. Check the written clock before any offset.
    const clock = lock.issuedAt.slice(0, 19);
    const date = new Date(`${clock}Z`);
    if (Number.isNaN(date.getTime()) || date.toISOString().slice(0, 19) !== clock) fail();
  }
  return renderPayload(payload);
}

/** Parse only exact canonical bytes. Not an authority or restore path. */
export function decodeCanonicalEffectivePolicyPayloadV11(
  raw: Uint8Array,
): EffectivePolicyPayloadV11 {
  if (raw.length > limits.canonicalPayloadBytes) fail();
  const payload = parse(raw) as unknown as EffectivePolicyPayloadV11;
  if (!Buffer.from(raw).equals(canonicalizeEffectivePolicyPayloadV11(payload))) fail();
  return payload;
}

/** Validate the final singleton signature encoding and the payload commitment. */
export function encodeEffectivePolicyTransportV11(
  value: EffectivePolicyBundleV11,
  capabilities: readonly string[],
): Uint8Array {
  return checkPolicy(value, effectivePolicyProtocolVersionV11, capabilities, false);
}
/** Validate original bytes without selecting trust. */
export function decodeEffectivePolicyTransportV11(
  raw: Uint8Array,
  capabilities: readonly string[],
): EffectivePolicyBundleV11 {
  const value = parse(raw) as unknown as EffectivePolicyBundleV11;
  encodeEffectivePolicyTransportV11(value, capabilities);
  return value;
}
/** Measure the final envelope before producing the versioned signature frame. */
export function buildEffectivePolicySignedBytesV11(
  value: EffectivePolicyBundleV11,
  capabilities: readonly string[],
): Uint8Array {
  checkPolicy(value, effectivePolicyProtocolVersionV11, capabilities, true);
  return signedBytes(value);
}
/** Verify raw bytes using independently trusted coordinates, authenticated v9 set and Unix second.
 * Current-head selection, revision floors and replay checks remain caller duties. */
export function authenticateEffectivePolicyV11(
  raw: Uint8Array,
  context: EffectivePolicyTierVerificationContext,
  now: number,
): Readonly<{ envelope: EffectivePolicyBundleV11; identity: PolicyIdentityV1 }> {
  const envelope = parse(raw) as unknown as EffectivePolicyBundleV11;
  const identity = verifyIdentity(envelope, effectivePolicyProtocolVersionV11, context);
  if (
    !Number.isSafeInteger(now) ||
    now < envelope.issuedAt ||
    envelope.payload.managedScripts?.some((entry) => now >= entry.expiresAt)
  )
    fail();
  return { envelope, identity };
}

/** Canonicalise the full v12 payload. Empty tapTrust withdraws trust; conflict is not withdrawal. */
export function canonicalizeEffectivePolicyPayloadV12(
  payload: EffectivePolicyPayloadV12,
): Uint8Array {
  requireObject(payload);
  const { tapTrust, versionLockProjection, ...inherited } = payload;
  if (
    inherited.schemaRevision !== effectivePolicyPayloadSchemaRevisionV12 ||
    !Object.hasOwn(payload, "tapTrust") ||
    !Object.hasOwn(payload, "versionLockProjection") ||
    !projectionStates.includes(versionLockProjection) ||
    (versionLockProjection === versionLockProjectionAssignedV1) !==
      Object.hasOwn(payload, "versionLockAssignment")
  )
    fail();
  if (!Array.isArray(tapTrust) || tapTrust.length > tapTrustLimitsV1.maximumTaps) fail();
  validateTapTrustV1(tapTrust);
  // Reuse inherited data rules, never sign or authenticate the reduced payload.
  canonicalizeEffectivePolicyPayloadV11({
    ...inherited,
    schemaRevision: effectivePolicyPayloadSchemaRevisionV11,
  });
  if (inherited.versionLockAssignment?.issuedAt.endsWith("Z") === false) fail();
  return renderPayload(payload);
}

/** Parse only exact canonical bytes. Not an authority or restore path. */
export function decodeCanonicalEffectivePolicyPayloadV12(
  raw: Uint8Array,
): EffectivePolicyPayloadV12 {
  if (raw.length > limits.canonicalPayloadBytes) fail();
  const payload = parse(raw) as unknown as EffectivePolicyPayloadV12;
  if (!Buffer.from(raw).equals(canonicalizeEffectivePolicyPayloadV12(payload))) fail();
  return payload;
}

/** Encode only a complete v12 envelope with its single active signature. */
export function encodeEffectivePolicyTransportV12(
  value: EffectivePolicyBundleV12,
  capabilities: readonly string[],
): Uint8Array {
  return checkPolicy(value, effectivePolicyProtocolVersionV12, capabilities, false);
}

/** Validate original bytes without selecting trust. */
export function decodeEffectivePolicyTransportV12(
  raw: Uint8Array,
  capabilities: readonly string[],
): EffectivePolicyBundleV12 {
  const value = parse(raw) as unknown as EffectivePolicyBundleV12;
  encodeEffectivePolicyTransportV12(value, capabilities);
  return value;
}

/** Build the full v12 signature input; empty signatures are legal only at this step. */
export function buildEffectivePolicySignedBytesV12(
  value: EffectivePolicyBundleV12,
  capabilities: readonly string[],
): Uint8Array {
  checkPolicy(value, effectivePolicyProtocolVersionV12, capabilities, true);
  return signedBytes(value);
}

/**
 * Accept a policy or admit one of its scripts, using independently trusted coordinates, the
 * authenticated v10 set and the current Unix second. Current-head selection, revision floors and
 * replay checks remain caller duties.
 */
export function authenticateEffectivePolicyV12(
  raw: Uint8Array,
  context: EffectivePolicyTierVerificationContext,
  now: number,
): Readonly<{ envelope: EffectivePolicyBundleV12; identity: PolicyIdentityV1 }> {
  const envelope = parse(raw) as unknown as EffectivePolicyBundleV12;
  const identity = verifyIdentity(envelope, effectivePolicyProtocolVersionV12, context);
  if (
    !Number.isSafeInteger(now) ||
    now < envelope.issuedAt ||
    envelope.payload.managedScripts?.some((entry) => now >= entry.expiresAt)
  )
    fail();
  return { envelope, identity };
}

/**
 * The verified v12 terms that outlast script expiry. The payload never contains a script, and its
 * missing script list is not a withdrawal.
 */
export type StandingPolicyV12 = Readonly<{
  instanceId: string;
  deviceId: string;
  issuedAt: number;
  identity: PolicyIdentityV1;
  payload: Omit<EffectivePolicyPayloadV12, "managedScripts">;
}>;

/**
 * Verify a policy that was already issued or accepted, without a clock. Never use this to accept
 * a policy from the network. Use authenticateEffectivePolicyV12 for that and for every script.
 */
export function authenticateStandingPolicyV12(
  raw: Uint8Array,
  context: EffectivePolicyTierVerificationContext,
): StandingPolicyV12 {
  const envelope = parse(raw) as unknown as EffectivePolicyBundleV12;
  const identity = verifyIdentity(envelope, effectivePolicyProtocolVersionV12, context);
  const { managedScripts: _managedScripts, ...payload } = envelope.payload;
  const { instanceId, deviceId, issuedAt } = envelope;
  return { instanceId, deviceId, issuedAt, identity, payload };
}

/** Apply the v2 report rules to the standing terms of a verified v12 policy. */
export function verifyTapTrustApplicationReportBindingV12(
  report: TapTrustApplicationReportV2,
  issued: StandingPolicyV12,
  receivedAt: number,
): void {
  verifyTapTrustApplicationReportBindingV2(report, {
    instanceId: issued.instanceId,
    deviceId: issued.deviceId,
    issuedPolicyIdentity: issued.identity,
    issuedAt: issued.issuedAt,
    tapTrust: issued.payload.tapTrust,
    receivedAt,
  });
}
