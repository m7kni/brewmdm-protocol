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
  effectivePolicyPayloadSchemaRevisionV9,
  effectivePolicyProtocolVersionV9,
  effectivePolicySchemaIdV9,
  localHomebrewWritesDenyV1,
  localHomebrewWritesReaderCapabilityV1,
} from "./local-homebrew-writes-generated.js";
import {
  canonicalizeEffectivePolicyPayloadV6,
  type EffectivePolicyBundleV6,
  type EffectivePolicyPayloadV6,
  effectivePolicyPayloadSchemaRevisionV6,
} from "./managed-script.js";
import { versionCeilingsEnforcementCapabilityV1 } from "./package-version-order-generated.js";
import { upgradeSafetyReaderCapabilityV1 } from "./reader-capabilities.js";
import { managedScriptsReaderCapabilityV2 } from "./reader-capability-candidate-v4-generated.js";
import { versionLockVisibilityCapabilityV1 } from "./version-lock.js";

/** The ordinary negotiated policy plus a deny-only restriction on forwarded local writes. */
export type EffectivePolicyPayloadV9 = Omit<EffectivePolicyPayloadV6, "schemaRevision"> & {
  readonly schemaRevision: typeof effectivePolicyPayloadSchemaRevisionV9;
  readonly localHomebrewWrites?: typeof localHomebrewWritesDenyV1;
};

export type EffectivePolicyBundleV9 = Omit<
  EffectivePolicyBundleV6,
  "schemaId" | "protocolVersion" | "payload"
> & {
  readonly schemaId: typeof effectivePolicySchemaIdV9;
  readonly protocolVersion: typeof effectivePolicyProtocolVersionV9;
  readonly payload: EffectivePolicyPayloadV9;
};

const encoder = new TextEncoder();
const uuidPattern = new RegExp(patterns.effectivePolicyUuid, "u");
type ObjectShape = Extract<Shape, { required: Record<string, Shape> }>;
const { payload: _payloadShape, ...headerShape } = (bundleShape as ObjectShape).required;
function fail(): never {
  throw new EffectivePolicyProtocolError("invalid-transport");
}

/** Render the whole signed payload; omission is the only representation of the default. */
export function canonicalizeEffectivePolicyPayloadV9(
  payload: EffectivePolicyPayloadV9,
): Uint8Array {
  if (typeof payload !== "object" || payload === null || Array.isArray(payload)) fail();
  const { localHomebrewWrites, ...inherited } = payload;
  if (
    inherited.schemaRevision !== effectivePolicyPayloadSchemaRevisionV9 ||
    (Object.hasOwn(payload, "localHomebrewWrites") &&
      localHomebrewWrites !== localHomebrewWritesDenyV1)
  )
    fail();
  // Data validation only, not a signed projection with substituted capabilities.
  canonicalizeEffectivePolicyPayloadV6({
    ...inherited,
    schemaRevision: effectivePolicyPayloadSchemaRevisionV6,
  });
  const bytes = encoder.encode(canonical(payload));
  if (bytes.length > limits.canonicalPayloadBytes) fail();
  return bytes;
}

function validateCommitment(value: EffectivePolicyBundleV9, capabilities: readonly string[]): void {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    !Object.hasOwn(value, "payload")
  )
    fail();
  const { payload, ...header } = value;
  shape(header, { required: headerShape });
  if (
    value.schemaId !== effectivePolicySchemaIdV9 ||
    value.protocolVersion !== effectivePolicyProtocolVersionV9 ||
    !capabilities.includes(localHomebrewWritesReaderCapabilityV1)
  )
    fail();
  for (const id of [value.instanceId, value.deviceId]) {
    if (id.length !== limits.uuidTextBytes || !uuidPattern.test(id)) fail();
  }
  const bytes = canonicalizeEffectivePolicyPayloadV9(payload);
  if (
    bytes.length !== value.canonicalPayloadLength ||
    createHash("sha256").update(bytes).digest("base64url") !== value.canonicalPayloadSha256
  )
    fail();
  if (
    (payload.upgradeSafety !== undefined &&
      !capabilities.includes(upgradeSafetyReaderCapabilityV1)) ||
    (payload.versionLockAssignment !== undefined &&
      (!capabilities.includes(versionLockVisibilityCapabilityV1) ||
        payload.versionLockAssignment.effectiveRevision !== value.effectiveRevision)) ||
    (payload.versionCeilings !== undefined &&
      !capabilities.includes(versionCeilingsEnforcementCapabilityV1)) ||
    (payload.managedScripts !== undefined &&
      !capabilities.includes(managedScriptsReaderCapabilityV2))
  )
    fail();
}

/** Decode strictly before any application projection; this does not verify authority. */
export function decodeEffectivePolicyTransportV9(
  raw: Uint8Array,
  capabilities: readonly string[],
): EffectivePolicyBundleV9 {
  const value = parse(raw) as unknown as EffectivePolicyBundleV9;
  encodeEffectivePolicyTransportV9(value, capabilities);
  return value;
}

/** Validate the final signed transport, including its complete wire budget. */
export function encodeEffectivePolicyTransportV9(
  value: EffectivePolicyBundleV9,
  capabilities: readonly string[],
): Uint8Array {
  validateCommitment(value, capabilities);
  const signatures = value.signatures;
  if (
    signatures.length > limits.maximumSignatures ||
    signatures.at(-1)?.epoch !== value.signingKeyEpoch
  )
    fail();
  let previous: number | undefined;
  for (const entry of signatures) {
    if (previous !== undefined && entry.epoch <= previous) fail();
    validateP1363SignatureV1(entry.signature);
    previous = entry.epoch;
  }
  const raw = encoder.encode(canonical(value));
  parse(raw);
  return raw;
}

/** Build the existing signature frame with version 9, also before signatures exist. */
export function buildEffectivePolicySignedBytesV9(
  value: EffectivePolicyBundleV9,
  capabilities: readonly string[],
): Uint8Array {
  validateCommitment(value, capabilities);
  const uuid = (s: string) => Buffer.from(s.replaceAll("-", ""), "hex");
  const u64 = (n: number) => {
    const bytes = Buffer.alloc(limits.unsignedIntegerFrameBytes);
    bytes.writeBigUInt64BE(BigInt(n));
    return bytes;
  };
  const parts = [
    encoder.encode(effectivePolicyDomainV2),
    Uint8Array.of(effectivePolicyProtocolVersionV9),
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
      const frame = Buffer.alloc(limits.frameLengthBytes);
      frame.writeUInt16BE(part.length);
      return Buffer.concat([frame, part]);
    }),
  );
}

/** Verify the active signature. The caller selects trust, checks device and revision, and applies. */
export function verifyEffectivePolicySignatureV9(
  publicKey: string,
  signature: string,
  value: EffectivePolicyBundleV9,
  capabilities: readonly string[],
): boolean {
  encodeEffectivePolicyTransportV9(value, capabilities);
  if (value.signatures.at(-1)?.signature !== signature) fail();
  const signed = buildEffectivePolicySignedBytesV9(value, capabilities);
  const point = validateP256PublicKeyV1(publicKey);
  const signatureBytes = validateP1363SignatureV1(signature);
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
  return verify("sha256", signed, { key, dsaEncoding: "ieee-p1363" }, signatureBytes);
}
