import { createHash } from "node:crypto";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { deviceAuthenticationLimitsV2 as limits } from "./device-authentication-v2-generated.js";
import {
  type ReaderCapabilityCandidateV2,
  readerCapabilityCandidateSchemaIdV2,
  versionCeilingsEnforcementCapabilityV1,
} from "./package-version-order-generated.js";
import {
  decodeReaderCapabilityCandidateV1,
  upgradeSafetyReaderCapabilityV1,
} from "./reader-capabilities.js";
import {
  managedTapTrustReaderCapabilityV1,
  type ReaderCapabilityCandidateV3,
  readerCapabilityCandidateSchemaIdV3,
} from "./reader-capability-candidate-v3-generated.js";

const encoder = new TextEncoder();
const domain = "brewmdm.reader-capabilities/v1";
type SchemaId =
  | typeof readerCapabilityCandidateSchemaIdV2
  | typeof readerCapabilityCandidateSchemaIdV3;
type TaggedCandidate<T extends SchemaId> = T extends typeof readerCapabilityCandidateSchemaIdV2
  ? ReaderCapabilityCandidateV2
  : ReaderCapabilityCandidateV3;
function fail(schemaId: SchemaId): never {
  throw new Error(
    `invalid reader capability candidate ${schemaId === readerCapabilityCandidateSchemaIdV2 ? "v2" : "v3"}`,
  );
}

// The tagged contract is selected and closed first. Reuse the public legacy
// identifier validator only, never dispatch/fallback to it on the original body.
function validate<T extends SchemaId>(
  value: unknown,
  schemaId: T,
  allowEmpty: boolean,
): asserts value is TaggedCandidate<T> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail(schemaId);
  const v = value as Record<string, unknown>;
  const required = ["schemaId", "deviceId", "keyId"];
  if (
    required.some((k) => !Object.hasOwn(v, k)) ||
    Object.keys(v).some((k) => !required.includes(k) && k !== "readerCapabilities") ||
    v.schemaId !== schemaId
  )
    fail(schemaId);
  if (
    typeof v.deviceId !== "string" ||
    typeof v.keyId !== "string" ||
    !v.deviceId.isWellFormed() ||
    !v.keyId.isWellFormed()
  )
    fail(schemaId);
  if (Object.hasOwn(v, "readerCapabilities")) {
    if (!Array.isArray(v.readerCapabilities) || (!allowEmpty && v.readerCapabilities.length === 0))
      fail(schemaId);
    validateSet(v.readerCapabilities, schemaId);
  }
  decodeReaderCapabilityCandidateV1(
    encoder.encode(JSON.stringify({ deviceId: v.deviceId, keyId: v.keyId })),
  );
}
function validateSet(capabilities: readonly unknown[], schemaId: SchemaId): void {
  if (!Array.isArray(capabilities) || capabilities.length > limits.maximumReaderCapabilities)
    fail(schemaId);
  for (let i = 0; i < capabilities.length; i++) {
    const c = capabilities[i];
    if (
      c !== upgradeSafetyReaderCapabilityV1 &&
      c !== versionCeilingsEnforcementCapabilityV1 &&
      !(schemaId === readerCapabilityCandidateSchemaIdV3 && c === managedTapTrustReaderCapabilityV1)
    )
      fail(schemaId);
    const previous = capabilities[i - 1];
    if (
      i > 0 &&
      (typeof previous !== "string" || Buffer.compare(Buffer.from(previous), Buffer.from(c)) >= 0)
    )
      fail(schemaId);
  }
}

function encodeTagged(
  value: ReaderCapabilityCandidateV2 | ReaderCapabilityCandidateV3,
  schemaId: SchemaId,
): Uint8Array {
  validate(value, schemaId, true);
  const raw = encoder.encode(
    JSON.stringify({
      schemaId: value.schemaId,
      deviceId: value.deviceId,
      keyId: value.keyId,
      ...(value.readerCapabilities !== undefined && value.readerCapabilities.length > 0
        ? { readerCapabilities: value.readerCapabilities }
        : {}),
    }),
  );
  decodeTagged(raw, schemaId);
  return raw;
}

function decodeTagged<T extends SchemaId>(raw: Uint8Array, schemaId: T): TaggedCandidate<T> {
  const value = decodeStrictProtocolJSONObject(
    raw,
    limits.authenticationIngressBytes,
    limits.nestingDepth,
    limits.aggregateJsonNodes,
  );
  validate(value, schemaId, false);
  return value;
}

function taggedSetDigest(capabilities: readonly string[], schemaId: SchemaId): string {
  validateSet(capabilities, schemaId);
  const frame = (text: string): Uint8Array => {
    const bytes = encoder.encode(text);
    const header = Buffer.alloc(limits.frameLengthBytes);
    header.writeUInt16BE(bytes.length);
    return Buffer.concat([header, bytes]);
  };
  return createHash("sha256")
    .update(Buffer.concat([frame(domain), ...capabilities.map(frame)]))
    .digest("hex");
}

// This is data validation plus exact original-byte hashing, not authenticated
// capability, schema dispatch, a challenge/session, or an executable grant.
function taggedBodyDigest(raw: Uint8Array, schemaId: SchemaId): string {
  decodeTagged(raw, schemaId);
  return createHash("sha256").update(raw).digest("base64url");
}

export function encodeReaderCapabilityCandidateV2(value: ReaderCapabilityCandidateV2): Uint8Array {
  return encodeTagged(value, readerCapabilityCandidateSchemaIdV2);
}

export function decodeReaderCapabilityCandidateV2(raw: Uint8Array): ReaderCapabilityCandidateV2 {
  return decodeTagged(raw, readerCapabilityCandidateSchemaIdV2);
}

export function readerCapabilitySetDigestV2(capabilities: readonly string[]): string {
  return taggedSetDigest(capabilities, readerCapabilityCandidateSchemaIdV2);
}

export function readerCapabilityCandidateBodyDigestV2(raw: Uint8Array): string {
  return taggedBodyDigest(raw, readerCapabilityCandidateSchemaIdV2);
}

export function encodeReaderCapabilityCandidateV3(value: ReaderCapabilityCandidateV3): Uint8Array {
  return encodeTagged(value, readerCapabilityCandidateSchemaIdV3);
}

export function decodeReaderCapabilityCandidateV3(raw: Uint8Array): ReaderCapabilityCandidateV3 {
  return decodeTagged(raw, readerCapabilityCandidateSchemaIdV3);
}

export function readerCapabilitySetDigestV3(capabilities: readonly string[]): string {
  return taggedSetDigest(capabilities, readerCapabilityCandidateSchemaIdV3);
}

export function readerCapabilityCandidateBodyDigestV3(raw: Uint8Array): string {
  return taggedBodyDigest(raw, readerCapabilityCandidateSchemaIdV3);
}
