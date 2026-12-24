import { createHash } from "node:crypto";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { deviceAuthenticationLimitsV2 as limits } from "./device-authentication-v2-generated.js";
import {
  localHomebrewWritesReaderCapabilityV1,
  type ReaderCapabilityCandidateV6,
  readerCapabilityCandidateSchemaIdV6,
} from "./local-homebrew-writes-generated.js";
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
import {
  managedScriptsReaderCapabilityV2,
  type ReaderCapabilityCandidateV4,
  readerCapabilityCandidateSchemaIdV4,
} from "./reader-capability-candidate-v4-generated.js";
import {
  type ReaderCapabilityCandidateV5,
  readerCapabilityCandidateSchemaIdV5,
} from "./reader-capability-candidate-v5-generated.js";
import {
  managedTapTrustReaderCapabilityV2,
  type ReaderCapabilityCandidateV7,
  type ReaderCapabilityCandidateV8,
  readerCapabilitiesExactSetV8,
  readerCapabilitiesVocabularyV7,
  readerCapabilityCandidateSchemaIdV7,
  readerCapabilityCandidateSchemaIdV8,
  readerTierCandidateUuidPattern,
} from "./tap-and-lock-readers-generated.js";
import { versionLockVisibilityCapabilityV1 } from "./version-lock.js";

import {
  type ReaderCapabilityCandidateV9,
  readerCapabilityCandidateSchemaIdV9,
  readerCapabilitiesExactSetV9,
} from "./script-authority-generated.js";
import {
  type ReaderCapabilityCandidateV10,
  type ReaderCapabilityCandidateV11,
  readerCapabilitiesExactSetV10,
  readerCapabilitiesExactSetV11,
  readerCapabilityCandidateSchemaIdV10,
  readerCapabilityCandidateSchemaIdV11,
} from "./combined-policy-generated.js";

const encoder = new TextEncoder();
const domain = "brewmdm.reader-capabilities/v1";
type SchemaId =
  | typeof readerCapabilityCandidateSchemaIdV2
  | typeof readerCapabilityCandidateSchemaIdV3
  | typeof readerCapabilityCandidateSchemaIdV4
  | typeof readerCapabilityCandidateSchemaIdV5
  | typeof readerCapabilityCandidateSchemaIdV6;
type TaggedCandidate<T extends SchemaId> = {
  [readerCapabilityCandidateSchemaIdV2]: ReaderCapabilityCandidateV2;
  [readerCapabilityCandidateSchemaIdV3]: ReaderCapabilityCandidateV3;
  [readerCapabilityCandidateSchemaIdV4]: ReaderCapabilityCandidateV4;
  [readerCapabilityCandidateSchemaIdV5]: ReaderCapabilityCandidateV5;
  [readerCapabilityCandidateSchemaIdV6]: ReaderCapabilityCandidateV6;
}[T];
function fail(schemaId: SchemaId): never {
  throw new Error(
    `invalid reader capability candidate ${schemaId.slice(schemaId.lastIndexOf(":") + 1)}`,
  );
}
// Each tagged candidate admits its predecessor's vocabulary plus its own token.
function admitted(capability: unknown, schemaId: SchemaId): capability is string {
  if (
    capability === upgradeSafetyReaderCapabilityV1 ||
    capability === versionCeilingsEnforcementCapabilityV1
  )
    return true;
  if (capability === managedTapTrustReaderCapabilityV1)
    return schemaId !== readerCapabilityCandidateSchemaIdV2;
  if (capability === managedScriptsReaderCapabilityV2)
    return (
      schemaId === readerCapabilityCandidateSchemaIdV4 ||
      schemaId === readerCapabilityCandidateSchemaIdV5 ||
      schemaId === readerCapabilityCandidateSchemaIdV6
    );
  if (capability === versionLockVisibilityCapabilityV1)
    return (
      schemaId === readerCapabilityCandidateSchemaIdV5 ||
      schemaId === readerCapabilityCandidateSchemaIdV6
    );
  return (
    capability === localHomebrewWritesReaderCapabilityV1 &&
    schemaId === readerCapabilityCandidateSchemaIdV6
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
  const mandatory =
    schemaId === readerCapabilityCandidateSchemaIdV5
      ? versionLockVisibilityCapabilityV1
      : schemaId === readerCapabilityCandidateSchemaIdV6
        ? localHomebrewWritesReaderCapabilityV1
        : undefined;
  if (
    mandatory !== undefined &&
    (!Object.hasOwn(v, "readerCapabilities") ||
      !Array.isArray(v.readerCapabilities) ||
      !v.readerCapabilities.includes(mandatory))
  )
    fail(schemaId);
  decodeReaderCapabilityCandidateV1(
    encoder.encode(JSON.stringify({ deviceId: v.deviceId, keyId: v.keyId })),
  );
}
function validateSet(capabilities: readonly unknown[], schemaId: SchemaId): void {
  if (!Array.isArray(capabilities) || capabilities.length > limits.maximumReaderCapabilities)
    fail(schemaId);
  for (let i = 0; i < capabilities.length; i++) {
    const c = capabilities[i];
    if (!admitted(c, schemaId)) fail(schemaId);
    const previous = capabilities[i - 1];
    if (
      i > 0 &&
      (typeof previous !== "string" || Buffer.compare(Buffer.from(previous), Buffer.from(c)) >= 0)
    )
      fail(schemaId);
  }
}

function encodeTagged(value: TaggedCandidate<SchemaId>, schemaId: SchemaId): Uint8Array {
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

export function encodeReaderCapabilityCandidateV4(value: ReaderCapabilityCandidateV4): Uint8Array {
  return encodeTagged(value, readerCapabilityCandidateSchemaIdV4);
}

export function decodeReaderCapabilityCandidateV4(raw: Uint8Array): ReaderCapabilityCandidateV4 {
  return decodeTagged(raw, readerCapabilityCandidateSchemaIdV4);
}

export function readerCapabilitySetDigestV4(capabilities: readonly string[]): string {
  return taggedSetDigest(capabilities, readerCapabilityCandidateSchemaIdV4);
}

export function readerCapabilityCandidateBodyDigestV4(raw: Uint8Array): string {
  return taggedBodyDigest(raw, readerCapabilityCandidateSchemaIdV4);
}

export function encodeReaderCapabilityCandidateV5(value: ReaderCapabilityCandidateV5): Uint8Array {
  return encodeTagged(value, readerCapabilityCandidateSchemaIdV5);
}

export function decodeReaderCapabilityCandidateV5(raw: Uint8Array): ReaderCapabilityCandidateV5 {
  return decodeTagged(raw, readerCapabilityCandidateSchemaIdV5);
}

/** Digest compatible earlier sets without adding a tag or lock token. */
export function readerCapabilitySetDigestV5(capabilities: readonly string[]): string {
  return taggedSetDigest(capabilities, readerCapabilityCandidateSchemaIdV5);
}

export function readerCapabilityCandidateBodyDigestV5(raw: Uint8Array): string {
  return taggedBodyDigest(raw, readerCapabilityCandidateSchemaIdV5);
}

/** Encodes a claim only; device authentication must bind its original bytes. */
export function encodeReaderCapabilityCandidateV6(value: ReaderCapabilityCandidateV6): Uint8Array {
  return encodeTagged(value, readerCapabilityCandidateSchemaIdV6);
}

export function decodeReaderCapabilityCandidateV6(raw: Uint8Array): ReaderCapabilityCandidateV6 {
  return decodeTagged(raw, readerCapabilityCandidateSchemaIdV6);
}

export function readerCapabilitySetDigestV6(capabilities: readonly string[]): string {
  return taggedSetDigest(capabilities, readerCapabilityCandidateSchemaIdV6);
}

export function readerCapabilityCandidateBodyDigestV6(raw: Uint8Array): string {
  return taggedBodyDigest(raw, readerCapabilityCandidateSchemaIdV6);
}

type ReaderTierSchemaId =
  | typeof readerCapabilityCandidateSchemaIdV7
  | typeof readerCapabilityCandidateSchemaIdV8
  | typeof readerCapabilityCandidateSchemaIdV9
  | typeof readerCapabilityCandidateSchemaIdV10
  | typeof readerCapabilityCandidateSchemaIdV11;
type ReaderTierCandidate<T extends ReaderTierSchemaId> = {
  [readerCapabilityCandidateSchemaIdV7]: ReaderCapabilityCandidateV7;
  [readerCapabilityCandidateSchemaIdV8]: ReaderCapabilityCandidateV8;
  [readerCapabilityCandidateSchemaIdV9]: ReaderCapabilityCandidateV9;
  [readerCapabilityCandidateSchemaIdV10]: ReaderCapabilityCandidateV10;
  [readerCapabilityCandidateSchemaIdV11]: ReaderCapabilityCandidateV11;
}[T];
const exactTierSets: Readonly<
  Record<Exclude<ReaderTierSchemaId, typeof readerCapabilityCandidateSchemaIdV7>, readonly string[]>
> = {
  [readerCapabilityCandidateSchemaIdV8]: readerCapabilitiesExactSetV8,
  [readerCapabilityCandidateSchemaIdV9]: readerCapabilitiesExactSetV9,
  [readerCapabilityCandidateSchemaIdV10]: readerCapabilitiesExactSetV10,
  [readerCapabilityCandidateSchemaIdV11]: readerCapabilitiesExactSetV11,
};
const tierFields = ["schemaId", "deviceId", "keyId", "readerCapabilities"];
const tierUuid = new RegExp(readerTierCandidateUuidPattern, "u");
const privateTapVocabulary: readonly string[] = readerCapabilitiesVocabularyV7;
function failTier(): never {
  throw new Error("invalid reader capability candidate");
}

function validateTierSet(value: unknown, id: ReaderTierSchemaId): void {
  if (!Array.isArray(value) || value.length > limits.maximumReaderCapabilities) failTier();
  if (id !== readerCapabilityCandidateSchemaIdV7) {
    const exact = exactTierSets[id];
    if (value.length !== exact.length || !exact.every((token, i) => token === value[i])) failTier();
    return;
  }
  let previous = "";
  for (const token of value) {
    // The closed vocabulary is ASCII, so string order is UTF-8 byte order.
    if (typeof token !== "string" || !privateTapVocabulary.includes(token) || token <= previous)
      failTier();
    previous = token;
  }
  if (!value.includes(managedTapTrustReaderCapabilityV2)) failTier();
}

/** Check whether the exact v7 set supports the Mac T session, not whether it is authorised. */
export function validatePrivateTapReaderSetV2(capabilities: readonly string[]): void {
  validateTierSet(capabilities, readerCapabilityCandidateSchemaIdV7);
  if (!capabilities.includes(managedScriptsReaderCapabilityV2)) failTier();
}

/** Require the complete ordered P set even for evaluated absence. */
export function validateVersionLockProjectionReaderSetV1(capabilities: readonly string[]): void {
  validateTierSet(capabilities, readerCapabilityCandidateSchemaIdV8);
}

function validateTierCandidate<T extends ReaderTierSchemaId>(
  value: unknown,
  id: T,
): asserts value is ReaderTierCandidate<T> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return failTier();
  const v = value as Record<string, unknown>;
  if (
    Object.keys(v).length !== tierFields.length ||
    !tierFields.every((key) => Object.hasOwn(v, key)) ||
    v.schemaId !== id ||
    typeof v.deviceId !== "string" ||
    tierUuid.exec(v.deviceId)?.[0] !== v.deviceId ||
    typeof v.keyId !== "string" ||
    tierUuid.exec(v.keyId)?.[0] !== v.keyId
  )
    return failTier();
  validateTierSet(v.readerCapabilities, id);
}

function decodeTier<T extends ReaderTierSchemaId>(raw: Uint8Array, id: T): ReaderTierCandidate<T> {
  const value = decodeStrictProtocolJSONObject(
    raw,
    limits.authenticationIngressBytes,
    limits.nestingDepth,
    limits.aggregateJsonNodes,
    new Set(),
    true,
    true,
  );
  validateTierCandidate(value, id);
  return value;
}

function encodeTier(value: ReaderTierCandidate<ReaderTierSchemaId>, id: ReaderTierSchemaId) {
  validateTierCandidate(value, id);
  const { schemaId, deviceId, keyId, readerCapabilities } = value;
  const raw = encoder.encode(JSON.stringify({ schemaId, deviceId, keyId, readerCapabilities }));
  decodeTier(raw, id);
  return raw;
}

function tierSetDigest(capabilities: readonly string[], id: ReaderTierSchemaId): string {
  validateTierSet(capabilities, id);
  const sha = createHash("sha256");
  for (const token of [domain, ...capabilities]) {
    const bytes = encoder.encode(token);
    const frame = Buffer.alloc(limits.frameLengthBytes);
    frame.writeUInt16BE(bytes.length);
    sha.update(frame).update(bytes);
  }
  return sha.digest("hex");
}

export function encodeReaderCapabilityCandidateV7(value: ReaderCapabilityCandidateV7): Uint8Array {
  return encodeTier(value, readerCapabilityCandidateSchemaIdV7);
}

/** Decode a v7 claim only; Mac admission also needs validatePrivateTapReaderSetV2. */
export function decodeReaderCapabilityCandidateV7(raw: Uint8Array): ReaderCapabilityCandidateV7 {
  return decodeTier(raw, readerCapabilityCandidateSchemaIdV7);
}

export function readerCapabilitySetDigestV7(capabilities: readonly string[]): string {
  return tierSetDigest(capabilities, readerCapabilityCandidateSchemaIdV7);
}

/** Bind the original validated request bytes to the existing authentication proof. */
export function readerCapabilityCandidateBodyDigestV7(raw: Uint8Array): string {
  decodeReaderCapabilityCandidateV7(raw);
  return createHash("sha256").update(raw).digest("base64url");
}

export function encodeReaderCapabilityCandidateV8(value: ReaderCapabilityCandidateV8): Uint8Array {
  return encodeTier(value, readerCapabilityCandidateSchemaIdV8);
}

/** Decode a v8 claim only; this does not establish an authenticated session. */
export function decodeReaderCapabilityCandidateV8(raw: Uint8Array): ReaderCapabilityCandidateV8 {
  return decodeTier(raw, readerCapabilityCandidateSchemaIdV8);
}

export function readerCapabilitySetDigestV8(capabilities: readonly string[]): string {
  return tierSetDigest(capabilities, readerCapabilityCandidateSchemaIdV8);
}

/** Bind the original validated request bytes to the existing authentication proof. */
export function readerCapabilityCandidateBodyDigestV8(raw: Uint8Array): string {
  decodeReaderCapabilityCandidateV8(raw);
  return createHash("sha256").update(raw).digest("base64url");
}

/** Require the complete authenticated set even when the signed head withdraws all entries. */
export function validateScriptReaderSetV9(capabilities: readonly string[]): void {
  validateTierSet(capabilities, readerCapabilityCandidateSchemaIdV9);
}
export function encodeReaderCapabilityCandidateV9(value: ReaderCapabilityCandidateV9): Uint8Array {
  return encodeTier(value, readerCapabilityCandidateSchemaIdV9);
}
/** Validate the original claim, not the session. */
export function decodeReaderCapabilityCandidateV9(raw: Uint8Array): ReaderCapabilityCandidateV9 {
  return decodeTier(raw, readerCapabilityCandidateSchemaIdV9);
}
export function readerCapabilitySetDigestV9(capabilities: readonly string[]): string {
  return tierSetDigest(capabilities, readerCapabilityCandidateSchemaIdV9);
}
export function readerCapabilityCandidateBodyDigestV9(raw: Uint8Array): string {
  decodeReaderCapabilityCandidateV9(raw);
  return createHash("sha256").update(raw).digest("base64url");
}

/** Require the complete authenticated set even when the policy withdraws every term. */
export function validateCombinedReaderSetV10(capabilities: readonly string[]): void {
  validateTierSet(capabilities, readerCapabilityCandidateSchemaIdV10);
}
export function encodeReaderCapabilityCandidateV10(
  value: ReaderCapabilityCandidateV10,
): Uint8Array {
  return encodeTier(value, readerCapabilityCandidateSchemaIdV10);
}
/** Validate the original claim, not the session. */
export function decodeReaderCapabilityCandidateV10(raw: Uint8Array): ReaderCapabilityCandidateV10 {
  return decodeTier(raw, readerCapabilityCandidateSchemaIdV10);
}
export function readerCapabilitySetDigestV10(capabilities: readonly string[]): string {
  return tierSetDigest(capabilities, readerCapabilityCandidateSchemaIdV10);
}
export function readerCapabilityCandidateBodyDigestV10(raw: Uint8Array): string {
  decodeReaderCapabilityCandidateV10(raw);
  return createHash("sha256").update(raw).digest("base64url");
}

export function validateLinuxFormulaReaderSetV11(capabilities: readonly string[]): void {
  validateTierSet(capabilities, readerCapabilityCandidateSchemaIdV11);
}
export function encodeReaderCapabilityCandidateV11(
  value: ReaderCapabilityCandidateV11,
): Uint8Array {
  return encodeTier(value, readerCapabilityCandidateSchemaIdV11);
}
/** Validate the original claim, not the session. */
export function decodeReaderCapabilityCandidateV11(raw: Uint8Array): ReaderCapabilityCandidateV11 {
  return decodeTier(raw, readerCapabilityCandidateSchemaIdV11);
}
export function readerCapabilitySetDigestV11(capabilities: readonly string[]): string {
  return tierSetDigest(capabilities, readerCapabilityCandidateSchemaIdV11);
}
export function readerCapabilityCandidateBodyDigestV11(raw: Uint8Array): string {
  decodeReaderCapabilityCandidateV11(raw);
  return createHash("sha256").update(raw).digest("base64url");
}
