import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  encodeCanonicalBase64urlV1,
  validateP1363SignatureV1,
  validateP256PublicKeyV1,
} from "./device-authentication.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import type { EffectivePolicyTrustContextV2 } from "./effective-policy.js";
import {
  type HomebrewMirrorArtefactAdmissionGrantUnsignedV1,
  type HomebrewMirrorArtefactAdmissionGrantV1,
  homebrewMirrorArtefactAdmissionGrantDomainV1,
  homebrewMirrorArtefactAdmissionGrantFieldsV1,
  homebrewMirrorArtefactAdmissionGrantLimitsV1,
  homebrewMirrorArtefactAdmissionGrantOperationsV1,
  homebrewMirrorArtefactAdmissionGrantPatternsV1,
  homebrewMirrorArtefactAdmissionGrantSchemaIdV1,
} from "./homebrew-mirror-artefact-admission-grant-generated.js";
import { isCanonicalHomebrewMirrorURLV1 } from "./homebrew-mirror-configuration.js";

export * from "./homebrew-mirror-artefact-admission-grant-generated.js";

export class HomebrewMirrorArtefactAdmissionGrantProtocolError extends Error {
  constructor(
    readonly code: "invalid-transport" | "invalid-envelope" | "invalid-signature" | "invalid-trust",
  ) {
    super(code);
    this.name = "HomebrewMirrorArtefactAdmissionGrantProtocolError";
  }
}

const encoder = new TextEncoder();
const limits = homebrewMirrorArtefactAdmissionGrantLimitsV1;
const uuidPattern = new RegExp(homebrewMirrorArtefactAdmissionGrantPatternsV1.uuid, "u");
const digestPattern = new RegExp(
  homebrewMirrorArtefactAdmissionGrantPatternsV1.sha256Base64URL,
  "u",
);
const formulaNamePattern = new RegExp(
  homebrewMirrorArtefactAdmissionGrantPatternsV1.formulaName,
  "u",
);
const bottleTagPattern = new RegExp(homebrewMirrorArtefactAdmissionGrantPatternsV1.bottleTag, "u");
const artefactPattern = new RegExp(
  homebrewMirrorArtefactAdmissionGrantPatternsV1.artefactSha256,
  "u",
);
const signaturePattern = new RegExp(
  homebrewMirrorArtefactAdmissionGrantPatternsV1.p1363Signature,
  "u",
);
const grantIntegerMembers: ReadonlySet<string> = new Set([
  "protocolVersion",
  "assignmentRevision",
  "signingKeyEpoch",
  "issuedAt",
  "expiresAt",
]);
const grantOperations: ReadonlySet<string> = new Set(
  homebrewMirrorArtefactAdmissionGrantOperationsV1,
);
const grantUnsignedFields = homebrewMirrorArtefactAdmissionGrantFieldsV1.filter(
  (field) => field !== "signature",
);

function fail(code: HomebrewMirrorArtefactAdmissionGrantProtocolError["code"]): never {
  throw new HomebrewMirrorArtefactAdmissionGrantProtocolError(code);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function exact(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  return (
    isRecord(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function hasUnsignedKeys(value: unknown): value is Record<string, unknown> {
  if (!isRecord(value)) return false;
  const keys = Object.keys(value);
  if (keys.length === grantUnsignedFields.length) {
    return grantUnsignedFields.every((field) => Object.hasOwn(value, field));
  }
  if (keys.length === homebrewMirrorArtefactAdmissionGrantFieldsV1.length) {
    return homebrewMirrorArtefactAdmissionGrantFieldsV1.every((field) =>
      Object.hasOwn(value, field),
    );
  }
  return false;
}

function bounded(value: unknown, maximumBytes: number): value is string {
  return typeof value === "string" && encoder.encode(value).byteLength <= maximumBytes;
}

function isExactLength(value: unknown, expectedBytes: number): value is string {
  return typeof value === "string" && encoder.encode(value).byteLength === expectedBytes;
}

function validUuid(value: unknown): value is string {
  return isExactLength(value, limits.uuidUTF8Bytes) && uuidPattern.test(value);
}

function validDigest(value: unknown): value is string {
  if (!isExactLength(value, limits.sha256Base64URLUTF8Bytes) || !digestPattern.test(value)) {
    return false;
  }
  try {
    decodeCanonicalBase64urlV1(value, limits.sha256Bytes);
    return true;
  } catch {
    return false;
  }
}

function validOperation(value: unknown): value is string {
  return bounded(value, limits.operationUTF8Bytes) && grantOperations.has(value);
}

function validFormulaName(value: unknown): value is string {
  return bounded(value, limits.formulaNameUTF8Bytes) && formulaNamePattern.test(value);
}

function validBottleTag(value: unknown): value is string {
  return bounded(value, limits.bottleTagUTF8Bytes) && bottleTagPattern.test(value);
}

function validArtefactSha256(value: unknown): value is string {
  return isExactLength(value, limits.artefactSHA256HexUTF8Bytes) && artefactPattern.test(value);
}

function validMirrorUrl(value: unknown): value is string {
  return (
    bounded(value, limits.mirrorURLUTF8Bytes) &&
    isCanonicalHomebrewMirrorURLV1(value) &&
    value.startsWith("https://") &&
    value.slice("https://".length).includes("/")
  );
}

function validPositiveSafeInteger(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 1 &&
    value <= limits.maximumSafeInteger
  );
}

function validTimestamp(value: unknown, minimum: number): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= minimum &&
    value <= limits.maximumTimestampSeconds
  );
}

function validSignature(value: unknown): value is string {
  if (!isExactLength(value, limits.p1363SignatureTextBytes) || !signaturePattern.test(value)) {
    return false;
  }
  try {
    return validateP1363SignatureV1(value).byteLength === limits.signatureBytes;
  } catch {
    return false;
  }
}

function validUnsigned(value: unknown): value is HomebrewMirrorArtefactAdmissionGrantUnsignedV1 {
  if (!hasUnsignedKeys(value)) return false;
  if (
    value.schemaId !== homebrewMirrorArtefactAdmissionGrantSchemaIdV1 ||
    value.protocolVersion !== limits.protocolVersion ||
    !validUuid(value.grantId) ||
    !validUuid(value.instanceId) ||
    !validUuid(value.deviceId) ||
    !validUuid(value.operationId) ||
    !validUuid(value.deliveryAttemptId) ||
    !validDigest(value.offerDigest) ||
    !validOperation(value.operation) ||
    !validUuid(value.materialisationJobId) ||
    !validDigest(value.materialisationJobDigest) ||
    !validUuid(value.assignmentId) ||
    !validPositiveSafeInteger(value.assignmentRevision) ||
    !validDigest(value.assignmentDigest) ||
    !validUuid(value.materialisationPlanId) ||
    !validDigest(value.materialisationPlanDigest) ||
    !validFormulaName(value.formulaName) ||
    !validBottleTag(value.bottleTag) ||
    !validArtefactSha256(value.artefactSha256) ||
    !validMirrorUrl(value.mirrorUrl) ||
    !validPositiveSafeInteger(value.signingKeyEpoch) ||
    !validTimestamp(value.issuedAt, 0) ||
    !validTimestamp(value.expiresAt, 1)
  ) {
    return false;
  }
  return (
    value.expiresAt > value.issuedAt &&
    value.expiresAt - value.issuedAt <= limits.maximumLifetimeSeconds
  );
}

/**
 * Validates an already-decoded signed mirror admission grant, including its
 * lifetime ceiling and low-S IEEE-P1363 signature form.
 */
export function validHomebrewMirrorArtefactAdmissionGrantV1(
  value: unknown,
): value is HomebrewMirrorArtefactAdmissionGrantV1 {
  if (!exact(value, homebrewMirrorArtefactAdmissionGrantFieldsV1)) return false;
  return validUnsigned(value) && validSignature(value.signature);
}

/** Strictly decodes one signed mirror admission grant from its original bytes. */
export function decodeHomebrewMirrorArtefactAdmissionGrantV1(
  bytes: Uint8Array,
): HomebrewMirrorArtefactAdmissionGrantV1 {
  if (bytes.byteLength >= 3 && bytes[0] === 0xef && bytes[1] === 0xbb && bytes[2] === 0xbf) {
    fail("invalid-transport");
  }
  let parsed: Record<string, unknown>;
  try {
    parsed = decodeStrictProtocolJSONObject(
      bytes,
      limits.ingressBytes,
      limits.nestingDepth,
      limits.grantAggregateJsonNodes,
      grantIntegerMembers,
      false,
      true,
    );
  } catch {
    fail("invalid-transport");
  }
  if (!validHomebrewMirrorArtefactAdmissionGrantV1(parsed)) fail("invalid-envelope");
  return parsed;
}

/** Validates and encodes one signed mirror admission grant in canonical field order. */
export function encodeHomebrewMirrorArtefactAdmissionGrantV1(
  value: HomebrewMirrorArtefactAdmissionGrantV1,
): Uint8Array {
  if (!validHomebrewMirrorArtefactAdmissionGrantV1(value)) fail("invalid-envelope");
  const record = value as unknown as Record<string, unknown>;
  const bytes = encoder.encode(
    JSON.stringify(
      Object.fromEntries(
        homebrewMirrorArtefactAdmissionGrantFieldsV1.map((field) => [field, record[field]]),
      ),
    ),
  );
  if (bytes.byteLength > limits.ingressBytes) fail("invalid-transport");
  decodeHomebrewMirrorArtefactAdmissionGrantV1(bytes);
  return bytes;
}

function decodeUuidBytes(value: string): Uint8Array {
  if (!validUuid(value)) fail("invalid-envelope");
  const bytes = Uint8Array.from(Buffer.from(value.replaceAll("-", ""), "hex"));
  if (bytes.byteLength !== limits.uuidBytes) fail("invalid-envelope");
  return bytes;
}

function decodeArtefactSha256Bytes(value: string): Uint8Array {
  if (!validArtefactSha256(value)) fail("invalid-envelope");
  const bytes = Uint8Array.from(Buffer.from(value, "hex"));
  if (bytes.byteLength !== limits.sha256Bytes) fail("invalid-envelope");
  return bytes;
}

function encodeUnsigned64(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0 || limits.unsignedIntegerFrameBytes !== 8) {
    fail("invalid-envelope");
  }
  const output = new Uint8Array(limits.unsignedIntegerFrameBytes);
  new DataView(output.buffer).setBigUint64(0, BigInt(value), false);
  return output;
}

function concatenateFrames(frames: readonly Uint8Array[]): Uint8Array {
  if (frames.length !== limits.signedFrames || limits.frameLengthBytes !== 2) {
    fail("invalid-envelope");
  }
  const maxFrameLength = 2 ** (limits.frameLengthBytes * 8) - 1;
  let total = 0;
  for (const frame of frames) {
    if (frame.byteLength > maxFrameLength) fail("invalid-envelope");
    total += limits.frameLengthBytes + frame.byteLength;
  }
  const output = new Uint8Array(total);
  let offset = 0;
  for (const frame of frames) {
    output[offset] = (frame.byteLength >>> 8) & 0xff;
    output[offset + 1] = frame.byteLength & 0xff;
    output.set(frame, offset + limits.frameLengthBytes);
    offset += limits.frameLengthBytes + frame.byteLength;
  }
  return output;
}

/**
 * Builds the exact 23-frame binary preimage covered by the ES256 signature.
 * Accepts either a signed grant or an unsigned grant (without `signature`).
 */
export function buildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(
  value: HomebrewMirrorArtefactAdmissionGrantUnsignedV1,
): Uint8Array {
  if (!validUnsigned(value)) fail("invalid-envelope");
  return concatenateFrames([
    encoder.encode(homebrewMirrorArtefactAdmissionGrantDomainV1),
    Uint8Array.of(value.protocolVersion),
    decodeUuidBytes(value.grantId),
    decodeUuidBytes(value.instanceId),
    decodeUuidBytes(value.deviceId),
    decodeUuidBytes(value.operationId),
    decodeUuidBytes(value.deliveryAttemptId),
    decodeCanonicalBase64urlV1(value.offerDigest, limits.sha256Bytes),
    encoder.encode(value.operation),
    decodeUuidBytes(value.materialisationJobId),
    decodeCanonicalBase64urlV1(value.materialisationJobDigest, limits.sha256Bytes),
    decodeUuidBytes(value.assignmentId),
    encodeUnsigned64(value.assignmentRevision),
    decodeCanonicalBase64urlV1(value.assignmentDigest, limits.sha256Bytes),
    decodeUuidBytes(value.materialisationPlanId),
    decodeCanonicalBase64urlV1(value.materialisationPlanDigest, limits.sha256Bytes),
    encoder.encode(value.formulaName),
    encoder.encode(value.bottleTag),
    decodeArtefactSha256Bytes(value.artefactSha256),
    encoder.encode(value.mirrorUrl),
    encodeUnsigned64(value.signingKeyEpoch),
    encodeUnsigned64(value.issuedAt),
    encodeUnsigned64(value.expiresAt),
  ]);
}

/**
 * Verifies the grant's low-S IEEE-P1363 ES256 signature against `publicKey`
 * over its 23-frame binary preimage.
 */
export function verifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(
  publicKey: string,
  grant: HomebrewMirrorArtefactAdmissionGrantV1,
): boolean {
  try {
    if (!validHomebrewMirrorArtefactAdmissionGrantV1(grant)) return false;
    const point = validateP256PublicKeyV1(publicKey);
    const signatureBytes = validateP1363SignatureV1(grant.signature);
    if (signatureBytes.byteLength !== limits.signatureBytes) return false;
    const signedBytes = buildHomebrewMirrorArtefactAdmissionGrantSignedBytesV1(grant);
    const key = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: encodeCanonicalBase64urlV1(point.subarray(1, 33)),
        y: encodeCanonicalBase64urlV1(point.subarray(33, 65)),
      },
      format: "jwk",
    });
    return verify("sha256", signedBytes, { key, dsaEncoding: "ieee-p1363" }, signatureBytes);
  } catch {
    return false;
  }
}

/**
 * Verifies a grant offline against pinned policy signing trust and an
 * effective Unix-second clock.
 */
export function verifyHomebrewMirrorArtefactAdmissionGrantV1(
  grant: HomebrewMirrorArtefactAdmissionGrantV1,
  trust: EffectivePolicyTrustContextV2,
  nowUnixSeconds: number,
): boolean {
  try {
    if (!validHomebrewMirrorArtefactAdmissionGrantV1(grant)) return false;
    if (!validTimestamp(nowUnixSeconds, 0)) return false;
    if (!isRecord(trust)) return false;
    if (
      !validUuid(trust.instanceId) ||
      !validUuid(trust.deviceId) ||
      !validPositiveSafeInteger(trust.signingKeyEpoch) ||
      !validDigest(trust.policyRootFingerprint)
    ) {
      return false;
    }
    const point = validateP256PublicKeyV1(trust.policyRootPublicKey);
    const computedFingerprint = createHash("sha256").update(point).digest("base64url");
    if (
      computedFingerprint !== trust.policyRootFingerprint ||
      grant.instanceId !== trust.instanceId ||
      grant.deviceId !== trust.deviceId ||
      grant.signingKeyEpoch !== trust.signingKeyEpoch
    ) {
      return false;
    }
    if (nowUnixSeconds >= grant.expiresAt) return false;
    if (grant.issuedAt > nowUnixSeconds + limits.maximumClockSkewSeconds) return false;
    return verifyHomebrewMirrorArtefactAdmissionGrantSignatureV1(trust.policyRootPublicKey, grant);
  } catch {
    return false;
  }
}
