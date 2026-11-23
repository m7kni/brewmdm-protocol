import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  encodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "./device-authentication.js";
import { deviceLifecycleLimitsV1 } from "./device-lifecycle-limits-v1-generated.js";

export const deviceLifecycleDomainV1 = "brewmdm.device-lifecycle";

export type DeviceLifecycleProofKindV1 =
  | "device-key-rotation-authorize"
  | "device-key-rotation-possession"
  | "device-re-enrollment-possession"
  | "device-re-enrollment-completion";

export interface DeviceLifecycleSignedEnvelopeV1 {
  readonly protocolVersion: 1;
  readonly proofKind: DeviceLifecycleProofKindV1;
  readonly challenge: string;
  readonly challengeId: string;
  readonly operationId: string;
  readonly deviceId: string;
  readonly currentKeyId: string;
  readonly newKeyId: string;
  readonly expectedAuthorityVersion: number;
  readonly expectedGeneration: number;
  readonly proposedKeyFingerprint: string;
  readonly method: string;
  readonly registeredRoute: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly bodyDigest: string;
}

export class DeviceLifecycleProtocolError extends Error {
  constructor(
    readonly code:
      | "invalid-base64url"
      | "invalid-public-key"
      | "invalid-signature"
      | "invalid-envelope"
      | "invalid-json"
      | "duplicate-key"
      | "limit-exceeded"
      | "invalid-transport",
  ) {
    super(code);
    this.name = "DeviceLifecycleProtocolError";
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const transportDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const zeroUuid = "00000000-0000-0000-0000-000000000000";
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const maximumUnixSeconds = 253_402_300_799;
const maximumSafeInteger = 9_007_199_254_740_991;
const proofKinds = new Set<DeviceLifecycleProofKindV1>([
  "device-key-rotation-authorize",
  "device-key-rotation-possession",
  "device-re-enrollment-possession",
  "device-re-enrollment-completion",
]);

export function buildDeviceLifecycleSignedBytesV1(
  envelope: DeviceLifecycleSignedEnvelopeV1,
): Uint8Array {
  validateEnvelope(envelope);
  return concatenateFrames([
    encoder.encode(deviceLifecycleDomainV1),
    Uint8Array.of(1),
    encoder.encode(envelope.proofKind),
    decodeCanonicalBase64urlV1(envelope.challenge, 32),
    decodeUuid(envelope.challengeId),
    decodeUuid(envelope.operationId),
    decodeUuid(envelope.deviceId),
    decodeUuid(envelope.currentKeyId),
    decodeUuid(envelope.newKeyId),
    encodeUnsigned64(envelope.expectedAuthorityVersion),
    encodeUnsigned64(envelope.expectedGeneration),
    decodeCanonicalBase64urlV1(envelope.proposedKeyFingerprint, 32),
    encoder.encode(envelope.method),
    encoder.encode(envelope.registeredRoute),
    encodeUnsigned64(envelope.issuedAt),
    encodeUnsigned64(envelope.expiresAt),
    decodeCanonicalBase64urlV1(envelope.bodyDigest, 32),
  ]);
}

export function parseDeviceLifecycleSignedBytesV1(
  bytes: Uint8Array,
): DeviceLifecycleSignedEnvelopeV1 {
  let offset = 0;
  const frame = (): Uint8Array => {
    if (offset + 2 > bytes.length) fail("invalid-envelope");
    const length = (Number(bytes[offset]) << 8) | Number(bytes[offset + 1]);
    offset += 2;
    if (offset + length > bytes.length) fail("invalid-envelope");
    const value = bytes.slice(offset, offset + length);
    offset += length;
    return value;
  };
  const frames = Array.from({ length: 17 }, frame);
  const requiredFrame = (index: number): Uint8Array => {
    const value = frames[index];
    if (value === undefined) fail("invalid-envelope");
    return value;
  };
  if (offset !== bytes.length) fail("invalid-envelope");
  if (decodeAscii(requiredFrame(0)) !== deviceLifecycleDomainV1) fail("invalid-envelope");
  const version = requiredFrame(1);
  if (version.length !== 1 || version[0] !== 1) fail("invalid-envelope");
  const proofKind = decodeAscii(requiredFrame(2));
  if (!proofKinds.has(proofKind as DeviceLifecycleProofKindV1)) fail("invalid-envelope");
  const envelope: DeviceLifecycleSignedEnvelopeV1 = {
    protocolVersion: 1,
    proofKind: proofKind as DeviceLifecycleProofKindV1,
    challenge: encodeFixed(requiredFrame(3), 32),
    challengeId: encodeUuid(requiredFrame(4)),
    operationId: encodeUuid(requiredFrame(5)),
    deviceId: encodeUuid(requiredFrame(6)),
    currentKeyId: encodeUuid(requiredFrame(7)),
    newKeyId: encodeUuid(requiredFrame(8)),
    expectedAuthorityVersion: decodeUnsigned64(requiredFrame(9)),
    expectedGeneration: decodeUnsigned64(requiredFrame(10)),
    proposedKeyFingerprint: encodeFixed(requiredFrame(11), 32),
    method: decodeAscii(requiredFrame(12)),
    registeredRoute: decodeAscii(requiredFrame(13)),
    issuedAt: decodeUnsigned64(requiredFrame(14)),
    expiresAt: decodeUnsigned64(requiredFrame(15)),
    bodyDigest: encodeFixed(requiredFrame(16), 32),
  };
  validateEnvelope(envelope);
  return envelope;
}

export function computeDeviceLifecycleKeyFingerprintV1(publicKey: string): string {
  const bytes = validateP256PublicKeyV1(publicKey);
  return createHash("sha256").update(bytes).digest("base64url");
}

export function verifyDeviceLifecycleSignatureV1(
  publicKey: string,
  signature: string,
  envelope: DeviceLifecycleSignedEnvelopeV1,
): boolean {
  try {
    const point = validateP256PublicKeyV1(publicKey);
    const signatureBytes = validateP1363SignatureV1(signature);
    const key = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: encodeCanonicalBase64urlV1(point.subarray(1, 33)),
        y: encodeCanonicalBase64urlV1(point.subarray(33, 65)),
      },
      format: "jwk",
    });
    return verify(
      "sha256",
      buildDeviceLifecycleSignedBytesV1(envelope),
      { key, dsaEncoding: "ieee-p1363" },
      signatureBytes,
    );
  } catch {
    return false;
  }
}

export function validateDeviceKeyRotationChallengePairV1(
  authorize: DeviceLifecycleSignedEnvelopeV1,
  possession: DeviceLifecycleSignedEnvelopeV1,
): void {
  validateEnvelope(authorize);
  validateEnvelope(possession);
  if (
    authorize.proofKind !== "device-key-rotation-authorize" ||
    possession.proofKind !== "device-key-rotation-possession" ||
    authorize.challenge === possession.challenge ||
    authorize.challengeId === possession.challengeId
  ) {
    fail("invalid-envelope");
  }
  for (const key of [
    "protocolVersion",
    "operationId",
    "deviceId",
    "currentKeyId",
    "newKeyId",
    "expectedAuthorityVersion",
    "expectedGeneration",
    "proposedKeyFingerprint",
    "method",
    "registeredRoute",
    "issuedAt",
    "expiresAt",
    "bodyDigest",
  ] as const) {
    if (authorize[key] !== possession[key]) fail("invalid-envelope");
  }
}

export function isDeviceLifecycleProofFreshV1(
  envelope: DeviceLifecycleSignedEnvelopeV1,
  serverUnixSeconds: number,
): boolean {
  validateEnvelope(envelope);
  validateUnixSeconds(serverUnixSeconds);
  return serverUnixSeconds >= envelope.issuedAt && serverUnixSeconds < envelope.expiresAt;
}

export function decodeDeviceKeyRotationTransportV1(
  bytes: Uint8Array,
): Readonly<Record<string, unknown>> {
  const value = decodeTransportJson(bytes, deviceLifecycleLimitsV1.rotationIngressBytes);
  validateRotationTransport(value);
  return value;
}

export function decodeDeviceReEnrollmentTransportV1(
  bytes: Uint8Array,
): Readonly<Record<string, unknown>> {
  const value = decodeTransportJson(bytes, deviceLifecycleLimitsV1.reEnrollmentIngressBytes);
  validateReEnrollmentTransport(value);
  return value;
}

function validateEnvelope(envelope: DeviceLifecycleSignedEnvelopeV1): void {
  if (envelope.protocolVersion !== 1 || !proofKinds.has(envelope.proofKind)) {
    fail("invalid-envelope");
  }
  decodeCanonicalBase64urlV1(envelope.challenge, 32);
  for (const value of [
    envelope.challengeId,
    envelope.operationId,
    envelope.deviceId,
    envelope.currentKeyId,
    envelope.newKeyId,
  ]) {
    decodeUuid(value);
  }
  if (
    envelope.challengeId === zeroUuid ||
    envelope.operationId === zeroUuid ||
    envelope.newKeyId === zeroUuid
  ) {
    fail("invalid-envelope");
  }
  validateSafeInteger(envelope.expectedAuthorityVersion);
  validateSafeInteger(envelope.expectedGeneration);
  decodeCanonicalBase64urlV1(envelope.proposedKeyFingerprint, 32);
  if (envelope.method !== "POST") fail("invalid-envelope");
  const rotation =
    envelope.proofKind === "device-key-rotation-authorize" ||
    envelope.proofKind === "device-key-rotation-possession";
  const expectedRoute = rotation
    ? "/agent/v1/device-key-rotation/complete"
    : "/agent/v1/re-enrollment/complete";
  if (envelope.registeredRoute !== expectedRoute) fail("invalid-envelope");
  validateUnixSeconds(envelope.issuedAt);
  validateUnixSeconds(envelope.expiresAt);
  if (envelope.expiresAt - envelope.issuedAt !== 300) fail("invalid-envelope");
  decodeCanonicalBase64urlV1(envelope.bodyDigest, 32);

  if (envelope.proofKind === "device-re-enrollment-possession") {
    if (
      envelope.deviceId !== zeroUuid ||
      envelope.currentKeyId !== zeroUuid ||
      envelope.expectedAuthorityVersion !== 0 ||
      envelope.expectedGeneration !== 0
    ) {
      fail("invalid-envelope");
    }
  } else if (envelope.deviceId === zeroUuid || envelope.currentKeyId === zeroUuid) {
    fail("invalid-envelope");
  }
}

function validateRotationTransport(value: Record<string, unknown>): void {
  const type = textField(value, "messageType", 64);
  if (value.protocolVersion !== 1) fail("invalid-transport");
  if (type === "device-key-rotation-initiation") {
    validateInitiation(value, type);
    return;
  }
  if (type === "device-key-rotation-challenges") {
    exactKeys(value, ["messageType", "protocolVersion", "authorizeProof", "possessionProof"]);
    const authorize = proofChallengeField(value, "authorizeProof");
    const possession = proofChallengeField(value, "possessionProof");
    validateDeviceKeyRotationChallengePairV1(authorize, possession);
    return;
  }
  if (type === "device-key-rotation-completion") {
    exactKeys(value, ["messageType", "protocolVersion", "authorizeProof", "possessionProof"]);
    validateProofSubmission(recordField(value, "authorizeProof"), "device-key-rotation-authorize");
    validateProofSubmission(
      recordField(value, "possessionProof"),
      "device-key-rotation-possession",
    );
    return;
  }
  if (type === "device-key-rotation-result") {
    validateCredentialResult(value, type);
    return;
  }
  if (type === "device-revocation-result") {
    exactKeys(value, ["messageType", "protocolVersion", "receipt"]);
    validateReceipt(recordField(value, "receipt"), "revoked");
    return;
  }
  fail("invalid-transport");
}

function validateReEnrollmentTransport(value: Record<string, unknown>): void {
  const type = textField(value, "messageType", 64);
  if (value.protocolVersion !== 1) fail("invalid-transport");
  if (type === "device-re-enrollment-initiation") {
    validateInitiation(value, type);
    return;
  }
  if (type === "device-re-enrollment-claim-created") {
    exactKeys(value, [
      "messageType",
      "protocolVersion",
      "claimId",
      "locatorCode",
      "verificationUri",
      "expiresAt",
      "possessionProof",
    ]);
    const claimId = uuidField(value, "claimId");
    if (!/^[0-9A-HJKMNP-TV-Z]{8}$/.test(textField(value, "locatorCode", 8))) {
      fail("invalid-transport");
    }
    const verificationUri = textField(value, "verificationUri", 2_048);
    if (!isVerificationUri(verificationUri)) {
      fail("invalid-transport");
    }
    const expiresAt = unixField(value, "expiresAt");
    const proof = proofChallengeField(value, "possessionProof");
    if (proof.proofKind !== "device-re-enrollment-possession" || proof.operationId !== claimId) {
      fail("invalid-transport");
    }
    if (expiresAt !== proof.issuedAt + deviceLifecycleLimitsV1.reEnrollmentClaimLifetimeSeconds)
      fail("invalid-transport");
    return;
  }
  if (type === "device-re-enrollment-possession") {
    validateFlatSubmission(value, type, "device-re-enrollment-possession");
    return;
  }
  if (type === "device-re-enrollment-challenge") {
    exactKeys(value, ["messageType", "protocolVersion", "completionProof"]);
    if (
      proofChallengeField(value, "completionProof").proofKind !== "device-re-enrollment-completion"
    ) {
      fail("invalid-transport");
    }
    return;
  }
  if (type === "device-re-enrollment-completion") {
    validateFlatSubmission(value, type, "device-re-enrollment-completion");
    return;
  }
  if (type === "device-re-enrollment-result") {
    validateCredentialResult(value, type);
    return;
  }
  fail("invalid-transport");
}

function validateInitiation(value: Record<string, unknown>, type: string): void {
  exactKeys(value, ["messageType", "protocolVersion", "proposedPublicKey"]);
  if (!type.endsWith("-initiation")) fail("invalid-transport");
  try {
    validateP256PublicKeyV1(textField(value, "proposedPublicKey", 87));
  } catch {
    fail("invalid-transport");
  }
}

function validateCredentialResult(value: Record<string, unknown>, type: string): void {
  const credentialState = textField(value, "credentialState", 16);
  if (credentialState === "issued") {
    exactKeys(value, ["messageType", "protocolVersion", "credentialState", "receipt", "session"]);
    validateSession(recordField(value, "session"));
  } else if (credentialState === "not-reissued") {
    exactKeys(value, ["messageType", "protocolVersion", "credentialState", "receipt"]);
  } else {
    fail("invalid-transport");
  }
  if (!type.endsWith("-result")) fail("invalid-transport");
  validateReceipt(recordField(value, "receipt"), "active");
}

function validateReceipt(value: Record<string, unknown>, state: "active" | "revoked"): void {
  const keys = [
    "schemaVersion",
    "deviceId",
    "oldKeyId",
    ...(state === "active" ? ["newKeyId"] : []),
    "generation",
    "authorityVersion",
    "committedAt",
    "publicState",
  ];
  exactKeys(value, keys);
  if (value.schemaVersion !== 1 || value.publicState !== state) fail("invalid-transport");
  for (const key of ["deviceId", "oldKeyId", ...(state === "active" ? ["newKeyId"] : [])]) {
    if (uuidField(value, key) === zeroUuid) fail("invalid-transport");
  }
  for (const key of ["generation", "authorityVersion"]) safeIntegerField(value, key, true);
  unixField(value, "committedAt");
}

function validateSession(value: Record<string, unknown>): void {
  exactKeys(value, [
    "messageType",
    "protocolVersion",
    "authorizationScheme",
    "sessionToken",
    "issuedAt",
    "idleExpiresAt",
    "expiresAt",
  ]);
  if (
    value.messageType !== "device-session" ||
    value.protocolVersion !== 1 ||
    value.authorizationScheme !== "Bearer"
  ) {
    fail("invalid-transport");
  }
  decodeFixedTransport(value, "sessionToken", 32);
  const issuedAt = unixField(value, "issuedAt");
  const idleExpiresAt = unixField(value, "idleExpiresAt");
  const expiresAt = unixField(value, "expiresAt");
  if (idleExpiresAt <= issuedAt || expiresAt <= issuedAt || idleExpiresAt > expiresAt) {
    fail("invalid-transport");
  }
}

function proofChallengeField(
  value: Record<string, unknown>,
  key: string,
): DeviceLifecycleSignedEnvelopeV1 {
  const proof = recordField(value, key);
  exactKeys(proof, [
    "messageType",
    "protocolVersion",
    "proofKind",
    "challenge",
    "challengeId",
    "operationId",
    "deviceId",
    "currentKeyId",
    "newKeyId",
    "expectedAuthorityVersion",
    "expectedGeneration",
    "proposedKeyFingerprint",
    "method",
    "registeredRoute",
    "issuedAt",
    "expiresAt",
    "bodyDigest",
  ]);
  if (proof.messageType !== "proof-challenge" || proof.protocolVersion !== 1) {
    fail("invalid-transport");
  }
  const envelope: DeviceLifecycleSignedEnvelopeV1 = {
    protocolVersion: 1,
    proofKind: textField(proof, "proofKind", 31) as DeviceLifecycleProofKindV1,
    challenge: textField(proof, "challenge", 43),
    challengeId: textField(proof, "challengeId", 36),
    operationId: textField(proof, "operationId", 36),
    deviceId: textField(proof, "deviceId", 36),
    currentKeyId: textField(proof, "currentKeyId", 36),
    newKeyId: textField(proof, "newKeyId", 36),
    expectedAuthorityVersion: safeIntegerField(proof, "expectedAuthorityVersion"),
    expectedGeneration: safeIntegerField(proof, "expectedGeneration"),
    proposedKeyFingerprint: textField(proof, "proposedKeyFingerprint", 43),
    method: textField(proof, "method", 16),
    registeredRoute: textField(proof, "registeredRoute", 128),
    issuedAt: unixField(proof, "issuedAt"),
    expiresAt: unixField(proof, "expiresAt"),
    bodyDigest: textField(proof, "bodyDigest", 43),
  };
  try {
    buildDeviceLifecycleSignedBytesV1(envelope);
  } catch {
    fail("invalid-transport");
  }
  return envelope;
}

function validateFlatSubmission(
  value: Record<string, unknown>,
  messageType: string,
  proofKind: DeviceLifecycleProofKindV1,
): void {
  exactKeys(value, ["messageType", "protocolVersion", "proofKind", "challengeId", "signature"]);
  if (value.messageType !== messageType || value.protocolVersion !== 1) fail("invalid-transport");
  validateProofSubmission(value, proofKind);
}

function validateProofSubmission(
  value: Record<string, unknown>,
  proofKind: DeviceLifecycleProofKindV1,
): void {
  const keys = Object.keys(value);
  if (keys.includes("messageType") || keys.includes("protocolVersion")) {
    if (!keys.includes("messageType") || !keys.includes("protocolVersion"))
      fail("invalid-transport");
  } else {
    exactKeys(value, ["proofKind", "challengeId", "signature"]);
  }
  if (value.proofKind !== proofKind) fail("invalid-transport");
  uuidField(value, "challengeId");
  try {
    validateP1363SignatureV1(textField(value, "signature", 86));
  } catch {
    fail("invalid-transport");
  }
}

function decodeTransportJson(bytes: Uint8Array, maximumBytes: number): Record<string, unknown> {
  if (bytes.byteLength > maximumBytes) fail("limit-exceeded");
  let text: string;
  try {
    text = transportDecoder.decode(bytes);
  } catch {
    fail("invalid-json");
  }
  new LifecycleJsonPreflight(text).run();
  let value: unknown;
  try {
    value = JSON.parse(text) as unknown;
  } catch {
    fail("invalid-json");
  }
  if (!isRecord(value)) fail("invalid-transport");
  return value;
}

class LifecycleJsonPreflight {
  private index = 0;
  private aggregateNodes = 0;
  constructor(private readonly text: string) {}

  run(): void {
    this.space();
    this.value(0);
    this.space();
    if (this.index !== this.text.length) fail("invalid-json");
  }

  private value(containerDepth: number): void {
    if (this.aggregateNodes >= deviceLifecycleLimitsV1.aggregateJsonNodes) fail("limit-exceeded");
    this.aggregateNodes += 1;
    const current = this.text[this.index];
    if (current === "{") {
      if (containerDepth + 1 > deviceLifecycleLimitsV1.nestingDepth) fail("limit-exceeded");
      this.object(containerDepth + 1);
      return;
    }
    if (current === "[") {
      if (containerDepth + 1 > deviceLifecycleLimitsV1.nestingDepth) fail("limit-exceeded");
      this.array(containerDepth + 1);
      return;
    }
    if (current === '"') {
      this.string();
      return;
    }
    for (const literal of ["true", "false", "null"]) {
      if (this.text.startsWith(literal, this.index)) {
        this.index += literal.length;
        return;
      }
    }
    const match = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(
      this.text.slice(this.index),
    );
    if (match === null) fail("invalid-json");
    this.index += match[0].length;
  }

  private object(containerDepth: number): void {
    this.index += 1;
    this.space();
    const keys = new Set<string>();
    if (this.take("}")) return;
    for (;;) {
      const key = this.string();
      if (keys.has(key)) fail("duplicate-key");
      keys.add(key);
      this.space();
      if (!this.take(":")) fail("invalid-json");
      this.space();
      this.value(containerDepth);
      this.space();
      if (this.take("}")) return;
      if (!this.take(",")) fail("invalid-json");
      this.space();
    }
  }

  private array(containerDepth: number): void {
    this.index += 1;
    this.space();
    if (this.take("]")) return;
    for (;;) {
      this.value(containerDepth);
      this.space();
      if (this.take("]")) return;
      if (!this.take(",")) fail("invalid-json");
      this.space();
    }
  }

  private string(): string {
    if (!this.take('"')) fail("invalid-json");
    const start = this.index - 1;
    while (this.index < this.text.length) {
      const code = this.text.charCodeAt(this.index);
      if (code === 0x22) {
        this.index += 1;
        let decoded: string;
        try {
          decoded = JSON.parse(this.text.slice(start, this.index)) as string;
        } catch {
          fail("invalid-json");
        }
        if (!isScalarString(decoded)) fail("invalid-json");
        return decoded;
      }
      if (code <= 0x1f) fail("invalid-json");
      if (code === 0x5c) {
        this.index += 1;
        const escaped = this.text[this.index];
        if (escaped === "u") {
          if (!/^[0-9a-fA-F]{4}$/.test(this.text.slice(this.index + 1, this.index + 5))) {
            fail("invalid-json");
          }
          this.index += 5;
          continue;
        }
        if (escaped === undefined || !'"\\/bfnrt'.includes(escaped)) fail("invalid-json");
      }
      this.index += 1;
    }
    fail("invalid-json");
  }

  private take(value: string): boolean {
    if (this.text[this.index] !== value) return false;
    this.index += 1;
    return true;
  }

  private space(): void {
    while (" \n\r\t".includes(this.text[this.index] ?? "x")) this.index += 1;
  }
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): void {
  const actual = Object.keys(value).sort();
  const sorted = [...expected].sort();
  if (actual.length !== sorted.length || actual.some((key, index) => key !== sorted[index])) {
    fail("invalid-transport");
  }
}

function recordField(value: Record<string, unknown>, key: string): Record<string, unknown> {
  const field = value[key];
  if (!isRecord(field)) fail("invalid-transport");
  return field;
}

function textField(value: Record<string, unknown>, key: string, maximumBytes: number): string {
  const field = value[key];
  if (
    typeof field !== "string" ||
    field.length === 0 ||
    !isScalarString(field) ||
    encoder.encode(field).length > maximumBytes ||
    containsControlCharacter(field)
  ) {
    fail("invalid-transport");
  }
  return field;
}

function uuidField(value: Record<string, unknown>, key: string): string {
  const field = textField(value, key, 36);
  try {
    decodeUuid(field);
  } catch {
    fail("invalid-transport");
  }
  return field;
}

function safeIntegerField(value: Record<string, unknown>, key: string, positive = false): number {
  const field = value[key];
  if (typeof field !== "number" || !Number.isSafeInteger(field) || field < (positive ? 1 : 0)) {
    fail("invalid-transport");
  }
  return field;
}

function unixField(value: Record<string, unknown>, key: string): number {
  const field = safeIntegerField(value, key);
  if (field > maximumUnixSeconds) fail("invalid-transport");
  return field;
}

function decodeFixedTransport(value: Record<string, unknown>, key: string, length: number): void {
  try {
    decodeCanonicalBase64urlV1(textField(value, key, Math.ceil((length * 4) / 3)), length);
  } catch {
    fail("invalid-transport");
  }
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function isScalarString(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (!(next >= 0xdc00 && next <= 0xdfff)) return false;
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) return false;
  }
  return true;
}

function containsControlCharacter(value: string): boolean {
  for (const character of value) {
    const scalar = character.codePointAt(0) ?? 0;
    if (scalar <= 0x1f || (scalar >= 0x7f && scalar <= 0x9f)) return true;
  }
  return false;
}

function isVerificationUri(value: string): boolean {
  if (!value.startsWith("https://") || encoder.encode(value).length <= 8) return false;
  for (const character of value) {
    const scalar = character.codePointAt(0) ?? 0;
    if (scalar <= 0x20 || (scalar >= 0x7f && scalar <= 0x9f)) return false;
  }
  return true;
}

function validateUnixSeconds(value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > maximumUnixSeconds) {
    fail("invalid-envelope");
  }
}

function validateSafeInteger(value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > maximumSafeInteger) {
    fail("invalid-envelope");
  }
}

function concatenateFrames(values: readonly Uint8Array[]): Uint8Array {
  const length = values.reduce((total, value) => total + 2 + value.length, 0);
  const output = new Uint8Array(length);
  let offset = 0;
  for (const value of values) {
    if (value.length > 0xffff) fail("invalid-envelope");
    output[offset] = value.length >>> 8;
    output[offset + 1] = value.length & 0xff;
    output.set(value, offset + 2);
    offset += 2 + value.length;
  }
  return output;
}

function encodeUnsigned64(value: number): Uint8Array {
  validateSafeInteger(value);
  const output = new Uint8Array(8);
  let remaining = BigInt(value);
  for (let index = 7; index >= 0; index -= 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return output;
}

function decodeUnsigned64(bytes: Uint8Array): number {
  if (bytes.length !== 8) fail("invalid-envelope");
  let value = 0n;
  for (const byte of bytes) value = (value << 8n) | BigInt(byte);
  if (value > BigInt(maximumSafeInteger)) fail("invalid-envelope");
  return Number(value);
}

function decodeUuid(value: string): Uint8Array {
  if (!uuidPattern.test(value)) fail("invalid-envelope");
  return Uint8Array.from(Buffer.from(value.replaceAll("-", ""), "hex"));
}

function encodeUuid(bytes: Uint8Array): string {
  if (bytes.length !== 16) fail("invalid-envelope");
  const hex = Buffer.from(bytes).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function decodeAscii(bytes: Uint8Array): string {
  let value: string;
  try {
    value = decoder.decode(bytes);
  } catch {
    fail("invalid-envelope");
  }
  if (!/^[\x20-\x7e]+$/.test(value)) fail("invalid-envelope");
  return value;
}

function encodeFixed(bytes: Uint8Array, length: number): string {
  if (bytes.length !== length) fail("invalid-envelope");
  return encodeCanonicalBase64urlV1(bytes);
}

function fail(code: DeviceLifecycleProtocolError["code"]): never {
  throw new DeviceLifecycleProtocolError(code);
}
