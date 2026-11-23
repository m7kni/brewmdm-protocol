import { createPublicKey, ECDH, verify } from "node:crypto";
import { deviceAuthenticationLimitsV1 } from "./device-authentication-limits-v1-generated.js";

export const deviceAuthenticationDomainV1 = "brewmdm.device-authentication";

export type DeviceAuthenticationProofKindV1 = "enrollment-key-possession" | "device-session";

export interface DeviceAuthenticationSignedEnvelopeV1 {
  readonly protocolVersion: 1;
  readonly proofKind: DeviceAuthenticationProofKindV1;
  readonly challenge: string;
  readonly challengeId: string;
  readonly deviceId: string;
  readonly keyId: string;
  readonly method: string;
  readonly registeredRoute: string;
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly bodyDigest: string;
}

export class DeviceAuthenticationProtocolError extends Error {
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
    this.name = "DeviceAuthenticationProtocolError";
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const methodPattern = /^[A-Z]{1,16}$/;
const routePattern = /^\/[a-z0-9._~/{}-]{0,127}$/;
const proofKinds = new Set<DeviceAuthenticationProofKindV1>([
  "enrollment-key-possession",
  "device-session",
]);
const maximumUnixSeconds = 253_402_300_799;
const p256Order = hexBytes("ffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
const p256LowSMaximum = hexBytes(
  "7fffffff800000007fffffffffffffffde737d56d38bcf4279dce5617e3192a8",
);

export function encodeCanonicalBase64urlV1(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64url");
}

export function decodeCanonicalBase64urlV1(value: string, expectedLength: number): Uint8Array {
  if (!/^[A-Za-z0-9_-]+$/.test(value)) fail("invalid-base64url");
  const decoded = Buffer.from(value, "base64url");
  if (decoded.length !== expectedLength || decoded.toString("base64url") !== value) {
    fail("invalid-base64url");
  }
  return Uint8Array.from(decoded);
}

export function validateP256PublicKeyV1(value: string): Uint8Array {
  const bytes = decodeCanonicalBase64urlV1(value, 65);
  if (bytes[0] !== 0x04) fail("invalid-public-key");
  try {
    const converted = ECDH.convertKey(bytes, "prime256v1", undefined, undefined, "uncompressed");
    if (!Buffer.from(converted).equals(Buffer.from(bytes))) fail("invalid-public-key");
  } catch {
    fail("invalid-public-key");
  }
  return bytes;
}

export function validateP1363SignatureV1(value: string): Uint8Array {
  const bytes = decodeCanonicalBase64urlV1(value, 64);
  const r = bytes.subarray(0, 32);
  const s = bytes.subarray(32, 64);
  if (isZero(r) || compareUnsigned(r, p256Order) >= 0) fail("invalid-signature");
  if (isZero(s) || compareUnsigned(s, p256Order) >= 0) fail("invalid-signature");
  if (compareUnsigned(s, p256LowSMaximum) > 0) fail("invalid-signature");
  return bytes;
}

export function buildDeviceAuthenticationSignedBytesV1(
  envelope: DeviceAuthenticationSignedEnvelopeV1,
): Uint8Array {
  validateEnvelope(envelope);
  return concatenateFrames([
    encoder.encode(deviceAuthenticationDomainV1),
    Uint8Array.of(1),
    encoder.encode(envelope.proofKind),
    decodeCanonicalBase64urlV1(envelope.challenge, 32),
    decodeUuid(envelope.challengeId),
    decodeUuid(envelope.deviceId),
    decodeUuid(envelope.keyId),
    encoder.encode(envelope.method),
    encoder.encode(envelope.registeredRoute),
    encodeUnsigned64(envelope.issuedAt),
    encodeUnsigned64(envelope.expiresAt),
    decodeCanonicalBase64urlV1(envelope.bodyDigest, 32),
  ]);
}

export function parseDeviceAuthenticationSignedBytesV1(
  bytes: Uint8Array,
): DeviceAuthenticationSignedEnvelopeV1 {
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

  const domain = decodeAscii(frame());
  const version = frame();
  const proofKind = decodeAscii(frame());
  const challenge = frame();
  const challengeId = frame();
  const deviceId = frame();
  const keyId = frame();
  const method = decodeAscii(frame());
  const registeredRoute = decodeAscii(frame());
  const issuedAt = frame();
  const expiresAt = frame();
  const bodyDigest = frame();
  if (offset !== bytes.length) fail("invalid-envelope");
  if (domain !== deviceAuthenticationDomainV1) fail("invalid-envelope");
  if (version.length !== 1 || version[0] !== 1) fail("invalid-envelope");
  if (!proofKinds.has(proofKind as DeviceAuthenticationProofKindV1)) fail("invalid-envelope");

  const envelope: DeviceAuthenticationSignedEnvelopeV1 = {
    protocolVersion: 1,
    proofKind: proofKind as DeviceAuthenticationProofKindV1,
    challenge: encodeFixed(challenge, 32),
    challengeId: encodeUuid(challengeId),
    deviceId: encodeUuid(deviceId),
    keyId: encodeUuid(keyId),
    method,
    registeredRoute,
    issuedAt: decodeUnsigned64(issuedAt),
    expiresAt: decodeUnsigned64(expiresAt),
    bodyDigest: encodeFixed(bodyDigest, 32),
  };
  validateEnvelope(envelope);
  return envelope;
}

export function isDeviceAuthenticationProofFreshV1(
  envelope: DeviceAuthenticationSignedEnvelopeV1,
  serverUnixSeconds: number,
): boolean {
  validateEnvelope(envelope);
  validateUnixSeconds(serverUnixSeconds);
  return serverUnixSeconds >= envelope.issuedAt && serverUnixSeconds < envelope.expiresAt;
}

export function verifyDeviceAuthenticationSignatureV1(
  publicKey: string,
  signature: string,
  envelope: DeviceAuthenticationSignedEnvelopeV1,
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
      buildDeviceAuthenticationSignedBytesV1(envelope),
      { key, dsaEncoding: "ieee-p1363" },
      signatureBytes,
    );
  } catch {
    return false;
  }
}

export type DeviceEnrollmentTransportV1 = Readonly<Record<string, unknown>>;
export type DeviceAuthenticationTransportV1 = Readonly<Record<string, unknown>>;

export function decodeDeviceEnrollmentTransportV1(bytes: Uint8Array): DeviceEnrollmentTransportV1 {
  const value = decodeTransportJson(bytes, deviceAuthenticationLimitsV1.enrollmentIngressBytes);
  validateEnrollmentTransport(value);
  return value;
}

export function decodeDeviceAuthenticationTransportV1(
  bytes: Uint8Array,
): DeviceAuthenticationTransportV1 {
  const value = decodeTransportJson(bytes, deviceAuthenticationLimitsV1.authenticationIngressBytes);
  validateAuthenticationTransport(value);
  return value;
}

function validateEnvelope(envelope: DeviceAuthenticationSignedEnvelopeV1): void {
  if (envelope.protocolVersion !== 1 || !proofKinds.has(envelope.proofKind)) {
    fail("invalid-envelope");
  }
  decodeCanonicalBase64urlV1(envelope.challenge, 32);
  decodeUuid(envelope.challengeId);
  decodeUuid(envelope.deviceId);
  decodeUuid(envelope.keyId);
  if (!methodPattern.test(envelope.method)) fail("invalid-envelope");
  const routeBytes = encoder.encode(envelope.registeredRoute);
  if (!routePattern.test(envelope.registeredRoute) || routeBytes.length > 128) {
    fail("invalid-envelope");
  }
  const registeredRoute =
    envelope.proofKind === "enrollment-key-possession"
      ? "/agent/v1/enrollment/complete"
      : "/agent/v1/authentication/session";
  if (envelope.method !== "POST" || envelope.registeredRoute !== registeredRoute) {
    fail("invalid-envelope");
  }
  validateUnixSeconds(envelope.issuedAt);
  validateUnixSeconds(envelope.expiresAt);
  if (envelope.expiresAt <= envelope.issuedAt) fail("invalid-envelope");
  decodeCanonicalBase64urlV1(envelope.bodyDigest, 32);
}

function validateUnixSeconds(value: number): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > maximumUnixSeconds) {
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
  validateUnixSeconds(value);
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
  if (value > BigInt(maximumUnixSeconds)) fail("invalid-envelope");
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

function compareUnsigned(left: Uint8Array, right: Uint8Array): number {
  if (left.length !== right.length) throw new Error("internal length mismatch");
  for (let index = 0; index < left.length; index += 1) {
    const difference = Number(left[index]) - Number(right[index]);
    if (difference !== 0) return difference;
  }
  return 0;
}

function isZero(value: Uint8Array): boolean {
  return value.every((byte) => byte === 0);
}

function hexBytes(value: string): Uint8Array {
  return Uint8Array.from(Buffer.from(value, "hex"));
}

function fail(code: DeviceAuthenticationProtocolError["code"]): never {
  throw new DeviceAuthenticationProtocolError(code);
}

const transportDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function decodeTransportJson(bytes: Uint8Array, maximumBytes: number): Record<string, unknown> {
  if (bytes.byteLength > maximumBytes) fail("limit-exceeded");
  let text: string;
  try {
    text = transportDecoder.decode(bytes);
  } catch {
    fail("invalid-json");
  }
  new DeviceJsonPreflight(text).run();
  let value: unknown;
  try {
    value = JSON.parse(text) as unknown;
  } catch {
    fail("invalid-json");
  }
  if (!isRecord(value)) fail("invalid-transport");
  return value;
}

class DeviceJsonPreflight {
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
    if (this.aggregateNodes >= deviceAuthenticationLimitsV1.aggregateJsonNodes)
      fail("limit-exceeded");
    this.aggregateNodes += 1;
    const current = this.text[this.index];
    if (current === "{") {
      const nextDepth = containerDepth + 1;
      if (nextDepth > deviceAuthenticationLimitsV1.nestingDepth) fail("limit-exceeded");
      this.object(nextDepth);
      return;
    }
    if (current === "[") {
      const nextDepth = containerDepth + 1;
      if (nextDepth > deviceAuthenticationLimitsV1.nestingDepth) fail("limit-exceeded");
      this.array(nextDepth);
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

function validateEnrollmentTransport(value: Record<string, unknown>): void {
  const type = textField(value, "messageType", 64);
  if (value.protocolVersion !== 1) fail("invalid-transport");
  if (type === "interactive-claim-initiation") {
    exactKeys(value, [
      "messageType",
      "protocolVersion",
      "proposedDeviceName",
      "proposedPlacement",
      "publicKey",
    ]);
    textField(value, "proposedDeviceName", 128);
    nullableTextField(value, "proposedPlacement", 256);
    validateP256PublicKeyV1(textField(value, "publicKey", 87));
    return;
  }
  if (type === "interactive-claim-created") {
    exactKeys(value, [
      "messageType",
      "protocolVersion",
      "claimId",
      "claimSecret",
      "locatorCode",
      "verificationUri",
      "expiresAt",
      ...enrollmentProofKeys("challengeExpiresAt"),
    ]);
    uuidField(value, "claimId");
    decodeCanonicalBase64urlV1(textField(value, "claimSecret", 43), 32);
    if (!/^[0-9A-HJKMNP-TV-Z]{8}$/.test(textField(value, "locatorCode", 8)))
      fail("invalid-transport");
    if (!isVerificationUri(textField(value, "verificationUri", 2048))) fail("invalid-transport");
    unixField(value, "expiresAt");
    validateEnrollmentProof(value, "challengeExpiresAt");
    return;
  }
  if (type === "claim-consumption-challenge") {
    exactKeys(value, [
      "messageType",
      "protocolVersion",
      "claimId",
      ...enrollmentProofKeys("challengeExpiresAt"),
    ]);
    uuidField(value, "claimId");
    validateEnrollmentProof(value, "challengeExpiresAt");
    return;
  }
  if (type === "interactive-claim-status") {
    exactKeys(value, ["messageType", "protocolVersion", "claimId", "status", "expiresAt"]);
    uuidField(value, "claimId");
    if (
      !["pending", "approved", "rejected", "expired", "consumed"].includes(
        textField(value, "status", 16),
      )
    )
      fail("invalid-transport");
    unixField(value, "expiresAt");
    return;
  }
  if (type === "owner-approval-projection") {
    exactKeys(value, [
      "messageType",
      "protocolVersion",
      "claimId",
      "locatorCode",
      "organizationId",
      "deviceId",
      "keyId",
      "keyFingerprint",
      "approvedDeviceName",
      "approvedPlacement",
      "expiresAt",
    ]);
    for (const key of ["claimId", "organizationId", "deviceId", "keyId"]) uuidField(value, key);
    decodeCanonicalBase64urlV1(textField(value, "keyFingerprint", 43), 32);
    if (!/^[0-9A-HJKMNP-TV-Z]{8}$/.test(textField(value, "locatorCode", 8)))
      fail("invalid-transport");
    textField(value, "approvedDeviceName", 128);
    nullableTextField(value, "approvedPlacement", 256);
    unixField(value, "expiresAt");
    return;
  }
  if (type === "enrollment-completion") {
    exactKeys(value, [
      "messageType",
      "protocolVersion",
      "claimId",
      "claimSecret",
      "challengeId",
      "deviceId",
      "keyId",
      "signature",
    ]);
    for (const key of ["claimId", "challengeId", "deviceId", "keyId"]) uuidField(value, key);
    decodeCanonicalBase64urlV1(textField(value, "claimSecret", 43), 32);
    validateP1363SignatureV1(textField(value, "signature", 86));
    return;
  }
  fail("invalid-transport");
}

function validateAuthenticationTransport(value: Record<string, unknown>): void {
  const type = textField(value, "messageType", 64);
  if (value.protocolVersion !== 1) fail("invalid-transport");
  if (type === "proof-challenge") {
    exactKeys(value, [
      "messageType",
      "protocolVersion",
      "proofKind",
      "challenge",
      "challengeId",
      "deviceId",
      "keyId",
      "method",
      "registeredRoute",
      "issuedAt",
      "expiresAt",
      "bodyDigest",
    ]);
    validateProof(value, "expiresAt");
    return;
  }
  if (type === "proof-submission") {
    exactKeys(value, [
      "messageType",
      "protocolVersion",
      "challengeId",
      "deviceId",
      "keyId",
      "signature",
      "bodyDigest",
    ]);
    for (const key of ["challengeId", "deviceId", "keyId"]) uuidField(value, key);
    validateP1363SignatureV1(textField(value, "signature", 86));
    decodeCanonicalBase64urlV1(textField(value, "bodyDigest", 43), 32);
    return;
  }
  if (type === "device-session") {
    exactKeys(value, [
      "messageType",
      "protocolVersion",
      "authorizationScheme",
      "sessionToken",
      "issuedAt",
      "idleExpiresAt",
      "expiresAt",
    ]);
    if (value.authorizationScheme !== "Bearer") fail("invalid-transport");
    decodeCanonicalBase64urlV1(textField(value, "sessionToken", 43), 32);
    for (const key of ["issuedAt", "idleExpiresAt", "expiresAt"]) unixField(value, key);
    return;
  }
  fail("invalid-transport");
}

function enrollmentProofKeys(expiryKey: string): string[] {
  return [
    "proofKind",
    "challenge",
    "challengeId",
    "deviceId",
    "keyId",
    "method",
    "registeredRoute",
    "issuedAt",
    expiryKey,
    "bodyDigest",
  ];
}

function validateEnrollmentProof(value: Record<string, unknown>, expiryKey: string): void {
  if (
    value.proofKind !== "enrollment-key-possession" ||
    value.method !== "POST" ||
    value.registeredRoute !== "/agent/v1/enrollment/complete"
  )
    fail("invalid-transport");
  validateProof(value, expiryKey);
}

function validateProof(value: Record<string, unknown>, expiryKey: string): void {
  const proofKind = textField(value, "proofKind", 25);
  const issuedAt = unixField(value, "issuedAt");
  const expiresAt = unixField(value, expiryKey);
  const envelope: DeviceAuthenticationSignedEnvelopeV1 = {
    protocolVersion: 1,
    proofKind: proofKind as DeviceAuthenticationProofKindV1,
    challenge: textField(value, "challenge", 43),
    challengeId: textField(value, "challengeId", 36),
    deviceId: textField(value, "deviceId", 36),
    keyId: textField(value, "keyId", 36),
    method: textField(value, "method", 16),
    registeredRoute: textField(value, "registeredRoute", 128),
    issuedAt,
    expiresAt,
    bodyDigest: textField(value, "bodyDigest", 43),
  };
  buildDeviceAuthenticationSignedBytesV1(envelope);
}

function exactKeys(value: Record<string, unknown>, expected: readonly string[]): void {
  const actual = Object.keys(value).sort();
  const sorted = [...expected].sort();
  if (actual.length !== sorted.length || actual.some((key, index) => key !== sorted[index]))
    fail("invalid-transport");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function textField(value: Record<string, unknown>, key: string, maximumBytes: number): string {
  const field = value[key];
  if (
    typeof field !== "string" ||
    field.length === 0 ||
    !isScalarString(field) ||
    encoder.encode(field).length > maximumBytes ||
    containsControlCharacter(field)
  )
    fail("invalid-transport");
  return field;
}

function nullableTextField(
  value: Record<string, unknown>,
  key: string,
  maximumBytes: number,
): void {
  if (value[key] !== null) textField(value, key, maximumBytes);
}

function uuidField(value: Record<string, unknown>, key: string): void {
  decodeUuid(textField(value, key, 36));
}

function unixField(value: Record<string, unknown>, key: string): number {
  const field = value[key];
  if (typeof field !== "number") fail("invalid-transport");
  validateUnixSeconds(field);
  return field;
}

function isScalarString(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      if (index + 1 >= value.length) return false;
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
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
