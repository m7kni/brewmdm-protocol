import { createHash, createPublicKey, verify } from "node:crypto";

import { decodeCanonicalBase64urlV1, encodeCanonicalBase64urlV1 } from "./device-authentication.js";
import { deviceAuthenticationLimitsV2 } from "./device-authentication-v2-generated.js";
import {
  type DeviceEnrollmentInteractiveClaimInitiationV3,
  interactiveClaimInitiationMessageTypeV3,
  interactiveClaimInitiationVersionV3,
  matchesDeviceIdentityCustodyV2,
} from "./device-enrollment-successors-generated.js";
import { validatePreauthorisedEnrollmentTransportV2 } from "./preauthorised-enrollment-v2.js";

export const deviceAuthenticationDomainV2 = "brewmdm.device-authentication";
const deviceAuthenticationProtocolVersionV2: 2 = deviceAuthenticationLimitsV2.protocolVersion;

export type DeviceAuthenticationProofKindV2 = "enrollment-key-possession" | "device-session";

export interface DeviceAuthenticationSignedEnvelopeV2 {
  readonly protocolVersion: 2;
  readonly instanceId: string;
  readonly proofKind: DeviceAuthenticationProofKindV2;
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

export class DeviceAuthenticationV2ProtocolError extends Error {
  constructor(
    readonly code:
      | "invalid-envelope"
      | "invalid-signature"
      | "invalid-json"
      | "duplicate-key"
      | "limit-exceeded"
      | "invalid-transport",
  ) {
    super(code);
    this.name = "DeviceAuthenticationV2ProtocolError";
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const proofKinds = new Set<DeviceAuthenticationProofKindV2>([
  "enrollment-key-possession",
  "device-session",
]);
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const methodPattern = /^[A-Z]+$/;
const routePattern = /^\/[a-z0-9._~/{}-]*$/;

export function buildDeviceAuthenticationSignedBytesV2(
  envelope: DeviceAuthenticationSignedEnvelopeV2,
): Uint8Array {
  validateEnvelope(envelope);
  return frame([
    encoder.encode(deviceAuthenticationDomainV2),
    Uint8Array.of(deviceAuthenticationProtocolVersionV2),
    decodeUUID(envelope.instanceId),
    encoder.encode(envelope.proofKind),
    decodeCanonicalBase64urlV1(envelope.challenge, deviceAuthenticationLimitsV2.challengeBytes),
    decodeUUID(envelope.challengeId),
    decodeUUID(envelope.deviceId),
    decodeUUID(envelope.keyId),
    encoder.encode(envelope.method),
    encoder.encode(envelope.registeredRoute),
    uint64(envelope.issuedAt),
    uint64(envelope.expiresAt),
    decodeCanonicalBase64urlV1(envelope.bodyDigest, deviceAuthenticationLimitsV2.digestBytes),
  ]);
}

export function parseDeviceAuthenticationSignedBytesV2(
  bytes: Uint8Array,
): DeviceAuthenticationSignedEnvelopeV2 {
  const frames = parseFrames(bytes);
  if (frames.length !== deviceAuthenticationLimitsV2.signedFrames) fail("invalid-envelope");
  const value = (index: number): Uint8Array => {
    const frame = frames[index];
    if (frame === undefined) fail("invalid-envelope");
    return frame;
  };
  if (
    ascii(value(0)) !== deviceAuthenticationDomainV2 ||
    value(1).length !== 1 ||
    value(1)[0] !== deviceAuthenticationProtocolVersionV2
  ) {
    fail("invalid-envelope");
  }
  const proofKind = ascii(value(3));
  if (!proofKinds.has(proofKind as DeviceAuthenticationProofKindV2)) fail("invalid-envelope");
  const envelope: DeviceAuthenticationSignedEnvelopeV2 = {
    protocolVersion: deviceAuthenticationProtocolVersionV2,
    instanceId: encodeUUID(value(2)),
    proofKind: proofKind as DeviceAuthenticationProofKindV2,
    challenge: fixed(value(4), deviceAuthenticationLimitsV2.challengeBytes),
    challengeId: encodeUUID(value(5)),
    deviceId: encodeUUID(value(6)),
    keyId: encodeUUID(value(7)),
    method: ascii(value(8)),
    registeredRoute: ascii(value(9)),
    issuedAt: readUint64(value(10)),
    expiresAt: readUint64(value(11)),
    bodyDigest: fixed(value(12), deviceAuthenticationLimitsV2.digestBytes),
  };
  validateEnvelope(envelope);
  return envelope;
}

export function verifyDeviceAuthenticationSignatureV2(
  publicKey: string,
  signature: string,
  envelope: DeviceAuthenticationSignedEnvelopeV2,
): boolean {
  try {
    const point = validateP256PublicKeyV2(publicKey);
    const signatureBytes = validateP1363SignatureV2(signature);
    const coordinateBytes = (point.length - 1) / 2;
    const key = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: encodeCanonicalBase64urlV1(point.subarray(1, 1 + coordinateBytes)),
        y: encodeCanonicalBase64urlV1(point.subarray(1 + coordinateBytes)),
      },
      format: "jwk",
    });
    return verify(
      "sha256",
      buildDeviceAuthenticationSignedBytesV2(envelope),
      { key, dsaEncoding: "ieee-p1363" },
      signatureBytes,
    );
  } catch {
    return false;
  }
}

export type DeviceEnrollmentTransportV2 = Readonly<Record<string, unknown>>;
export type DeviceAuthenticationTransportV2 = Readonly<Record<string, unknown>>;

/**
 * Decodes a complete enrollment message before any application-level processing.
 * The UTF-8, duplicate-key, and nesting checks intentionally precede JSON.parse.
 */
export function decodeDeviceEnrollmentTransportV2(bytes: Uint8Array): DeviceEnrollmentTransportV2 {
  const value = decodeTransportJsonV2(bytes, deviceAuthenticationLimitsV2.enrollmentIngressBytes);
  validateTransportV2(() => validateEnrollmentTransportV2(value));
  return value;
}

/** Validates only initiation v3. This does not approve a claim or attest to custody. */
export function decodeInteractiveClaimInitiationV3(
  bytes: Uint8Array,
): DeviceEnrollmentInteractiveClaimInitiationV3 {
  const value = decodeTransportJsonV2(bytes, deviceAuthenticationLimitsV2.enrollmentIngressBytes);
  validateTransportV2(() => {
    exactKeysV2(value, [
      "messageType",
      "protocolVersion",
      "endpointUpdateVariant",
      "proposedDeviceName",
      "proposedPlacement",
      "publicKey",
      "platform",
      "deviceIdentityCustody",
    ]);
    if (
      value.messageType !== interactiveClaimInitiationMessageTypeV3 ||
      value.protocolVersion !== interactiveClaimInitiationVersionV3 ||
      !matchesDeviceIdentityCustodyV2(value.platform, value.deviceIdentityCustody) ||
      (value.endpointUpdateVariant !== "test" && value.endpointUpdateVariant !== "production")
    )
      fail("invalid-transport");
    textFieldV2(value, "proposedDeviceName", deviceAuthenticationLimitsV2.deviceNameUtf8Bytes);
    nullableTextFieldV2(
      value,
      "proposedPlacement",
      deviceAuthenticationLimitsV2.placementUtf8Bytes,
    );
    validateP256PublicKeyV2(
      textFieldV2(value, "publicKey", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
    );
  });
  return value as DeviceEnrollmentInteractiveClaimInitiationV3;
}

/** Validates v3 and hashes the original JSON bytes for the existing preapproval proof. */
export function interactiveClaimInitiationBodyDigestV3(bytes: Uint8Array): string {
  decodeInteractiveClaimInitiationV3(bytes);
  return createHash("sha256").update(bytes).digest("base64url");
}

/**
 * Decodes a complete device-authentication message before any application-level processing.
 * The UTF-8, duplicate-key, and nesting checks intentionally precede JSON.parse.
 */
export function decodeDeviceAuthenticationTransportV2(
  bytes: Uint8Array,
): DeviceAuthenticationTransportV2 {
  const value = decodeTransportJsonV2(
    bytes,
    deviceAuthenticationLimitsV2.authenticationIngressBytes,
  );
  validateTransportV2(() => validateAuthenticationTransportV2(value));
  return value;
}

function validateEnvelope(envelope: DeviceAuthenticationSignedEnvelopeV2): void {
  if (
    envelope.protocolVersion !== deviceAuthenticationProtocolVersionV2 ||
    !proofKinds.has(envelope.proofKind)
  ) {
    fail("invalid-envelope");
  }
  decodeUUID(envelope.instanceId);
  decodeCanonicalBase64urlV1(envelope.challenge, deviceAuthenticationLimitsV2.challengeBytes);
  decodeUUID(envelope.challengeId);
  decodeUUID(envelope.deviceId);
  decodeUUID(envelope.keyId);
  const method = encoder.encode(envelope.method);
  const route = encoder.encode(envelope.registeredRoute);
  if (
    !methodPattern.test(envelope.method) ||
    method.length > deviceAuthenticationLimitsV2.methodAsciiBytes ||
    !routePattern.test(envelope.registeredRoute) ||
    route.length > deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes
  ) {
    fail("invalid-envelope");
  }
  const routeForKind =
    envelope.proofKind === "enrollment-key-possession"
      ? "/agent/v1/enrollment/complete"
      : "/agent/v1/authentication/session";
  if (envelope.method !== "POST" || envelope.registeredRoute !== routeForKind) {
    fail("invalid-envelope");
  }
  if (
    !Number.isSafeInteger(envelope.issuedAt) ||
    !Number.isSafeInteger(envelope.expiresAt) ||
    envelope.issuedAt < 0 ||
    envelope.expiresAt <= envelope.issuedAt ||
    envelope.issuedAt > deviceAuthenticationLimitsV2.maximumUnixSeconds ||
    envelope.expiresAt > deviceAuthenticationLimitsV2.maximumUnixSeconds
  ) {
    fail("invalid-envelope");
  }
  decodeCanonicalBase64urlV1(envelope.bodyDigest, deviceAuthenticationLimitsV2.digestBytes);
}

function frame(values: readonly Uint8Array[]): Uint8Array {
  const length = values.reduce(
    (total, value) => total + deviceAuthenticationLimitsV2.frameLengthBytes + value.length,
    0,
  );
  const output = new Uint8Array(length);
  let offset = 0;
  let largest = 0n;
  for (let index = 0; index < deviceAuthenticationLimitsV2.frameLengthBytes; index += 1) {
    largest = (largest << 8n) | 0xffn;
  }
  for (const value of values) {
    if (BigInt(value.length) > largest) fail("invalid-envelope");
    let remaining = BigInt(value.length);
    for (let index = deviceAuthenticationLimitsV2.frameLengthBytes - 1; index >= 0; index -= 1) {
      output[offset + index] = Number(remaining & 0xffn);
      remaining >>= 8n;
    }
    output.set(value, offset + deviceAuthenticationLimitsV2.frameLengthBytes);
    offset += deviceAuthenticationLimitsV2.frameLengthBytes + value.length;
  }
  return output;
}

function parseFrames(bytes: Uint8Array): Uint8Array[] {
  const result: Uint8Array[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    if (offset + deviceAuthenticationLimitsV2.frameLengthBytes > bytes.length)
      fail("invalid-envelope");
    let length = 0;
    for (let index = 0; index < deviceAuthenticationLimitsV2.frameLengthBytes; index += 1) {
      length = length * 256 + Number(bytes[offset + index]);
    }
    offset += deviceAuthenticationLimitsV2.frameLengthBytes;
    if (offset + length > bytes.length) fail("invalid-envelope");
    result.push(bytes.slice(offset, offset + length));
    offset += length;
  }
  return result;
}

function decodeUUID(value: string): Uint8Array {
  if (!uuidPattern.test(value)) fail("invalid-envelope");
  const bytes = Buffer.from(value.replaceAll("-", ""), "hex");
  if (bytes.length !== deviceAuthenticationLimitsV2.uuidBytes) fail("invalid-envelope");
  return bytes;
}

function encodeUUID(value: Uint8Array): string {
  if (value.length !== deviceAuthenticationLimitsV2.uuidBytes) fail("invalid-envelope");
  const hex = Buffer.from(value).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function fixed(value: Uint8Array, length: number): string {
  if (value.length !== length) fail("invalid-envelope");
  return encodeCanonicalBase64urlV1(value);
}

function validateP256PublicKeyV2(value: string): Uint8Array {
  const point = decodeCanonicalBase64urlV1(value, deviceAuthenticationLimitsV2.publicKeyBytes);
  if (point[0] !== 4 || point.length < 3 || (point.length - 1) % 2 !== 0) fail("invalid-envelope");
  const coordinateBytes = (point.length - 1) / 2;
  try {
    createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: encodeCanonicalBase64urlV1(point.subarray(1, 1 + coordinateBytes)),
        y: encodeCanonicalBase64urlV1(point.subarray(1 + coordinateBytes)),
      },
      format: "jwk",
    });
  } catch {
    fail("invalid-envelope");
  }
  return point;
}

export function validateP1363SignatureV2(value: string): Uint8Array {
  const signature = decodeCanonicalBase64urlV1(value, deviceAuthenticationLimitsV2.signatureBytes);
  if (signature.length === 0 || signature.length % 2 !== 0) fail("invalid-envelope");
  const half = signature.length / 2;
  const r = bytesToBigInt(signature.subarray(0, half));
  const s = bytesToBigInt(signature.subarray(half));
  const order = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");
  if (r <= 0n || r >= order || s <= 0n || s >= order || s > order / 2n) fail("invalid-envelope");
  return signature;
}

function bytesToBigInt(value: Uint8Array): bigint {
  let result = 0n;
  for (const byte of value) result = (result << 8n) | BigInt(byte);
  return result;
}

function uint64(value: number): Uint8Array {
  const output = new Uint8Array(deviceAuthenticationLimitsV2.unsignedIntegerFrameBytes);
  let remaining = BigInt(value);
  for (let index = output.length - 1; index >= 0; index -= 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return output;
}

function readUint64(value: Uint8Array): number {
  if (value.length !== deviceAuthenticationLimitsV2.unsignedIntegerFrameBytes)
    fail("invalid-envelope");
  let result = 0n;
  for (const byte of value) result = (result << 8n) | BigInt(byte);
  if (result > BigInt(deviceAuthenticationLimitsV2.maximumSafeInteger)) fail("invalid-envelope");
  return Number(result);
}

function ascii(value: Uint8Array): string {
  try {
    const decoded = decoder.decode(value);
    if (encoder.encode(decoded).some((byte) => byte > 0x7f)) fail("invalid-envelope");
    return decoded;
  } catch {
    fail("invalid-envelope");
  }
}

function fail(code: DeviceAuthenticationV2ProtocolError["code"]): never {
  throw new DeviceAuthenticationV2ProtocolError(code);
}

const transportDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });

function decodeTransportJsonV2(bytes: Uint8Array, maximumBytes: number): Record<string, unknown> {
  return decodeStrictProtocolJSONObject(
    bytes,
    maximumBytes,
    deviceAuthenticationLimitsV2.nestingDepth,
    deviceAuthenticationLimitsV2.aggregateJsonNodes,
    new Set(),
    true,
  );
}

export function decodeStrictProtocolJSONObject(
  bytes: Uint8Array,
  maximumBytes: number,
  nestingDepth: number,
  aggregateJsonNodes: number,
  canonicalUnsignedIntegerFields: ReadonlySet<string> = new Set(),
  canonicalUnsignedIntegersEverywhere = false,
  plainMemberNames = false,
): Record<string, unknown> {
  const value = decodeStrictProtocolJSONValue(
    bytes,
    maximumBytes,
    nestingDepth,
    aggregateJsonNodes,
    canonicalUnsignedIntegerFields,
    canonicalUnsignedIntegersEverywhere,
    plainMemberNames,
  );
  if (!isRecordV2(value)) fail("invalid-transport");
  return value;
}

/** The same strict original-byte decode for any JSON value, such as a bare array. */
export function decodeStrictProtocolJSONValue(
  bytes: Uint8Array,
  maximumBytes: number,
  nestingDepth: number,
  aggregateJsonNodes: number,
  canonicalUnsignedIntegerFields: ReadonlySet<string> = new Set(),
  canonicalUnsignedIntegersEverywhere = false,
  plainMemberNames = false,
): unknown {
  if (bytes.byteLength > maximumBytes) fail("limit-exceeded");
  let text: string;
  try {
    text = transportDecoder.decode(bytes);
  } catch {
    fail("invalid-json");
  }
  new DeviceJsonPreflightV2(
    text,
    nestingDepth,
    aggregateJsonNodes,
    canonicalUnsignedIntegerFields,
    canonicalUnsignedIntegersEverywhere,
    plainMemberNames,
  ).run();
  try {
    return JSON.parse(text) as unknown;
  } catch {
    fail("invalid-json");
  }
}

function validateTransportV2(validate: () => void): void {
  try {
    validate();
  } catch {
    fail("invalid-transport");
  }
}

class DeviceJsonPreflightV2 {
  private index = 0;
  private aggregateNodes = 0;

  constructor(
    private readonly text: string,
    private readonly maximumDepth: number,
    private readonly maximumNodes: number,
    private readonly canonicalUnsignedIntegerFields: ReadonlySet<string>,
    private readonly canonicalUnsignedIntegersEverywhere: boolean,
    private readonly plainMemberNames: boolean,
  ) {}

  run(): void {
    this.space();
    this.value(0);
    this.space();
    if (this.index !== this.text.length) fail("invalid-json");
  }

  private value(containerDepth: number, canonicalUnsignedInteger = false): void {
    if (this.aggregateNodes >= this.maximumNodes) {
      fail("limit-exceeded");
    }
    this.aggregateNodes += 1;
    const current = this.text[this.index];
    if (
      canonicalUnsignedInteger ||
      (this.canonicalUnsignedIntegersEverywhere &&
        (current === "-" || (current !== undefined && current >= "0" && current <= "9")))
    ) {
      const match = /^(?:0|[1-9][0-9]*)/.exec(this.text.slice(this.index));
      if (match === null) fail("invalid-json");
      this.index += match[0].length;
      return;
    }
    if (current === "{") {
      const nextDepth = containerDepth + 1;
      if (nextDepth > this.maximumDepth) fail("limit-exceeded");
      this.object(nextDepth);
      return;
    }
    if (current === "[") {
      const nextDepth = containerDepth + 1;
      if (nextDepth > this.maximumDepth) fail("limit-exceeded");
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
      const start = this.index;
      const key = this.string();
      if (this.plainMemberNames && this.text.slice(start, this.index).includes("\\")) {
        fail("invalid-json");
      }
      if (keys.has(key)) fail("duplicate-key");
      keys.add(key);
      this.space();
      if (!this.take(":")) fail("invalid-json");
      this.space();
      this.value(containerDepth, this.canonicalUnsignedIntegerFields.has(key));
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
        if (!isScalarStringV2(decoded)) fail("invalid-json");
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
        if (escaped === undefined || !'"\\\\/bfnrt'.includes(escaped)) fail("invalid-json");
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

function validateEnrollmentTransportV2(value: Record<string, unknown>): void {
  const type = textFieldV2(
    value,
    "messageType",
    deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes,
  );
  if (value.protocolVersion !== deviceAuthenticationProtocolVersionV2) fail("invalid-transport");
  if (type === "interactive-claim-initiation") {
    exactKeysV2(value, [
      "messageType",
      "protocolVersion",
      "endpointUpdateVariant",
      "proposedDeviceName",
      "proposedPlacement",
      "publicKey",
    ]);
    if (value.endpointUpdateVariant !== "test" && value.endpointUpdateVariant !== "production") {
      fail("invalid-transport");
    }
    textFieldV2(value, "proposedDeviceName", deviceAuthenticationLimitsV2.deviceNameUtf8Bytes);
    nullableTextFieldV2(
      value,
      "proposedPlacement",
      deviceAuthenticationLimitsV2.placementUtf8Bytes,
    );
    validateP256PublicKeyV2(
      textFieldV2(value, "publicKey", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
    );
    return;
  }
  if (type === "interactive-claim-created") {
    exactKeysV2(value, [
      "messageType",
      "protocolVersion",
      "claimId",
      "claimSecret",
      "locatorCode",
      "verificationUri",
      "expiresAt",
      ...enrollmentProofKeysV2("challengeExpiresAt"),
    ]);
    uuidFieldV2(value, "claimId");
    decodeCanonicalBase64urlV1(
      textFieldV2(value, "claimSecret", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
      deviceAuthenticationLimitsV2.credentialBytes,
    );
    if (
      !locatorCodePatternV2().test(
        textFieldV2(value, "locatorCode", deviceAuthenticationLimitsV2.locatorCodeCharacters),
      )
    ) {
      fail("invalid-transport");
    }
    if (
      !isVerificationUriV2(
        textFieldV2(
          value,
          "verificationUri",
          deviceAuthenticationLimitsV2.verificationUriUtf8Bytes,
        ),
      )
    ) {
      fail("invalid-transport");
    }
    unixFieldV2(value, "expiresAt");
    validateEnrollmentProofV2(value, "challengeExpiresAt");
    return;
  }
  if (type === "claim-consumption-challenge") {
    exactKeysV2(value, [
      "messageType",
      "protocolVersion",
      "claimId",
      ...enrollmentProofKeysV2("challengeExpiresAt"),
    ]);
    uuidFieldV2(value, "claimId");
    validateEnrollmentProofV2(value, "challengeExpiresAt");
    return;
  }
  if (type === "interactive-claim-status") {
    exactKeysV2(value, ["messageType", "protocolVersion", "claimId", "status", "expiresAt"]);
    uuidFieldV2(value, "claimId");
    if (
      !["pending", "approved", "rejected", "expired", "consumed"].includes(
        textFieldV2(value, "status", deviceAuthenticationLimitsV2.methodAsciiBytes),
      )
    ) {
      fail("invalid-transport");
    }
    unixFieldV2(value, "expiresAt");
    return;
  }
  if (type === "owner-approval-projection") {
    exactKeysV2(value, [
      "messageType",
      "protocolVersion",
      "claimId",
      "locatorCode",
      "instanceId",
      "deviceId",
      "keyId",
      "keyFingerprint",
      "approvedDeviceName",
      "approvedPlacement",
      "expiresAt",
    ]);
    for (const key of ["claimId", "instanceId", "deviceId", "keyId"]) uuidFieldV2(value, key);
    decodeCanonicalBase64urlV1(
      textFieldV2(value, "keyFingerprint", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
      deviceAuthenticationLimitsV2.digestBytes,
    );
    if (
      !locatorCodePatternV2().test(
        textFieldV2(value, "locatorCode", deviceAuthenticationLimitsV2.locatorCodeCharacters),
      )
    ) {
      fail("invalid-transport");
    }
    textFieldV2(value, "approvedDeviceName", deviceAuthenticationLimitsV2.deviceNameUtf8Bytes);
    nullableTextFieldV2(
      value,
      "approvedPlacement",
      deviceAuthenticationLimitsV2.placementUtf8Bytes,
    );
    unixFieldV2(value, "expiresAt");
    return;
  }
  if (type === "enrollment-completion") {
    exactKeysV2(value, [
      "messageType",
      "protocolVersion",
      "claimId",
      "claimSecret",
      "challengeId",
      "deviceId",
      "keyId",
      "signature",
    ]);
    for (const key of ["claimId", "challengeId", "deviceId", "keyId"]) uuidFieldV2(value, key);
    decodeCanonicalBase64urlV1(
      textFieldV2(value, "claimSecret", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
      deviceAuthenticationLimitsV2.credentialBytes,
    );
    validateP1363SignatureV2(
      textFieldV2(value, "signature", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
    );
    return;
  }
  if (
    [
      "preauthorized-claim-initiation",
      "preauthorized-claim-created",
      "preauthorized-claim-refused",
      "preauthorized-prepare-initiation",
      "preauthorized-prepare-created",
      "preauthorized-reconciliation-request",
      "preauthorized-reconciliation-disposition",
    ].includes(type)
  ) {
    validatePreauthorisedEnrollmentTransportV2(value);
    return;
  }
  fail("invalid-transport");
}

function validateAuthenticationTransportV2(value: Record<string, unknown>): void {
  const type = textFieldV2(
    value,
    "messageType",
    deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes,
  );
  if (value.protocolVersion !== deviceAuthenticationProtocolVersionV2) fail("invalid-transport");
  if (type === "proof-challenge") {
    exactKeysV2(value, ["messageType", "protocolVersion", ...proofKeysV2("expiresAt")]);
    validateProofV2(value, "expiresAt");
    return;
  }
  if (type === "proof-submission") {
    exactKeysV2(value, [
      "messageType",
      "protocolVersion",
      "challenge",
      "challengeId",
      "deviceId",
      "keyId",
      "signature",
      "bodyDigest",
    ]);
    for (const key of ["challengeId", "deviceId", "keyId"]) uuidFieldV2(value, key);
    decodeCanonicalBase64urlV1(
      textFieldV2(value, "challenge", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
      deviceAuthenticationLimitsV2.challengeBytes,
    );
    validateP1363SignatureV2(
      textFieldV2(value, "signature", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
    );
    decodeCanonicalBase64urlV1(
      textFieldV2(value, "bodyDigest", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
      deviceAuthenticationLimitsV2.digestBytes,
    );
    return;
  }
  if (type === "device-session") {
    exactKeysV2(value, [
      "messageType",
      "protocolVersion",
      "authorizationScheme",
      "sessionToken",
      "issuedAt",
      "idleExpiresAt",
      "expiresAt",
    ]);
    if (value.authorizationScheme !== "Bearer") fail("invalid-transport");
    decodeCanonicalBase64urlV1(
      textFieldV2(value, "sessionToken", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
      deviceAuthenticationLimitsV2.credentialBytes,
    );
    for (const key of ["issuedAt", "idleExpiresAt", "expiresAt"]) unixFieldV2(value, key);
    return;
  }
  fail("invalid-transport");
}

function proofKeysV2(expiryKey: string): string[] {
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
    "instanceId",
  ];
}

function enrollmentProofKeysV2(expiryKey: string): string[] {
  return proofKeysV2(expiryKey);
}

function validateEnrollmentProofV2(value: Record<string, unknown>, expiryKey: string): void {
  if (
    value.proofKind !== "enrollment-key-possession" ||
    value.method !== "POST" ||
    value.registeredRoute !== "/agent/v1/enrollment/complete"
  ) {
    fail("invalid-transport");
  }
  validateProofV2(value, expiryKey);
}

function validateProofV2(value: Record<string, unknown>, expiryKey: string): void {
  const proofKind = textFieldV2(
    value,
    "proofKind",
    deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes,
  );
  const issuedAt = unixFieldV2(value, "issuedAt");
  const expiresAt = unixFieldV2(value, expiryKey);
  const envelope: DeviceAuthenticationSignedEnvelopeV2 = {
    protocolVersion: deviceAuthenticationProtocolVersionV2,
    instanceId: textFieldV2(
      value,
      "instanceId",
      deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes,
    ),
    proofKind: proofKind as DeviceAuthenticationProofKindV2,
    challenge: textFieldV2(
      value,
      "challenge",
      deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes,
    ),
    challengeId: textFieldV2(
      value,
      "challengeId",
      deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes,
    ),
    deviceId: textFieldV2(value, "deviceId", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
    keyId: textFieldV2(value, "keyId", deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes),
    method: textFieldV2(value, "method", deviceAuthenticationLimitsV2.methodAsciiBytes),
    registeredRoute: textFieldV2(
      value,
      "registeredRoute",
      deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes,
    ),
    issuedAt,
    expiresAt,
    bodyDigest: textFieldV2(
      value,
      "bodyDigest",
      deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes,
    ),
  };
  buildDeviceAuthenticationSignedBytesV2(envelope);
}

function exactKeysV2(value: Record<string, unknown>, expected: readonly string[]): void {
  const actual = Object.keys(value).sort();
  const sorted = [...expected].sort();
  if (actual.length !== sorted.length || actual.some((key, index) => key !== sorted[index])) {
    fail("invalid-transport");
  }
}

function isRecordV2(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function textFieldV2(value: Record<string, unknown>, key: string, maximumBytes: number): string {
  const field = value[key];
  if (
    typeof field !== "string" ||
    field.length === 0 ||
    !isScalarStringV2(field) ||
    encoder.encode(field).length > maximumBytes ||
    containsControlCharacterV2(field)
  ) {
    fail("invalid-transport");
  }
  return field;
}

function nullableTextFieldV2(
  value: Record<string, unknown>,
  key: string,
  maximumBytes: number,
): void {
  if (value[key] !== null) textFieldV2(value, key, maximumBytes);
}

function uuidFieldV2(value: Record<string, unknown>, key: string): void {
  decodeUUID(textFieldV2(value, key, deviceAuthenticationLimitsV2.registeredRouteUtf8Bytes));
}

function unixFieldV2(value: Record<string, unknown>, key: string): number {
  const field = value[key];
  if (typeof field !== "number") fail("invalid-transport");
  if (
    !Number.isSafeInteger(field) ||
    field < 0 ||
    field > deviceAuthenticationLimitsV2.maximumUnixSeconds
  ) {
    fail("invalid-transport");
  }
  return field;
}

function locatorCodePatternV2(): RegExp {
  return new RegExp(`^[0-9A-HJKMNP-TV-Z]{${deviceAuthenticationLimitsV2.locatorCodeCharacters}}$`);
}

function isScalarStringV2(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      if (index + 1 >= value.length) return false;
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function containsControlCharacterV2(value: string): boolean {
  for (const character of value) {
    const scalar = character.codePointAt(0) ?? 0;
    if (scalar <= 0x1f || (scalar >= 0x7f && scalar <= 0x9f)) return true;
  }
  return false;
}

function isVerificationUriV2(value: string): boolean {
  if (!value.startsWith("https://") || encoder.encode(value).length <= "https://".length)
    return false;
  for (const character of value) {
    const scalar = character.codePointAt(0) ?? 0;
    if (scalar <= 0x20 || (scalar >= 0x7f && scalar <= 0x9f)) return false;
  }
  return true;
}
