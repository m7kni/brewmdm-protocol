import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  encodeCanonicalBase64urlV1,
  validateP1363SignatureV1,
  validateP256PublicKeyV1,
} from "./device-authentication.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { deviceEnrollmentCommitmentLimitsV1 as limits } from "./device-enrollment-commitment-generated.js";
import {
  matchesCommitmentV2Row,
  deviceEnrollmentCommitmentLimitsV2 as v2Limits,
} from "./device-enrollment-commitment-v2-generated.js";

export const deviceEnrollmentCommitmentDomainV1 = "brewmdm.device-enrollment-commitment";
export const deviceEnrollmentCommitmentProofKindV1 = "enrollment-commitment";
export const deviceEnrollmentPlatformPrefixProposalSchemaIdV1 =
  "urn:brewmdm:protocol:device-enrollment-platform-prefix-proposal:v1";

export interface DeviceEnrollmentCommitmentSignedEnvelopeV1 {
  readonly protocolVersion: 1;
  readonly instanceId: string;
  readonly proofKind: "enrollment-commitment";
  readonly challenge: string;
  readonly challengeId: string;
  readonly deviceId: string;
  readonly keyId: string;
  readonly deviceAuthorityVersion: number;
  readonly expectedPolicyKeyEpoch: number | null;
  readonly platform: "macos" | "linux";
  readonly homebrewPrefix: string;
  readonly method: "POST";
  readonly registeredRoute: "/agent/v1/enrollment/complete";
  readonly issuedAt: number;
  readonly expiresAt: number;
  readonly bodyDigest: string;
}

/** A signed custody declaration is not attestation of the custody mechanism. */
export interface DeviceEnrollmentCommitmentSignedEnvelopeV2
  extends Omit<DeviceEnrollmentCommitmentSignedEnvelopeV1, "protocolVersion"> {
  readonly protocolVersion: typeof v2Limits.protocolVersion;
  readonly deviceIdentityCustody: string;
}

export interface DeviceEnrollmentPlatformPrefixProposalV1 {
  readonly platform: "macos" | "linux";
  readonly homebrewPrefix: string;
}

export class DeviceEnrollmentCommitmentProtocolError extends Error {
  constructor() {
    super("invalid-device-enrollment-commitment");
    this.name = "DeviceEnrollmentCommitmentProtocolError";
  }
}

const encoder = new TextEncoder();
const decoder = new TextDecoder("utf-8", { fatal: true });
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
function invalid(): never {
  throw new DeviceEnrollmentCommitmentProtocolError();
}

export function buildDeviceEnrollmentCommitmentSignedBytesV1(
  envelope: DeviceEnrollmentCommitmentSignedEnvelopeV1,
): Uint8Array {
  validateEnvelope(envelope);
  return frame(envelopeFrames(envelope));
}

/** Build only the v2 signing preimage, with custody between platform and prefix. */
export function buildDeviceEnrollmentCommitmentSignedBytesV2(
  envelope: DeviceEnrollmentCommitmentSignedEnvelopeV2,
): Uint8Array {
  validateEnvelopeV2(envelope);
  const frames = envelopeFrames(envelope);
  frames.splice(custodyFrameIndex, 0, encoder.encode(envelope.deviceIdentityCustody));
  return frame(frames);
}

const custodyFrameIndex = 11;

function envelopeFrames(
  envelope: DeviceEnrollmentCommitmentSignedEnvelopeV1 | DeviceEnrollmentCommitmentSignedEnvelopeV2,
): Uint8Array[] {
  return [
    encoder.encode(deviceEnrollmentCommitmentDomainV1),
    Uint8Array.of(envelope.protocolVersion),
    decodeUUID(envelope.instanceId),
    encoder.encode(envelope.proofKind),
    decodeCanonicalBase64urlV1(envelope.challenge, limits.challengeBytes),
    decodeUUID(envelope.challengeId),
    decodeUUID(envelope.deviceId),
    decodeUUID(envelope.keyId),
    uint64(envelope.deviceAuthorityVersion),
    envelope.expectedPolicyKeyEpoch === null
      ? new Uint8Array()
      : uint64(envelope.expectedPolicyKeyEpoch),
    encoder.encode(envelope.platform),
    encoder.encode(envelope.homebrewPrefix),
    encoder.encode(envelope.method),
    encoder.encode(envelope.registeredRoute),
    uint64(envelope.issuedAt),
    uint64(envelope.expiresAt),
    decodeCanonicalBase64urlV1(envelope.bodyDigest, limits.digestBytes),
  ];
}

export function parseDeviceEnrollmentCommitmentSignedBytesV1(
  bytes: Uint8Array,
): DeviceEnrollmentCommitmentSignedEnvelopeV1 {
  const values = parseFrames(bytes);
  if (values.length !== limits.signedFrames) invalid();
  const at = (index: number) => values[index] ?? invalid();
  if (
    ascii(at(0)) !== deviceEnrollmentCommitmentDomainV1 ||
    at(1).length !== 1 ||
    at(1)[0] !== limits.protocolVersion
  )
    invalid();
  const envelope = envelopeFromFrames(values);
  validateEnvelope(envelope);
  return envelope;
}

/** Parse only v2 preimages and reject any byte-level normalisation. */
export function parseDeviceEnrollmentCommitmentSignedBytesV2(
  bytes: Uint8Array,
): DeviceEnrollmentCommitmentSignedEnvelopeV2 {
  const values = parseFrames(bytes, v2Limits.signedFrames);
  if (values.length !== v2Limits.signedFrames) invalid();
  const custody = values.splice(custodyFrameIndex, 1)[0] ?? invalid();
  const envelope = {
    ...envelopeFromFrames(values),
    protocolVersion: v2Limits.protocolVersion,
    deviceIdentityCustody: decoder.decode(custody),
  };
  if (Buffer.compare(bytes, buildDeviceEnrollmentCommitmentSignedBytesV2(envelope)) !== 0)
    invalid();
  return envelope;
}

function envelopeFromFrames(values: Uint8Array[]): DeviceEnrollmentCommitmentSignedEnvelopeV1 {
  const at = (index: number) => values[index] ?? invalid();
  const epochFrame = at(9);
  return {
    protocolVersion: 1,
    instanceId: encodeUUID(at(2)),
    proofKind: ascii(at(3)) as "enrollment-commitment",
    challenge: fixed(at(4), limits.challengeBytes),
    challengeId: encodeUUID(at(5)),
    deviceId: encodeUUID(at(6)),
    keyId: encodeUUID(at(7)),
    deviceAuthorityVersion: readUint64(at(8)),
    expectedPolicyKeyEpoch: epochFrame.length === 0 ? null : readUint64(epochFrame),
    platform: ascii(at(10)) as "macos" | "linux",
    homebrewPrefix: decoder.decode(at(11)),
    method: ascii(at(12)) as "POST",
    registeredRoute: ascii(at(13)) as "/agent/v1/enrollment/complete",
    issuedAt: readUint64(at(14)),
    expiresAt: readUint64(at(15)),
    bodyDigest: fixed(at(16), limits.digestBytes),
  };
}

export function verifyDeviceEnrollmentCommitmentSignatureV1(
  publicKey: string,
  signature: string,
  envelope: DeviceEnrollmentCommitmentSignedEnvelopeV1,
): boolean {
  return verifyFramedSignature(publicKey, signature, () =>
    buildDeviceEnrollmentCommitmentSignedBytesV1(envelope),
  );
}

export function verifyDeviceEnrollmentCommitmentSignatureV2(
  publicKey: string,
  signature: string,
  envelope: DeviceEnrollmentCommitmentSignedEnvelopeV2,
): boolean {
  return verifyFramedSignature(publicKey, signature, () =>
    buildDeviceEnrollmentCommitmentSignedBytesV2(envelope),
  );
}

function verifyFramedSignature(
  publicKey: string,
  signature: string,
  preimage: () => Uint8Array,
): boolean {
  try {
    const point = validateP256PublicKeyV1(publicKey);
    const rawSignature = validateP1363SignatureV1(signature);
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
    return verify("sha256", preimage(), { key, dsaEncoding: "ieee-p1363" }, rawSignature);
  } catch {
    return false;
  }
}

export function decodeDeviceEnrollmentCommitmentChallengeV1(
  bytes: Uint8Array,
): Readonly<Record<string, unknown>> {
  return decodeTransport(bytes, true);
}

export function decodeDeviceEnrollmentCommitmentSubmissionV1(
  bytes: Uint8Array,
): Readonly<Record<string, unknown>> {
  return decodeTransport(bytes, false);
}

export function decodeDeviceEnrollmentCommitmentChallengeV2(
  bytes: Uint8Array,
): Readonly<Record<string, unknown>> {
  return decodeTransport(bytes, true, true);
}

export function decodeDeviceEnrollmentCommitmentSubmissionV2(
  bytes: Uint8Array,
): Readonly<Record<string, unknown>> {
  return decodeTransport(bytes, false, true);
}

export function decodeDeviceEnrollmentPlatformPrefixProposalV1(
  bytes: Uint8Array,
): DeviceEnrollmentPlatformPrefixProposalV1 {
  try {
    const value = decodeStrictProtocolJSONObject(
      bytes,
      limits.ingressBytes,
      limits.nestingDepth,
      limits.aggregateJsonNodes,
    );
    if (!exactKeys(value, ["platform", "homebrewPrefix"])) invalid();
    const platform = text(value, "platform");
    const homebrewPrefix = text(value, "homebrewPrefix");
    validatePlatformPrefix(platform, homebrewPrefix);
    return { platform: platform as "macos" | "linux", homebrewPrefix };
  } catch {
    return invalid();
  }
}

export const deviceEnrollmentReaderPairProposalSchemaIdV1 =
  "urn:brewmdm:protocol:device-enrollment-reader-pair-proposal:v1";

/** The six UUIDs carried by the paired proposal; the encoder supplies its three fixed literals. */
export interface DeviceEnrollmentReaderPairProposalV1 {
  readonly authenticationGeneration: string;
  readonly claimId: string;
  readonly deviceId: string;
  readonly enrolmentId: string;
  readonly instanceId: string;
  readonly keyId: string;
}

const readerPairUUIDKeys = [
  "authenticationGeneration",
  "claimId",
  "deviceId",
  "enrolmentId",
  "instanceId",
  "keyId",
] as const;
const readerPairPlatform = "macos";
const readerPairHomebrewPrefix = "/opt/homebrew";

/** Encode the one byte representation of a paired proposal. */
export function encodePairedProposal(value: DeviceEnrollmentReaderPairProposalV1): Uint8Array {
  const { authenticationGeneration, claimId, deviceId, enrolmentId, instanceId, keyId } = value;
  for (const id of [authenticationGeneration, claimId, deviceId, enrolmentId, instanceId, keyId]) {
    if (
      typeof id !== "string" ||
      id === "00000000-0000-0000-0000-000000000000" ||
      encodeUUID(decodeUUID(id)) !== id
    )
      invalid();
  }
  validatePlatformPrefix(readerPairPlatform, readerPairHomebrewPrefix);
  const raw = encoder.encode(
    JSON.stringify({
      authenticationGeneration,
      claimId,
      deviceId,
      enrolmentId,
      homebrewPrefix: readerPairHomebrewPrefix,
      instanceId,
      keyId,
      platform: readerPairPlatform,
      schemaId: deviceEnrollmentReaderPairProposalSchemaIdV1,
    }),
  );
  if (raw.length > limits.ingressBytes) invalid();
  return raw;
}

/** Accept only exact canonical paired bytes, without falling back to either ordinary revision. */
export function decodePairedProposal(raw: Uint8Array): DeviceEnrollmentReaderPairProposalV1 {
  try {
    const object = decodeStrictProtocolJSONObject(
      raw,
      limits.ingressBytes,
      limits.nestingDepth,
      limits.aggregateJsonNodes,
    );
    if (!exactKeys(object, [...readerPairUUIDKeys, "homebrewPrefix", "platform", "schemaId"]))
      invalid();
    const value = {
      authenticationGeneration: text(object, "authenticationGeneration"),
      claimId: text(object, "claimId"),
      deviceId: text(object, "deviceId"),
      enrolmentId: text(object, "enrolmentId"),
      instanceId: text(object, "instanceId"),
      keyId: text(object, "keyId"),
    };
    if (Buffer.compare(raw, encodePairedProposal(value)) !== 0) invalid();
    return value;
  } catch {
    return invalid();
  }
}

/** Validate the proposal and hash the original bytes. */
export function pairedProposalDigest(raw: Uint8Array): string {
  decodePairedProposal(raw);
  return hashPairedProposal(raw);
}

function hashPairedProposal(raw: Uint8Array): string {
  return encodeCanonicalBase64urlV1(createHash("sha256").update(raw).digest());
}

/**
 * Compare the proposal with independently held UUIDs and the v1 signed envelope.
 * Call only in an explicitly paired context. This does not check a signature,
 * a live challenge, staging, installation or authority.
 */
export function matchPairedCommitment(
  raw: Uint8Array,
  envelope: DeviceEnrollmentCommitmentSignedEnvelopeV1,
  expected: DeviceEnrollmentReaderPairProposalV1,
): void {
  try {
    const value = decodePairedProposal(raw);
    if (
      readerPairUUIDKeys.some((key) => value[key] !== expected[key]) ||
      envelope.expectedPolicyKeyEpoch === null ||
      envelope.instanceId !== value.instanceId ||
      envelope.deviceId !== value.deviceId ||
      envelope.keyId !== value.keyId ||
      envelope.platform !== readerPairPlatform ||
      envelope.homebrewPrefix !== readerPairHomebrewPrefix ||
      envelope.bodyDigest !== hashPairedProposal(raw)
    )
      invalid();
    validateEnvelope(envelope);
  } catch {
    invalid();
  }
}

function decodeTransport(
  bytes: Uint8Array,
  challenge: boolean,
  v2 = false,
): Record<string, unknown> {
  try {
    const value = decodeStrictProtocolJSONObject(
      bytes,
      limits.ingressBytes,
      limits.nestingDepth,
      limits.aggregateJsonNodes,
      new Set(),
      v2,
    );
    const expected = challenge
      ? [
          "messageType",
          "protocolVersion",
          "instanceId",
          "proofKind",
          "challenge",
          "challengeId",
          "deviceId",
          "keyId",
          "deviceAuthorityVersion",
          "expectedPolicyKeyEpoch",
          "platform",
          "homebrewPrefix",
          "method",
          "registeredRoute",
          "issuedAt",
          "expiresAt",
          "bodyDigest",
        ]
      : [
          "messageType",
          "protocolVersion",
          "challenge",
          "challengeId",
          "deviceId",
          "keyId",
          "deviceAuthorityVersion",
          "expectedPolicyKeyEpoch",
          "platform",
          "homebrewPrefix",
          "bodyDigest",
          "signature",
        ];
    if (v2) expected.push("deviceIdentityCustody");
    if (
      !exactKeys(value, expected) ||
      value.protocolVersion !== (v2 ? v2Limits : limits).protocolVersion
    )
      invalid();
    if (challenge) {
      const envelope = envelopeFromObject(value, v2);
      if (v2)
        validateEnvelopeV2({
          ...envelope,
          protocolVersion: v2Limits.protocolVersion,
          deviceIdentityCustody: text(value, "deviceIdentityCustody"),
        });
      else buildDeviceEnrollmentCommitmentSignedBytesV1(envelope);
      if (value.messageType !== "enrollment-commitment-challenge") invalid();
    } else {
      if (value.messageType !== "enrollment-commitment-submission") invalid();
      for (const key of ["challengeId", "deviceId", "keyId"]) decodeUUID(text(value, key));
      decodeCanonicalBase64urlV1(text(value, "challenge"), limits.challengeBytes);
      decodeCanonicalBase64urlV1(text(value, "bodyDigest"), limits.digestBytes);
      validatePositive(value.deviceAuthorityVersion);
      validateNullablePositive(value.expectedPolicyKeyEpoch);
      if (v2)
        validateTripleV2(
          text(value, "platform"),
          text(value, "deviceIdentityCustody"),
          text(value, "homebrewPrefix"),
        );
      else validatePlatformPrefix(text(value, "platform"), text(value, "homebrewPrefix"));
      validateP1363SignatureV1(text(value, "signature"));
    }
    return value;
  } catch {
    return invalid();
  }
}

function envelopeFromObject(
  value: Record<string, unknown>,
  v2: boolean,
): DeviceEnrollmentCommitmentSignedEnvelopeV1 {
  return {
    protocolVersion: 1,
    instanceId: text(value, "instanceId"),
    proofKind: text(value, "proofKind") as "enrollment-commitment",
    challenge: text(value, "challenge"),
    challengeId: text(value, "challengeId"),
    deviceId: text(value, "deviceId"),
    keyId: text(value, "keyId"),
    deviceAuthorityVersion: number(value, "deviceAuthorityVersion"),
    expectedPolicyKeyEpoch: nullableNumber(value, "expectedPolicyKeyEpoch"),
    platform: text(value, "platform") as "macos" | "linux",
    homebrewPrefix: text(value, "homebrewPrefix"),
    method: text(value, "method") as "POST",
    registeredRoute: text(value, "registeredRoute") as "/agent/v1/enrollment/complete",
    issuedAt: v2 ? unixSeconds(value.issuedAt) : number(value, "issuedAt"),
    expiresAt: v2 ? unixSeconds(value.expiresAt) : number(value, "expiresAt"),
    bodyDigest: text(value, "bodyDigest"),
  };
}

function validateEnvelope(value: DeviceEnrollmentCommitmentSignedEnvelopeV1): void {
  if (value.protocolVersion !== limits.protocolVersion) invalid();
  validatePlatformPrefix(value.platform, value.homebrewPrefix);
  validateCommonFields(value);
}

function validateEnvelopeV2(value: DeviceEnrollmentCommitmentSignedEnvelopeV2): void {
  if (value.protocolVersion !== v2Limits.protocolVersion) invalid();
  validateTripleV2(value.platform, value.deviceIdentityCustody, value.homebrewPrefix);
  validateCommonFields(value);
}

function validateTripleV2(platform: string, custody: string, prefix: string): void {
  if (
    encoder.encode(custody).length > v2Limits.deviceIdentityCustodyUtf8Bytes ||
    encoder.encode(prefix).length > limits.homebrewPrefixUtf8Bytes ||
    !matchesCommitmentV2Row(platform, custody, prefix)
  )
    invalid();
}

function validateCommonFields(
  value: Omit<DeviceEnrollmentCommitmentSignedEnvelopeV1, "protocolVersion">,
): void {
  if (
    value.proofKind !== deviceEnrollmentCommitmentProofKindV1 ||
    value.method !== "POST" ||
    value.registeredRoute !== "/agent/v1/enrollment/complete"
  )
    invalid();
  decodeUUID(value.instanceId);
  decodeUUID(value.challengeId);
  decodeUUID(value.deviceId);
  decodeUUID(value.keyId);
  decodeCanonicalBase64urlV1(value.challenge, limits.challengeBytes);
  decodeCanonicalBase64urlV1(value.bodyDigest, limits.digestBytes);
  validatePositive(value.deviceAuthorityVersion);
  validateNullablePositive(value.expectedPolicyKeyEpoch);
  if (
    !validUnixSeconds(value.issuedAt) ||
    !validUnixSeconds(value.expiresAt) ||
    value.expiresAt <= value.issuedAt ||
    encoder.encode(value.method).length > limits.methodAsciiBytes ||
    encoder.encode(value.registeredRoute).length > limits.registeredRouteUtf8Bytes
  )
    invalid();
}

function validatePlatformPrefix(platform: string, prefix: string): void {
  if (
    (platform !== "macos" && platform !== "linux") ||
    encoder.encode(prefix).length > limits.homebrewPrefixUtf8Bytes ||
    prefix.length < 2 ||
    !prefix.startsWith("/") ||
    prefix.endsWith("/") ||
    prefix.includes("//")
  )
    invalid();
  if (
    (platform === "macos" && prefix !== "/opt/homebrew") ||
    (platform === "linux" && prefix === "/opt/homebrew")
  )
    invalid();
  const components = prefix.slice(1).split("/");
  if (
    components.some(
      (component) =>
        component.length === 0 ||
        component === "." ||
        component === ".." ||
        [...component].some((character) => {
          const code = character.codePointAt(0) ?? 0;
          return code === 0 || code < 0x20 || (code >= 0x7f && code <= 0x9f);
        }),
    )
  )
    invalid();
}

function validPositiveInteger(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= limits.minimumPositiveInteger &&
    value <= limits.maximumSafeInteger
  );
}
function validUnixSeconds(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= limits.minimumUnixSeconds &&
    value <= limits.maximumUnixSeconds
  );
}
function unixSeconds(value: unknown): number {
  if (!validUnixSeconds(value)) invalid();
  return value;
}
function validatePositive(value: unknown): void {
  if (!validPositiveInteger(value)) invalid();
}
function validateNullablePositive(value: unknown): void {
  if (value !== null) validatePositive(value);
}
function text(value: Record<string, unknown>, key: string): string {
  const result = value[key];
  if (typeof result !== "string") invalid();
  return result;
}
function number(value: Record<string, unknown>, key: string): number {
  const result = value[key];
  validatePositive(result);
  return result as number;
}
function nullableNumber(value: Record<string, unknown>, key: string): number | null {
  const result = value[key];
  validateNullablePositive(result);
  return result as number | null;
}
function exactKeys(value: Record<string, unknown>, keys: string[]): boolean {
  const actual = Object.keys(value).sort();
  return (
    actual.length === keys.length &&
    keys
      .slice()
      .sort()
      .every((key, index) => key === actual[index])
  );
}
function decodeUUID(value: string): Uint8Array {
  if (!uuidPattern.test(value)) invalid();
  const bytes = Buffer.from(value.replaceAll("-", ""), "hex");
  if (bytes.length !== limits.uuidBytes) invalid();
  return bytes;
}
function encodeUUID(value: Uint8Array): string {
  if (value.length !== limits.uuidBytes) invalid();
  const hex = Buffer.from(value).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}
function uint64(value: number): Uint8Array {
  const output = new Uint8Array(limits.unsignedIntegerFrameBytes);
  let remaining = BigInt(value);
  for (let i = output.length - 1; i >= 0; i--) {
    output[i] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  if (remaining !== 0n) invalid();
  return output;
}
function readUint64(value: Uint8Array): number {
  if (value.length !== limits.unsignedIntegerFrameBytes) invalid();
  let result = 0n;
  for (const byte of value) result = (result << 8n) | BigInt(byte);
  if (result > BigInt(limits.maximumSafeInteger)) invalid();
  return Number(result);
}
function fixed(value: Uint8Array, length: number): string {
  if (value.length !== length) invalid();
  return encodeCanonicalBase64urlV1(value);
}
function ascii(value: Uint8Array): string {
  const result = decoder.decode(value);
  if ([...result].some((character) => character.charCodeAt(0) > 0x7f)) invalid();
  return result;
}
function frame(values: readonly Uint8Array[]): Uint8Array {
  const output = new Uint8Array(
    values.reduce((sum, value) => sum + limits.frameLengthBytes + value.length, 0),
  );
  let offset = 0;
  for (const value of values) {
    let length = value.length;
    for (let index = limits.frameLengthBytes - 1; index >= 0; index--) {
      output[offset + index] = length & 0xff;
      length >>>= 8;
    }
    if (length !== 0) invalid();
    output.set(value, offset + limits.frameLengthBytes);
    offset += limits.frameLengthBytes + value.length;
  }
  return output;
}
function parseFrames(bytes: Uint8Array, maximumCount: number = limits.signedFrames): Uint8Array[] {
  const result: Uint8Array[] = [];
  let offset = 0;
  while (offset < bytes.length) {
    if (result.length === maximumCount || offset + limits.frameLengthBytes > bytes.length)
      invalid();
    let length = 0;
    for (let index = 0; index < limits.frameLengthBytes; index++)
      length = length * 256 + (bytes[offset + index] ?? 0);
    offset += limits.frameLengthBytes;
    if (offset + length > bytes.length) invalid();
    result.push(bytes.slice(offset, offset + length));
    offset += length;
  }
  return result;
}

export {
  deviceEnrollmentCommitmentLimitsV1,
  deviceEnrollmentCommitmentSchemaIdV1,
} from "./device-enrollment-commitment-generated.js";
export {
  deviceEnrollmentCommitmentLimitsV2,
  deviceEnrollmentCommitmentSchemaIdV2,
} from "./device-enrollment-commitment-v2-generated.js";
