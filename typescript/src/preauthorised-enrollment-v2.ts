import { createHash, createPublicKey, verify } from "node:crypto";
import { decodeCanonicalBase64urlV1, encodeCanonicalBase64urlV1 } from "./device-authentication.js";
import {
  deviceAuthenticationLimitsV2,
  endpointUpdateVariantsV1,
} from "./device-authentication-v2-generated.js";
import {
  decodeStrictProtocolJSONObject,
  DeviceAuthenticationV2ProtocolError,
  validateP1363SignatureV2,
} from "./device-authentication-v2.js";

const e = new TextEncoder();
const d = new TextDecoder("utf-8", { fatal: true });
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const maxEpoch = Number(deviceAuthenticationLimitsV2.maximumSafeInteger);
export const preauthorisedPrepareRouteV2 = "/agent/v1/enrollment/preauthorized/prepare";
export const preauthorisedReconcileRouteV2 = "/agent/v1/enrollment/preauthorized/reconcile";
const prepareDomain = "brewmdm.pre-authorisation-prepare.v1";
const reconcileDomain = "brewmdm.pre-authorisation-reconciliation-request.v1";
const responseDomain = "brewmdm.pre-authorisation-response.v1";
const completionRoute = "/agent/v1/enrollment/complete";
export type PreauthorisedRequestModeV2 = "first" | "recover" | "reconcile";
export type PreauthorisedDispositionV2 =
  "replayable" | "terminal-consumed" | "revoked" | "terminal-without-binding";
export type PreauthorisedRequestV2 = Readonly<Record<string, unknown>>;
export type PreauthorisedResponseV2 = Readonly<Record<string, unknown>>;
const dispositions = ["replayable", "terminal-consumed", "revoked", "terminal-without-binding"];
const prepareOutcomes = ["binding-committed", "terminal-without-binding"];
const continuationPhases = {
  "bound-active": ["phase"],
  "reserved-live": ["phase", "claimCreated"],
  "approved-awaiting-completion-challenge": [
    "phase",
    "claimId",
    "authorizationUseId",
    "deviceId",
    "keyId",
    "claimSecret",
  ],
  "approved-completion-challenge-live": [
    "phase",
    "claimId",
    "authorizationUseId",
    "deviceId",
    "keyId",
    "claimSecret",
    "completionChallenge",
  ],
} as const;
const claimCreatedKeys = [
  "messageType",
  "protocolVersion",
  "instanceId",
  "claimId",
  "authorizationUseId",
  "claimSecret",
  "expiresAt",
  "proofKind",
  "challenge",
  "challengeId",
  "deviceId",
  "keyId",
  "method",
  "registeredRoute",
  "issuedAt",
  "challengeExpiresAt",
  "bodyDigest",
];
const completionChallengeKeys = [
  "messageType",
  "protocolVersion",
  "instanceId",
  "claimId",
  "proofKind",
  "challenge",
  "challengeId",
  "deviceId",
  "keyId",
  "method",
  "registeredRoute",
  "issuedAt",
  "challengeExpiresAt",
  "bodyDigest",
];
const coordinateKeys = [
  "messageType",
  "protocolVersion",
  "serializerVersion",
  "instanceId",
  "authorizationId",
  "keyFingerprint",
  "prepareAttemptNonce",
  "requestNonce",
  "endpointUpdateVariant",
  "proposedDeviceName",
  "publicKey",
];
const requestKeys = [...coordinateKeys, "trustedResponseSigningEpochs", "signature"];
const responseKeys = [...coordinateKeys, "requestMode", "disposition", "signingKeyEpoch"];

/**
 * Strictly decodes either a pre-authorised enrollment message or approval provenance.
 * Both branches share the enrollment ingress limits and duplicate-key preflight.
 */
export function decodePreauthorisedEnrollmentTransportV2(
  bytes: Uint8Array,
): Record<string, unknown> {
  const value = decodeStrictProtocolJSONObject(
    bytes,
    deviceAuthenticationLimitsV2.enrollmentIngressBytes,
    deviceAuthenticationLimitsV2.nestingDepth,
    deviceAuthenticationLimitsV2.aggregateJsonNodes,
    new Set(),
    true,
  );
  if (Object.hasOwn(value, "messageType")) {
    validatePreauthorisedEnrollmentTransportV2(value);
  } else {
    validateDeviceEnrollmentApprovalProvenanceV1(value);
  }
  return value;
}

/** Closes both device-enrollment approval provenance v1 branches. */
export function validateDeviceEnrollmentApprovalProvenanceV1(value: Record<string, unknown>): void {
  if (value.protocolVersion !== 1) bad();
  if (value.approvalSource === "interactive") {
    exact(value, ["protocolVersion", "approvalSource", "approvingOwnerUserId"]);
    id(value.approvingOwnerUserId);
    return;
  }
  if (value.approvalSource === "pre-authorised") {
    exact(value, ["protocolVersion", "approvalSource", "authorizationUseId"]);
    id(value.authorizationUseId);
    return;
  }
  bad();
}

/** Every refusal is opaque: the caller never learns which member or frame failed. */
function bad(): never {
  throw new DeviceAuthenticationV2ProtocolError("invalid-transport");
}
function text(x: unknown): string {
  if (typeof x !== "string" || x.length === 0 || !x.isWellFormed()) bad();
  return x;
}
function id(x: unknown): string {
  const s = text(x);
  if (!uuid.test(s)) bad();
  return s;
}
function raw(x: unknown, n: number): Uint8Array {
  const s = text(x);
  let b: Uint8Array;
  try {
    b = decodeCanonicalBase64urlV1(s, n);
  } catch {
    bad();
  }
  if (b.length !== n || encodeCanonicalBase64urlV1(b) !== s) bad();
  return b;
}
/** The epoch range is 1 through maximumSafeInteger and is never the Unix-seconds range. */
function u(x: unknown): number {
  if (typeof x !== "number" || !Number.isSafeInteger(x) || x < 1 || x > maxEpoch) bad();
  return x;
}
function unix(x: unknown): number {
  if (
    typeof x !== "number" ||
    !Number.isSafeInteger(x) ||
    x < 0 ||
    x > deviceAuthenticationLimitsV2.maximumUnixSeconds
  ) {
    bad();
  }
  return x;
}
function record(x: unknown): Record<string, unknown> {
  if (typeof x !== "object" || x === null || Array.isArray(x)) bad();
  return x as Record<string, unknown>;
}
/** Exact-key closure: an unknown member and a missing member are refused alike. */
function exact(value: Record<string, unknown>, keys: readonly string[]): void {
  if (Object.keys(value).length !== keys.length) bad();
  for (const key of keys) if (!Object.hasOwn(value, key)) bad();
}
function variant(x: unknown): string {
  const s = text(x);
  if (!(endpointUpdateVariantsV1 as readonly string[]).includes(s)) bad();
  return s;
}
function control(s: string): boolean {
  for (const character of s) {
    const scalar = character.codePointAt(0) ?? 0;
    if (scalar <= 0x1f || (scalar >= 0x7f && scalar <= 0x9f)) return true;
  }
  return false;
}
/** `proposedDeviceName` is bounded by the shared `deviceName` limit; empty is refused too. */
function deviceName(x: unknown): string {
  return boundedText(x, deviceAuthenticationLimitsV2.deviceNameUtf8Bytes);
}
function boundedText(x: unknown, maximumUtf8Bytes: number): string {
  const s = text(x);
  if (control(s) || e.encode(s).length > maximumUtf8Bytes) bad();
  return s;
}
/** A validated uncompressed P-256 point, not merely 65 canonical bytes. */
function point(x: unknown): Uint8Array {
  const b = raw(x, deviceAuthenticationLimitsV2.publicKeyBytes);
  const half = (b.length - 1) / 2;
  if (b[0] !== 4) bad();
  try {
    createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: encodeCanonicalBase64urlV1(b.subarray(1, 1 + half)),
        y: encodeCanonicalBase64urlV1(b.subarray(1 + half)),
      },
      format: "jwk",
    });
  } catch {
    bad();
  }
  return b;
}
/** `keyFingerprint` equals SHA-256 of the decoded public key the same message carries. */
function fingerprint(x: unknown, key: Uint8Array): Uint8Array {
  const given = raw(x, deviceAuthenticationLimitsV2.digestBytes);
  const want = createHash("sha256").update(key).digest();
  if (given.length !== want.length) bad();
  let difference = 0;
  for (let index = 0; index < want.length; index += 1) difference |= given[index]! ^ want[index]!;
  if (difference !== 0) bad();
  return given;
}
function canonical(x: unknown): string {
  if (x === null || typeof x !== "object") return JSON.stringify(x);
  if (Array.isArray(x)) return `[${x.map(canonical).join(",")}]`;
  const o = x as Record<string, unknown>;
  return `{${Object.keys(o)
    .sort()
    .map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`)
    .join(",")}}`;
}
export function canonicalTrustedResponseSigningEpochsV2(x: unknown): Uint8Array {
  if (!Array.isArray(x) || x.length === 0) bad();
  let p = Infinity;
  for (const v of x) {
    const n = u(v);
    if (n >= p) bad();
    p = n;
  }
  return e.encode(canonical(x));
}
/** RFC 8785 bytes in, the same bytes back out, or the frame is refused. */
function canonicalJson(frame: Uint8Array): unknown {
  const source = utf8(frame);
  let value: unknown;
  try {
    value = JSON.parse(source) as unknown;
  } catch {
    bad();
  }
  if (canonical(value) !== source) bad();
  return value;
}
function framed(values: readonly Uint8Array[]): Uint8Array {
  let n = 0;
  for (const v of values) {
    if (v.length > 65535) bad();
    n += 2 + v.length;
  }
  const out = new Uint8Array(n);
  let p = 0;
  for (const v of values) {
    out[p++] = v.length >>> 8;
    out[p++] = v.length & 255;
    out.set(v, p);
    p += v.length;
  }
  return out;
}
function frames(input: Uint8Array, count: number): Uint8Array[] {
  const a: Uint8Array[] = [];
  let p = 0;
  while (p < input.length) {
    if (p + 2 > input.length) bad();
    const n = (input[p]! << 8) | input[p + 1]!;
    p += 2;
    if (p + n > input.length) bad();
    a.push(input.slice(p, p + n));
    p += n;
  }
  if (a.length !== count) bad();
  return a;
}
function at(a: readonly Uint8Array[], i: number): Uint8Array {
  const v = a[i];
  if (!v) bad();
  return v;
}
function utf8(x: Uint8Array): string {
  try {
    return d.decode(x);
  } catch {
    bad();
  }
}
function ascii(x: Uint8Array): string {
  const s = utf8(x);
  if (!/^[\x20-\x7e]*$/.test(s)) bad();
  return s;
}
/** Frames 1 and 2 are exactly one byte wide; a padded frame is a different message. */
function octet(x: Uint8Array, expected: number): void {
  if (x.length !== 1 || x[0] !== expected) bad();
}
function same(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let index = 0; index < a.length; index += 1) if (a[index] !== b[index]) return false;
  return true;
}
function uuidBytes(x: unknown): Uint8Array {
  const s = id(x);
  return Uint8Array.from(Buffer.from(s.replaceAll("-", ""), "hex"));
}
function uuidText(x: Uint8Array): string {
  if (x.length !== deviceAuthenticationLimitsV2.uuidBytes) bad();
  const h = Buffer.from(x).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
function fixedText(x: Uint8Array, n: number): string {
  if (x.length !== n) bad();
  return encodeCanonicalBase64urlV1(x);
}
function signature(x: unknown): Uint8Array {
  const s = text(x);
  try {
    return validateP1363SignatureV2(s);
  } catch {
    bad();
  }
}

function validateClaimCreatedV2(x: unknown): void {
  const v = record(x);
  exact(v, claimCreatedKeys);
  if (
    v.messageType !== "preauthorized-claim-created" ||
    v.protocolVersion !== deviceAuthenticationLimitsV2.protocolVersion ||
    v.proofKind !== "enrollment-key-possession" ||
    v.method !== "POST" ||
    v.registeredRoute !== completionRoute
  ) {
    bad();
  }
  for (const key of [
    "instanceId",
    "claimId",
    "authorizationUseId",
    "challengeId",
    "deviceId",
    "keyId",
  ]) {
    id(v[key]);
  }
  for (const key of ["claimSecret", "challenge", "bodyDigest"]) {
    raw(v[key], deviceAuthenticationLimitsV2.credentialBytes);
  }
  for (const key of ["expiresAt", "issuedAt", "challengeExpiresAt"]) unix(v[key]);
}

function validateCompletionChallengeV2(x: unknown): void {
  const v = record(x);
  exact(v, completionChallengeKeys);
  if (
    v.messageType !== "claim-consumption-challenge" ||
    v.protocolVersion !== deviceAuthenticationLimitsV2.protocolVersion ||
    v.proofKind !== "enrollment-key-possession" ||
    v.method !== "POST" ||
    v.registeredRoute !== completionRoute
  ) {
    bad();
  }
  for (const key of ["instanceId", "claimId", "challengeId", "deviceId", "keyId"]) id(v[key]);
  for (const key of ["challenge", "bodyDigest"]) {
    raw(v[key], deviceAuthenticationLimitsV2.credentialBytes);
  }
  for (const key of ["issuedAt", "challengeExpiresAt"]) unix(v[key]);
}

/** The replay continuation is closed on every phase, so `{}` is never a continuation. */
function validateContinuationV2(x: unknown): void {
  const v = record(x);
  const phase = v.phase;
  if (typeof phase !== "string" || !Object.hasOwn(continuationPhases, phase)) bad();
  exact(v, continuationPhases[phase as keyof typeof continuationPhases]);
  if (phase === "bound-active") return;
  if (phase === "reserved-live") {
    validateClaimCreatedV2(v.claimCreated);
    return;
  }
  for (const key of ["claimId", "authorizationUseId", "deviceId", "keyId"]) id(v[key]);
  raw(v.claimSecret, deviceAuthenticationLimitsV2.credentialBytes);
  if (phase === "approved-completion-challenge-live") {
    validateCompletionChallengeV2(v.completionChallenge);
  }
}

function validateRepairV2(x: unknown): void {
  const v = record(x);
  exact(v, ["repairLinkId", "successorAuthorizationId"]);
  id(v.repairLinkId);
  id(v.successorAuthorizationId);
}

function requestValues(v: PreauthorisedRequestV2): Uint8Array[] {
  const reconcile = v.messageType === "preauthorized-reconciliation-request";
  if (!reconcile && v.messageType !== "preauthorized-prepare-initiation") bad();
  if (reconcile && v.prepareMode !== undefined) bad();
  const mode = reconcile ? "reconcile" : text(v.prepareMode);
  if (
    (!reconcile && mode !== "first" && mode !== "recover") ||
    v.protocolVersion !== deviceAuthenticationLimitsV2.protocolVersion ||
    v.serializerVersion !== 1
  ) {
    bad();
  }
  const route = reconcile ? preauthorisedReconcileRouteV2 : preauthorisedPrepareRouteV2;
  if (mode !== "first" && v.preAuthorization !== undefined) bad();
  const capability =
    mode === "first"
      ? raw(v.preAuthorization, deviceAuthenticationLimitsV2.credentialBytes)
      : new Uint8Array();
  const key = point(v.publicKey);
  return [
    e.encode(reconcile ? reconcileDomain : prepareDomain),
    Uint8Array.of(deviceAuthenticationLimitsV2.protocolVersion),
    Uint8Array.of(1),
    e.encode("POST"),
    e.encode(route),
    e.encode(mode),
    uuidBytes(v.instanceId),
    uuidBytes(v.authorizationId),
    fingerprint(v.keyFingerprint, key),
    raw(v.prepareAttemptNonce, deviceAuthenticationLimitsV2.credentialBytes),
    raw(v.requestNonce, deviceAuthenticationLimitsV2.credentialBytes),
    e.encode(variant(v.endpointUpdateVariant)),
    e.encode(deviceName(v.proposedDeviceName)),
    key,
    canonicalTrustedResponseSigningEpochsV2(v.trustedResponseSigningEpochs),
    capability,
  ];
}

export function buildPreauthorisedRequestSignedBytesV2(v: PreauthorisedRequestV2): Uint8Array {
  signature(v.signature);
  return framed(requestValues(v));
}

export function parsePreauthorisedRequestSignedBytesV2(
  b: Uint8Array,
): Omit<PreauthorisedRequestV2, "signature"> {
  const f = frames(b, 16);
  const domain = ascii(at(f, 0));
  const reconcile = domain === reconcileDomain;
  if (!reconcile && domain !== prepareDomain) bad();
  octet(at(f, 1), deviceAuthenticationLimitsV2.protocolVersion);
  octet(at(f, 2), 1);
  const mode = ascii(at(f, 5));
  if (
    (reconcile && mode !== "reconcile") ||
    ascii(at(f, 3)) !== "POST" ||
    ascii(at(f, 4)) !== (reconcile ? preauthorisedReconcileRouteV2 : preauthorisedPrepareRouteV2) ||
    (mode !== "first" && at(f, 15).length !== 0)
  ) {
    bad();
  }
  const epochs = canonicalJson(at(f, 14));
  canonicalTrustedResponseSigningEpochsV2(epochs);
  const v = {
    messageType: reconcile
      ? "preauthorized-reconciliation-request"
      : "preauthorized-prepare-initiation",
    protocolVersion: deviceAuthenticationLimitsV2.protocolVersion,
    serializerVersion: 1,
    ...(reconcile ? {} : { prepareMode: mode }),
    instanceId: uuidText(at(f, 6)),
    authorizationId: uuidText(at(f, 7)),
    keyFingerprint: fixedText(at(f, 8), deviceAuthenticationLimitsV2.digestBytes),
    prepareAttemptNonce: fixedText(at(f, 9), deviceAuthenticationLimitsV2.credentialBytes),
    requestNonce: fixedText(at(f, 10), deviceAuthenticationLimitsV2.credentialBytes),
    endpointUpdateVariant: ascii(at(f, 11)),
    proposedDeviceName: utf8(at(f, 12)),
    publicKey: fixedText(at(f, 13), deviceAuthenticationLimitsV2.publicKeyBytes),
    trustedResponseSigningEpochs: epochs,
    ...(mode === "first"
      ? { preAuthorization: fixedText(at(f, 15), deviceAuthenticationLimitsV2.credentialBytes) }
      : {}),
  };
  if (!same(framed(requestValues(v)), b)) bad();
  return v;
}

function readEpoch(f: Uint8Array): number {
  if (f.length !== deviceAuthenticationLimitsV2.unsignedIntegerFrameBytes) bad();
  let n = 0;
  for (const q of f) n = n * 256 + q;
  return u(n);
}

function epoch(n: number): Uint8Array {
  u(n);
  const b = new Uint8Array(deviceAuthenticationLimitsV2.unsignedIntegerFrameBytes);
  for (let i = b.length - 1; i >= 0; i--) {
    b[i] = n & 255;
    n = Math.floor(n / 256);
  }
  return b;
}

function responseValues(v: PreauthorisedResponseV2): Uint8Array[] {
  const reconcile = v.messageType === "preauthorized-reconciliation-disposition";
  if (!reconcile && v.messageType !== "preauthorized-prepare-created") bad();
  const mode = text(v.requestMode);
  if (
    reconcile !== (mode === "reconcile") ||
    (!reconcile && mode !== "first" && mode !== "recover") ||
    v.protocolVersion !== deviceAuthenticationLimitsV2.protocolVersion ||
    v.serializerVersion !== 1
  ) {
    bad();
  }
  const route = reconcile ? preauthorisedReconcileRouteV2 : preauthorisedPrepareRouteV2;
  const disposition = text(v.disposition) as PreauthorisedDispositionV2;
  if (!dispositions.includes(disposition)) bad();
  if (reconcile && v.prepareOutcome !== undefined) bad();
  const outcome = reconcile ? "" : text(v.prepareOutcome);
  if (!reconcile && !prepareOutcomes.includes(outcome)) bad();
  if ((disposition === "replayable") !== (v.continuation !== undefined)) bad();
  if (v.continuation !== undefined) validateContinuationV2(v.continuation);
  if (v.repair !== undefined) {
    if (!reconcile || disposition !== "terminal-consumed") bad();
    validateRepairV2(v.repair);
  }
  const key = point(v.publicKey);
  return [
    e.encode(responseDomain),
    Uint8Array.of(deviceAuthenticationLimitsV2.protocolVersion),
    Uint8Array.of(1),
    e.encode(route),
    e.encode(mode),
    uuidBytes(v.instanceId),
    uuidBytes(v.authorizationId),
    fingerprint(v.keyFingerprint, key),
    raw(v.prepareAttemptNonce, deviceAuthenticationLimitsV2.credentialBytes),
    raw(v.requestNonce, deviceAuthenticationLimitsV2.credentialBytes),
    e.encode(variant(v.endpointUpdateVariant)),
    e.encode(deviceName(v.proposedDeviceName)),
    key,
    e.encode(text(v.messageType)),
    e.encode(outcome),
    e.encode(disposition),
    epoch(u(v.signingKeyEpoch)),
    e.encode(v.continuation === undefined ? "" : canonical(v.continuation)),
    e.encode(v.repair === undefined ? "" : canonical(v.repair)),
  ];
}

export function buildPreauthorisedResponseSignedBytesV2(v: PreauthorisedResponseV2): Uint8Array {
  signature(v.serverSignature);
  return framed(responseValues(v));
}

export function parsePreauthorisedResponseSignedBytesV2(
  b: Uint8Array,
): Omit<PreauthorisedResponseV2, "serverSignature"> {
  const f = frames(b, 19);
  if (ascii(at(f, 0)) !== responseDomain) bad();
  octet(at(f, 1), deviceAuthenticationLimitsV2.protocolVersion);
  octet(at(f, 2), 1);
  const mode = ascii(at(f, 4));
  const reconcile = mode === "reconcile";
  const type = ascii(at(f, 13));
  if (
    ascii(at(f, 3)) !== (reconcile ? preauthorisedReconcileRouteV2 : preauthorisedPrepareRouteV2) ||
    reconcile !== (type === "preauthorized-reconciliation-disposition")
  ) {
    bad();
  }
  const continuation = at(f, 17).length === 0 ? undefined : canonicalJson(at(f, 17));
  const repair = at(f, 18).length === 0 ? undefined : canonicalJson(at(f, 18));
  const v = {
    messageType: type,
    protocolVersion: deviceAuthenticationLimitsV2.protocolVersion,
    serializerVersion: 1,
    instanceId: uuidText(at(f, 5)),
    authorizationId: uuidText(at(f, 6)),
    keyFingerprint: fixedText(at(f, 7), deviceAuthenticationLimitsV2.digestBytes),
    prepareAttemptNonce: fixedText(at(f, 8), deviceAuthenticationLimitsV2.credentialBytes),
    requestNonce: fixedText(at(f, 9), deviceAuthenticationLimitsV2.credentialBytes),
    endpointUpdateVariant: ascii(at(f, 10)),
    proposedDeviceName: utf8(at(f, 11)),
    publicKey: fixedText(at(f, 12), deviceAuthenticationLimitsV2.publicKeyBytes),
    requestMode: mode,
    ...(reconcile ? {} : { prepareOutcome: ascii(at(f, 14)) }),
    disposition: ascii(at(f, 15)),
    signingKeyEpoch: readEpoch(at(f, 16)),
    ...(continuation === undefined ? {} : { continuation }),
    ...(repair === undefined ? {} : { repair }),
  };
  if (!same(framed(responseValues(v)), b)) bad();
  return v;
}

export function verifyPreauthorisedRequestV2(request: PreauthorisedRequestV2): boolean {
  try {
    const p = point(request.publicKey);
    const sig = signature(request.signature);
    const key = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: encodeCanonicalBase64urlV1(p.slice(1, 33)),
        y: encodeCanonicalBase64urlV1(p.slice(33)),
      },
      format: "jwk",
    });
    return verify(
      "sha256",
      buildPreauthorisedRequestSignedBytesV2(request),
      { key, dsaEncoding: "ieee-p1363" },
      sig,
    );
  } catch {
    return false;
  }
}

export function verifyPreauthorisedResponseV2(
  publicKey: string,
  response: PreauthorisedResponseV2,
): boolean {
  try {
    const p = point(publicKey);
    const sig = signature(response.serverSignature);
    const key = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: encodeCanonicalBase64urlV1(p.slice(1, 33)),
        y: encodeCanonicalBase64urlV1(p.slice(33)),
      },
      format: "jwk",
    });
    return verify(
      "sha256",
      buildPreauthorisedResponseSignedBytesV2(response),
      { key, dsaEncoding: "ieee-p1363" },
      sig,
    );
  } catch {
    return false;
  }
}

export function validatePreauthorisedEnrollmentTransportV2(value: Record<string, unknown>): void {
  const type = text(value.messageType);
  if (type === "preauthorized-claim-initiation") {
    const keys = [
      "messageType",
      "protocolVersion",
      "endpointUpdateVariant",
      "proposedDeviceName",
      "publicKey",
      "preAuthorization",
    ];
    // The presenter pair is optional as a whole: one member without the other is refused.
    if (Object.hasOwn(value, "serialNumber") || Object.hasOwn(value, "hardwareUuid")) {
      exact(value, [...keys, "serialNumber", "hardwareUuid"]);
      boundedText(
        value.serialNumber,
        deviceAuthenticationLimitsV2.enrollmentPresenterSerialNumberUtf8Bytes,
      );
      id(value.hardwareUuid);
    } else {
      exact(value, keys);
    }
    if (value.protocolVersion !== deviceAuthenticationLimitsV2.protocolVersion) bad();
    variant(value.endpointUpdateVariant);
    deviceName(value.proposedDeviceName);
    point(value.publicKey);
    raw(value.preAuthorization, deviceAuthenticationLimitsV2.credentialBytes);
    return;
  }
  if (type === "preauthorized-claim-created") {
    validateClaimCreatedV2(value);
    return;
  }
  if (type === "preauthorized-claim-refused") {
    exact(value, ["messageType", "protocolVersion", "reason"]);
    if (
      value.protocolVersion !== deviceAuthenticationLimitsV2.protocolVersion ||
      value.reason !== "authorization-refused"
    ) {
      bad();
    }
    return;
  }
  if (type === "preauthorized-prepare-initiation") {
    const mode = value.prepareMode;
    if (mode !== "first" && mode !== "recover") bad();
    exact(value, [
      ...requestKeys,
      "prepareMode",
      ...(mode === "first" ? ["preAuthorization"] : []),
    ]);
    buildPreauthorisedRequestSignedBytesV2(value);
    return;
  }
  if (type === "preauthorized-reconciliation-request") {
    exact(value, requestKeys);
    buildPreauthorisedRequestSignedBytesV2(value);
    return;
  }
  if (type === "preauthorized-prepare-created") {
    exact(value, [
      ...responseKeys,
      "prepareOutcome",
      "serverSignature",
      ...(value.disposition === "replayable" ? ["continuation"] : []),
    ]);
    buildPreauthorisedResponseSignedBytesV2(value);
    return;
  }
  if (type === "preauthorized-reconciliation-disposition") {
    exact(value, [
      ...responseKeys,
      "serverSignature",
      ...(value.disposition === "replayable" ? ["continuation"] : []),
      ...(Object.hasOwn(value, "repair") ? ["repair"] : []),
    ]);
    buildPreauthorisedResponseSignedBytesV2(value);
    return;
  }
  bad();
}
