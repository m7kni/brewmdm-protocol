import { createPublicKey, verify } from "node:crypto";
import { decodeCanonicalBase64urlV1, encodeCanonicalBase64urlV1 } from "./device-authentication.js";
import { deviceAuthenticationLimitsV2 } from "./device-authentication-v2-generated.js";
import { validateP1363SignatureV2 } from "./device-authentication-v2.js";

const e = new TextEncoder();
const d = new TextDecoder("utf-8", { fatal: true });
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const maxEpoch = Number(deviceAuthenticationLimitsV2.maximumSafeInteger);
export const preauthorisedPrepareRouteV2 = "/agent/v1/enrollment/preauthorized/prepare";
export const preauthorisedReconcileRouteV2 = "/agent/v1/enrollment/preauthorized/reconcile";
export type PreauthorisedRequestModeV2 = "first" | "recover" | "reconcile";
export type PreauthorisedDispositionV2 =
  | "replayable"
  | "terminal-consumed"
  | "revoked"
  | "terminal-without-binding";
export type PreauthorisedRequestV2 = Readonly<Record<string, unknown>>;
export type PreauthorisedResponseV2 = Readonly<Record<string, unknown>>;
function bad(): never {
  throw new Error("invalid pre-authorised enrollment value");
}
function text(x: unknown): string {
  if (typeof x !== "string" || !new TextEncoder().encode(x).length) bad();
  return x;
}
function id(x: unknown): string {
  const s = text(x);
  if (!uuid.test(s)) bad();
  return s;
}
function raw(x: unknown, n: number): Uint8Array {
  const s = text(x);
  const b = decodeCanonicalBase64urlV1(s, n);
  if (encodeCanonicalBase64urlV1(b) !== s) bad();
  return b;
}
function u(x: unknown): number {
  if (typeof x !== "number" || !Number.isSafeInteger(x) || x < 1 || x > maxEpoch) bad();
  return x;
}
export function canonicalTrustedResponseSigningEpochsV2(x: unknown): Uint8Array {
  if (!Array.isArray(x) || x.length === 0) bad();
  let p = Infinity;
  for (const v of x) {
    const n = u(v);
    if (n >= p) bad();
    p = n;
  }
  return e.encode(JSON.stringify(x));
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
function ascii(x: Uint8Array): string {
  const s = d.decode(x);
  if (!/^[\x20-\x7e]*$/.test(s)) bad();
  return s;
}
function uuidBytes(x: unknown): Uint8Array {
  const s = id(x);
  return Uint8Array.from(Buffer.from(s.replaceAll("-", ""), "hex"));
}
function uuidText(x: Uint8Array): string {
  if (x.length !== 16) bad();
  const h = Buffer.from(x).toString("hex");
  return `${h.slice(0, 8)}-${h.slice(8, 12)}-${h.slice(12, 16)}-${h.slice(16, 20)}-${h.slice(20)}`;
}
function fixedText(x: Uint8Array, n: number): string {
  if (x.length !== n) bad();
  return encodeCanonicalBase64urlV1(x);
}
function requestValues(v: PreauthorisedRequestV2): Uint8Array[] {
  const mode = text(
    v.prepareMode ??
      (v.messageType === "preauthorized-reconciliation-request" ? "reconcile" : undefined),
  );
  const route = mode === "reconcile" ? preauthorisedReconcileRouteV2 : preauthorisedPrepareRouteV2;
  if (
    !["first", "recover", "reconcile"].includes(mode) ||
    v.protocolVersion !== 2 ||
    v.serializerVersion !== 1 ||
    (text(v.endpointUpdateVariant) !== "test" && v.endpointUpdateVariant !== "production")
  )
    bad();
  const cap = mode === "first" ? raw(v.preAuthorization, 32) : new Uint8Array();
  if (mode !== "first" && v.preAuthorization !== undefined) bad();
  return [
    e.encode(
      mode === "reconcile"
        ? "brewmdm.pre-authorisation-reconciliation-request.v1"
        : "brewmdm.pre-authorisation-prepare.v1",
    ),
    Uint8Array.of(2),
    Uint8Array.of(1),
    e.encode("POST"),
    e.encode(route),
    e.encode(mode),
    uuidBytes(v.instanceId),
    uuidBytes(v.authorizationId),
    raw(v.keyFingerprint, 32),
    raw(v.prepareAttemptNonce, 32),
    raw(v.requestNonce, 32),
    e.encode(text(v.endpointUpdateVariant)),
    e.encode(text(v.proposedDeviceName)),
    raw(v.publicKey, 65),
    canonicalTrustedResponseSigningEpochsV2(v.trustedResponseSigningEpochs),
    cap,
  ];
}
export function buildPreauthorisedRequestSignedBytesV2(v: PreauthorisedRequestV2): Uint8Array {
  validateP1363SignatureV2(text(v.signature));
  return framed(requestValues(v));
}
export function parsePreauthorisedRequestSignedBytesV2(
  b: Uint8Array,
): Omit<PreauthorisedRequestV2, "signature"> {
  const f = frames(b, 16);
  const mode = ascii(at(f, 5));
  const reconcile = ascii(at(f, 0)) === "brewmdm.pre-authorisation-reconciliation-request.v1";
  if (
    (reconcile ? "reconcile" : mode) !== mode ||
    ascii(at(f, 3)) !== "POST" ||
    ascii(at(f, 4)) !== (reconcile ? preauthorisedReconcileRouteV2 : preauthorisedPrepareRouteV2) ||
    at(f, 1)[0] !== 2 ||
    at(f, 2)[0] !== 1
  )
    bad();
  const epochs = JSON.parse(d.decode(at(f, 14)));
  canonicalTrustedResponseSigningEpochsV2(epochs);
  return {
    messageType: reconcile
      ? "preauthorized-reconciliation-request"
      : "preauthorized-prepare-initiation",
    protocolVersion: 2,
    serializerVersion: 1,
    prepareMode: mode,
    instanceId: uuidText(at(f, 6)),
    authorizationId: uuidText(at(f, 7)),
    keyFingerprint: fixedText(at(f, 8), 32),
    prepareAttemptNonce: fixedText(at(f, 9), 32),
    requestNonce: fixedText(at(f, 10), 32),
    endpointUpdateVariant: ascii(at(f, 11)),
    proposedDeviceName: d.decode(at(f, 12)),
    publicKey: fixedText(at(f, 13), 65),
    trustedResponseSigningEpochs: epochs,
    ...(mode === "first" ? { preAuthorization: fixedText(at(f, 15), 32) } : {}),
  };
}
function readEpoch(f: Uint8Array): number {
  if (f.length !== 8) bad();
  let n = 0;
  for (const q of f) n = n * 256 + q;
  return u(n);
}
function epoch(n: number): Uint8Array {
  u(n);
  const b = new Uint8Array(8);
  for (let i = 7; i >= 0; i--) {
    b[i] = n & 255;
    n = Math.floor(n / 256);
  }
  return b;
}
function responseValues(v: PreauthorisedResponseV2): Uint8Array[] {
  const mode = text(v.requestMode);
  if (
    !["first", "recover", "reconcile"].includes(mode) ||
    v.protocolVersion !== 2 ||
    v.serializerVersion !== 1
  )
    bad();
  const route = mode === "reconcile" ? preauthorisedReconcileRouteV2 : preauthorisedPrepareRouteV2;
  const disp = text(v.disposition) as PreauthorisedDispositionV2;
  if (!["replayable", "terminal-consumed", "revoked", "terminal-without-binding"].includes(disp))
    bad();
  if ((disp === "replayable") !== (v.continuation !== undefined)) bad();
  if (v.repair !== undefined && disp !== "terminal-consumed") bad();
  return [
    e.encode("brewmdm.pre-authorisation-response.v1"),
    Uint8Array.of(2),
    Uint8Array.of(1),
    e.encode(route),
    e.encode(mode),
    uuidBytes(v.instanceId),
    uuidBytes(v.authorizationId),
    raw(v.keyFingerprint, 32),
    raw(v.prepareAttemptNonce, 32),
    raw(v.requestNonce, 32),
    e.encode(text(v.endpointUpdateVariant)),
    e.encode(text(v.proposedDeviceName)),
    raw(v.publicKey, 65),
    e.encode(text(v.messageType)),
    e.encode(mode === "reconcile" ? "" : text(v.prepareOutcome)),
    e.encode(disp),
    epoch(u(v.signingKeyEpoch)),
    e.encode(v.continuation === undefined ? "" : canonical(v.continuation)),
    e.encode(v.repair === undefined ? "" : canonical(v.repair)),
  ];
}
export function buildPreauthorisedResponseSignedBytesV2(v: PreauthorisedResponseV2): Uint8Array {
  validateP1363SignatureV2(text(v.serverSignature));
  return framed(responseValues(v));
}
export function parsePreauthorisedResponseSignedBytesV2(
  b: Uint8Array,
): Omit<PreauthorisedResponseV2, "serverSignature"> {
  const f = frames(b, 19);
  if (
    ascii(at(f, 0)) !== "brewmdm.pre-authorisation-response.v1" ||
    at(f, 1)[0] !== 2 ||
    at(f, 2)[0] !== 1
  )
    bad();
  const mode = ascii(at(f, 4));
  const reconcile = mode === "reconcile";
  if (ascii(at(f, 3)) !== (reconcile ? preauthorisedReconcileRouteV2 : preauthorisedPrepareRouteV2))
    bad();
  const continuation = at(f, 17).length ? JSON.parse(d.decode(at(f, 17))) : undefined,
    repair = at(f, 18).length ? JSON.parse(d.decode(at(f, 18))) : undefined;
  const v = {
    messageType: ascii(at(f, 13)),
    protocolVersion: 2,
    serializerVersion: 1,
    instanceId: uuidText(at(f, 5)),
    authorizationId: uuidText(at(f, 6)),
    keyFingerprint: fixedText(at(f, 7), 32),
    prepareAttemptNonce: fixedText(at(f, 8), 32),
    requestNonce: fixedText(at(f, 9), 32),
    endpointUpdateVariant: ascii(at(f, 10)),
    proposedDeviceName: d.decode(at(f, 11)),
    publicKey: fixedText(at(f, 12), 65),
    requestMode: mode,
    ...(reconcile ? {} : { prepareOutcome: ascii(at(f, 14)) }),
    disposition: ascii(at(f, 15)),
    signingKeyEpoch: readEpoch(at(f, 16)),
    ...(continuation === undefined ? {} : { continuation }),
    ...(repair === undefined ? {} : { repair }),
  };
  responseValues({ ...v, serverSignature: encodeCanonicalBase64urlV1(new Uint8Array(64)) });
  return v;
}
export function verifyPreauthorisedRequestV2(request: PreauthorisedRequestV2): boolean {
  try {
    const p = raw(request.publicKey, 65);
    const sig = validateP1363SignatureV2(text(request.signature));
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
    const p = raw(publicKey, 65),
      sig = validateP1363SignatureV2(text(response.serverSignature)),
      key = createPublicKey({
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
  const exact = (...keys: string[]) => {
    if (Object.keys(value).length !== keys.length || keys.some((key) => !(key in value))) bad();
  };
  if (type === "preauthorized-claim-initiation") {
    exact(
      "messageType",
      "protocolVersion",
      "endpointUpdateVariant",
      "proposedDeviceName",
      "publicKey",
      "preAuthorization",
    );
    if (
      value.protocolVersion !== 2 ||
      !["test", "production"].includes(text(value.endpointUpdateVariant))
    )
      bad();
    raw(value.publicKey, 65);
    raw(value.preAuthorization, 32);
    text(value.proposedDeviceName);
    return;
  }
  if (type === "preauthorized-claim-refused") {
    exact("messageType", "protocolVersion", "reason");
    if (value.protocolVersion !== 2 || value.reason !== "authorization-refused") bad();
    return;
  }
  if (type === "preauthorized-prepare-initiation") {
    const mode = text(value.prepareMode);
    exact(
      ...[
        "messageType",
        "protocolVersion",
        "serializerVersion",
        "prepareMode",
        "instanceId",
        "authorizationId",
        "keyFingerprint",
        "prepareAttemptNonce",
        "requestNonce",
        "endpointUpdateVariant",
        "proposedDeviceName",
        "publicKey",
        "trustedResponseSigningEpochs",
        "signature",
        ...(mode === "first" ? ["preAuthorization"] : []),
      ],
    );
    if (mode !== "first" && mode !== "recover") bad();
    buildPreauthorisedRequestSignedBytesV2(value);
    return;
  }
  if (type === "preauthorized-reconciliation-request") {
    exact(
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
      "trustedResponseSigningEpochs",
      "signature",
    );
    buildPreauthorisedRequestSignedBytesV2(value);
    return;
  }
  if (
    type === "preauthorized-prepare-created" ||
    type === "preauthorized-reconciliation-disposition"
  ) {
    buildPreauthorisedResponseSignedBytesV2(value);
    return;
  }
  if (type === "preauthorized-claim-created") {
    if (value.protocolVersion !== 2) bad();
    raw(value.claimSecret, 32);
    id(value.claimId);
    id(value.authorizationUseId);
    return;
  }
  bad();
}
