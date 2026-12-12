import { createHash } from "node:crypto";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  encodeOperationDigestV1,
  type OperationRequestCreatorV1,
  type PolicyIdentityV1,
  type TargetBindingV1,
} from "./operation.js";
import { commandLimitsV1, operationTransportLimitsV1 } from "./operation-generated.js";
import {
  tapOperationLimitsV1,
  tapOperationOfferSchemaIdV1,
  tapOperationRequestSchemaIdV1,
} from "./tap-operation-generated.js";

export * from "./tap-operation-generated.js";
export const tapOperationDomainV1 = "brewmdm.tap-operation" as const;
export const tapConnectionTrustV1 = "https-system-pki-same-origin/v1" as const;
export const tapCredentialHandoffV1 = "none" as const;

export type TapOperationV1 = Readonly<{
  name: string;
  gitRemoteURL: string;
  connectionTrust: typeof tapConnectionTrustV1;
  credentialHandoff: typeof tapCredentialHandoffV1;
}>;
export type TapOperationRequestV1 = Readonly<{
  schemaId: typeof tapOperationRequestSchemaIdV1;
  protocolVersion: 1;
  operationId: string;
  tap: TapOperationV1;
  targetSnapshotDigest: string;
  creator: OperationRequestCreatorV1;
  createdAt: number;
}>;
export type TapOperationOfferDraftV1 = Readonly<{
  operationId: string;
  deliveryAttemptId: string;
  requestDigest: string;
  targetBinding: TargetBindingV1;
  tap: TapOperationV1;
  policyIdentity: PolicyIdentityV1;
  offeredAt: number;
  leaseExpiresAt: number;
}>;
export type TapOperationOfferV1 = TapOperationOfferDraftV1 &
  Readonly<{
    schemaId: typeof tapOperationOfferSchemaIdV1;
    protocolVersion: 1;
    offerDigest: string;
  }>;

export class TapOperationProtocolError extends Error {
  constructor() {
    super("invalid tap operation");
  }
}
const encoder = new TextEncoder();
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const digestPattern = /^[A-Za-z0-9_-]{43}$/u;
const tapName = /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}$/u;
const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const fail = (): never => {
  throw new TapOperationProtocolError();
};
const record = (value: unknown): Record<string, unknown> =>
  typeof value === "object" && value !== null && !Array.isArray(value)
    ? (value as Record<string, unknown>)
    : fail();
const exact = (value: Record<string, unknown>, keys: readonly string[]): void => {
  if (Object.keys(value).length !== keys.length || !keys.every((key) => Object.hasOwn(value, key)))
    fail();
};
const text = (value: unknown): string => (typeof value === "string" ? value : fail());
const integer = (value: unknown): number =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : fail();
const digest = (value: unknown): string => {
  const result = text(value);
  if (!digestPattern.test(result)) fail();
  return result;
};
const uuidValue = (value: unknown): string => {
  const result = text(value);
  if (!uuid.test(result)) fail();
  return result;
};

/** The canonical public HTTPS remote rule, shared with managed tap trust. */
export function isCanonicalPublicTapRemoteV1(value: string): boolean {
  try {
    if (
      value.length > tapOperationLimitsV1.gitRemoteURLUTF8Bytes ||
      !value.startsWith("https://") ||
      encoder.encode(value).byteLength !== value.length
    )
      return false;
    const pathStart = value.indexOf("/", 8);
    if (pathStart < 0) return false;
    const authority = value.slice(8, pathStart);
    if (authority.includes("@") || authority.includes(":")) return false;
    const labels = authority.split(".");
    if (
      authority === "" ||
      authority !== authority.toLowerCase() ||
      authority.endsWith(".") ||
      labels.length < 2 ||
      authority === "localhost" ||
      authority.endsWith(".local") ||
      /^\d+(?:\.\d+){3}$/u.test(authority) ||
      !labels.every((label) => dnsLabel.test(label))
    )
      return false;
    const parsed = new URL(value);
    if (
      parsed.protocol !== "https:" ||
      parsed.username !== "" ||
      parsed.password !== "" ||
      parsed.search !== "" ||
      parsed.hash !== "" ||
      parsed.port !== "" ||
      parsed.href !== value
    )
      return false;
    const path = parsed.pathname;
    if (path === "/" || path.endsWith("/") || path.includes("\\") || path.includes("%"))
      return false;
    return path
      .slice(1)
      .split("/")
      .every((segment) => segment !== "" && segment !== "." && segment !== "..");
  } catch {
    return false;
  }
}

function validateTap(value: unknown): asserts value is TapOperationV1 {
  const tap = record(value);
  exact(tap, ["name", "gitRemoteURL", "connectionTrust", "credentialHandoff"]);
  const name = text(tap.name);
  const remote = text(tap.gitRemoteURL);
  if (
    encoder.encode(name).byteLength > tapOperationLimitsV1.tapNameUTF8Bytes ||
    !tapName.test(name) ||
    !isCanonicalPublicTapRemoteV1(remote) ||
    tap.connectionTrust !== tapConnectionTrustV1 ||
    tap.credentialHandoff !== tapCredentialHandoffV1
  )
    fail();
}
function validateCreator(value: unknown): void {
  const creator = record(value);
  const kind = text(creator.kind);
  if (kind === "console-user") {
    exact(creator, ["kind", "userId"]);
    uuidValue(creator.userId);
    return;
  }
  if (kind === "device-self-service") {
    exact(creator, ["kind", "deviceId", "localUser"]);
    uuidValue(creator.deviceId);
    const local = record(creator.localUser);
    exact(local, ["kind", "uid", "auditSessionId"]);
    if (local.kind !== "local-macos-user") fail();
    integer(local.uid);
    integer(local.auditSessionId);
    return;
  }
  fail();
}
function validateBinding(value: unknown): void {
  const binding = record(value);
  exact(binding, ["endpointId", "deviceKeyId", "deviceKeyFingerprint", "authorityVersion"]);
  uuidValue(binding.endpointId);
  uuidValue(binding.deviceKeyId);
  digest(binding.deviceKeyFingerprint);
  integer(binding.authorityVersion);
}
function validatePolicy(value: unknown): void {
  const policy = record(value);
  exact(policy, ["effectiveRevision", "authenticatedEnvelopeDigest"]);
  integer(policy.effectiveRevision);
  digest(policy.authenticatedEnvelopeDigest);
}
function validateDraft(value: unknown): asserts value is TapOperationOfferDraftV1 {
  const draft = record(value);
  exact(draft, [
    "operationId",
    "deliveryAttemptId",
    "requestDigest",
    "targetBinding",
    "tap",
    "policyIdentity",
    "offeredAt",
    "leaseExpiresAt",
  ]);
  uuidValue(draft.operationId);
  uuidValue(draft.deliveryAttemptId);
  digest(draft.requestDigest);
  validateBinding(draft.targetBinding);
  validateTap(draft.tap);
  validatePolicy(draft.policyIdentity);
  const offered = integer(draft.offeredAt);
  const expires = integer(draft.leaseExpiresAt);
  if (expires <= offered || expires - offered > operationTransportLimitsV1.offerLeaseSeconds)
    fail();
}
function validateRequest(value: unknown): asserts value is TapOperationRequestV1 {
  const request = record(value);
  exact(request, [
    "schemaId",
    "protocolVersion",
    "operationId",
    "tap",
    "targetSnapshotDigest",
    "creator",
    "createdAt",
  ]);
  if (
    request.schemaId !== tapOperationRequestSchemaIdV1 ||
    request.protocolVersion !== tapOperationLimitsV1.protocolVersion
  )
    fail();
  uuidValue(request.operationId);
  validateTap(request.tap);
  digest(request.targetSnapshotDigest);
  validateCreator(request.creator);
  integer(request.createdAt);
}
function validateOffer(value: unknown, verify = true): asserts value is TapOperationOfferV1 {
  const offer = record(value);
  exact(offer, [
    "schemaId",
    "protocolVersion",
    "operationId",
    "deliveryAttemptId",
    "requestDigest",
    "targetBinding",
    "tap",
    "policyIdentity",
    "offeredAt",
    "leaseExpiresAt",
    "offerDigest",
  ]);
  if (
    offer.schemaId !== tapOperationOfferSchemaIdV1 ||
    offer.protocolVersion !== tapOperationLimitsV1.protocolVersion
  )
    fail();
  const { schemaId: _schema, protocolVersion: _version, offerDigest, ...draft } = offer;
  validateDraft(draft);
  digest(offerDigest);
  if (verify && encodeOperationDigestV1(hashTapOperationOfferV1(draft)) !== offerDigest) fail();
}
export function decodeTapOperationRequestV1(bytes: Uint8Array): TapOperationRequestV1 {
  try {
    const value = decodeStrictProtocolJSONObject(
      bytes,
      tapOperationLimitsV1.outerIngressBytes,
      tapOperationLimitsV1.nestingDepth,
      tapOperationLimitsV1.aggregateJsonNodes,
      new Set(["protocolVersion", "createdAt"]),
    );
    validateRequest(value);
    return value;
  } catch {
    return fail();
  }
}
export function decodeTapOperationOfferV1(bytes: Uint8Array): TapOperationOfferV1 {
  try {
    const value = decodeStrictProtocolJSONObject(
      bytes,
      tapOperationLimitsV1.outerIngressBytes,
      tapOperationLimitsV1.nestingDepth,
      tapOperationLimitsV1.aggregateJsonNodes,
      new Set([
        "protocolVersion",
        "authorityVersion",
        "effectiveRevision",
        "offeredAt",
        "leaseExpiresAt",
      ]),
    );
    validateOffer(value);
    return value;
  } catch {
    return fail();
  }
}
export function buildTapOperationOfferBytesV1(value: TapOperationOfferDraftV1): Uint8Array {
  validateDraft(value);
  return frame([
    encoder.encode(tapOperationDomainV1),
    encoder.encode(tapOperationOfferSchemaIdV1),
    encoder.encode(
      canonical({ schemaId: tapOperationOfferSchemaIdV1, protocolVersion: 1, ...value }),
    ),
  ]);
}
export function hashTapOperationOfferV1(value: TapOperationOfferDraftV1): Uint8Array {
  return new Uint8Array(createHash("sha256").update(buildTapOperationOfferBytesV1(value)).digest());
}
export function buildTapOperationOfferV1(value: TapOperationOfferDraftV1): TapOperationOfferV1 {
  validateDraft(value);
  const offer = {
    schemaId: tapOperationOfferSchemaIdV1,
    protocolVersion: 1,
    ...value,
    offerDigest: encodeOperationDigestV1(hashTapOperationOfferV1(value)),
  } as TapOperationOfferV1;
  validateOffer(offer);
  return offer;
}
export function verifyTapOperationOfferDigestV1(value: TapOperationOfferV1): boolean {
  try {
    validateOffer(value);
    return true;
  } catch {
    return false;
  }
}
function canonical(value: unknown): string {
  if (value === null) return "null";
  if (typeof value === "string" || typeof value === "boolean" || typeof value === "number")
    return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  const object = record(value);
  return `{${Object.keys(object)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonical(object[key])}`)
    .join(",")}}`;
}
function frame(values: readonly Uint8Array[]): Uint8Array {
  const output: number[] = [];
  for (const value of values) {
    let length = value.byteLength;
    const prefix = new Array<number>(commandLimitsV1.frameLengthBytes).fill(0);
    for (let index = prefix.length - 1; index >= 0; index -= 1) {
      prefix[index] = length & 0xff;
      length = Math.floor(length / 256);
    }
    if (length !== 0) fail();
    output.push(...prefix, ...value);
  }
  return Uint8Array.from(output);
}
