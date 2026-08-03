import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  encodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "./device-authentication.js";

export const effectivePolicyDomainV1 = "brewmdm.effective-policy";
export const policyTrustBootstrapDomainV1 = "brewmdm.policy-trust-bootstrap";
export const policyTrustTransitionDomainV1 = "brewmdm.policy-trust-transition";
export const policyTrustTransitionProofDomainV1 = "brewmdm.policy-trust-transition-proof";

export const effectivePolicyProtocolSchemaIdsV1 = Object.freeze({
  effectivePolicy: "urn:brewmdm:protocol:effective-policy:v1",
  trustBootstrap: "urn:brewmdm:protocol:policy-trust-bootstrap:v1",
  trustTransition: "urn:brewmdm:protocol:policy-trust-transition:v1",
} as const);

export const effectivePolicyProtocolLimitsV1 = Object.freeze({
  maximumWireBytes: 1_048_576,
  maximumCanonicalPayloadBytes: 1_048_576,
  maximumDepth: 8,
  maximumNodes: 4_096,
  maximumSignatures: 16,
} as const);

export type EffectivePolicyAdmissionV1 = "open" | "allowlist";

export interface EffectivePolicySectionV1 {
  readonly admission: EffectivePolicyAdmissionV1;
  readonly allowed: readonly string[];
  readonly required: readonly string[];
  readonly prohibited: readonly string[];
}

export interface EffectivePolicyPayloadV1 {
  readonly schemaRevision: "brewmdm.effective-policy/v1";
  readonly formulae: EffectivePolicySectionV1;
  readonly casks: EffectivePolicySectionV1;
}

export interface EffectivePolicySignatureV1 {
  readonly epoch: number;
  readonly signature: string;
}

export interface EffectivePolicyBundleV1 {
  readonly schemaId: "urn:brewmdm:protocol:effective-policy:v1";
  readonly protocolVersion: 1;
  readonly organizationId: string;
  readonly deviceId: string;
  readonly baselineRevision: number;
  readonly effectiveRevision: number;
  readonly signingKeyEpoch: number;
  readonly issuedAt: number;
  readonly payload: EffectivePolicyPayloadV1;
  readonly canonicalPayloadSha256: string;
  readonly canonicalPayloadLength: number;
  readonly signatures: readonly EffectivePolicySignatureV1[];
}

export interface EffectivePolicySignedEnvelopeV1 {
  readonly protocolVersion: 1;
  readonly organizationId: string;
  readonly deviceId: string;
  readonly baselineRevision: number;
  readonly effectiveRevision: number;
  readonly signingKeyEpoch: number;
  readonly issuedAt: number;
  readonly canonicalPayloadSha256: string;
  readonly canonicalPayloadLength: number;
}

export interface EffectivePolicyTrustContextV1 {
  readonly organizationId: string;
  readonly deviceId: string;
  readonly signingKeyEpoch: number;
  readonly policyRootPublicKey: string;
  readonly policyRootFingerprint: string;
}

export interface PolicyTrustBootstrapV1 {
  readonly schemaId: "urn:brewmdm:protocol:policy-trust-bootstrap:v1";
  readonly protocolVersion: 1;
  readonly organizationId: string;
  readonly deviceId: string;
  readonly deviceKeyFingerprint: string;
  readonly deviceAuthorityVersion: number;
  readonly canonicalOrigin: string;
  readonly policyKeyEpoch: number;
  readonly policyRootPublicKey: string;
  readonly policyRootFingerprint: string;
  readonly signature: string;
}

export interface PolicyTrustBootstrapContextV1 {
  readonly organizationId: string;
  readonly deviceId: string;
  readonly deviceKeyFingerprint: string;
  readonly deviceAuthorityVersion: number;
  readonly canonicalOrigin: string;
  readonly policyKeyEpoch: number;
}

export interface PolicyTrustTransitionV1 {
  readonly schemaId: "urn:brewmdm:protocol:policy-trust-transition:v1";
  readonly protocolVersion: 1;
  readonly organizationId: string;
  readonly currentKeyEpoch: number;
  readonly currentKeyFingerprint: string;
  readonly nextKeyEpoch: number;
  readonly nextPolicyRootPublicKey: string;
  readonly nextKeyFingerprint: string;
  readonly schemaRevision: "brewmdm.policy-trust-transition/v1";
  readonly rootSignature: string;
  readonly newKeyProof: string;
}

export interface PolicyTrustTransitionContextV1 {
  readonly organizationId: string;
  readonly currentKeyEpoch: number;
  readonly currentKeyFingerprint: string;
}

export interface EffectivePolicyEvaluationInputV1 {
  readonly installed: {
    readonly formulae: readonly string[];
    readonly casks: readonly string[];
  };
  readonly requested: {
    readonly formulae: readonly string[];
    readonly casks: readonly string[];
  };
  readonly localPathInstall: boolean;
}

export interface EffectivePolicySectionEvaluationV1 {
  readonly missingRequired: readonly string[];
  readonly prohibitedPresent: readonly string[];
  readonly deniedRequested: readonly string[];
}

export interface EffectivePolicyEvaluationV1 {
  readonly formulae: EffectivePolicySectionEvaluationV1;
  readonly casks: EffectivePolicySectionEvaluationV1;
  readonly localPathDenied: boolean;
}

export type PolicyPackageKindV1 = "formula" | "cask";

export interface PolicyPackageEvaluationInputV1 {
  readonly kind: PolicyPackageKindV1;
  readonly identity: string | null;
  readonly isLocalPath: boolean;
}

export type PolicyPackageAdmissionV1 = "admitted" | "denied";

export interface EffectivePolicyAcceptedStateV1 {
  readonly signingKeyEpoch: number;
  readonly baselineRevision: number;
  readonly effectiveRevision: number;
  readonly authenticatedEnvelopeDigest: string;
  readonly canonicalPayloadSha256: string;
}

export type EffectivePolicyMonotonicityV1 = "accept" | "retry";

export class EffectivePolicyProtocolError extends Error {
  constructor(
    readonly code:
      | "invalid-base64url"
      | "invalid-public-key"
      | "invalid-signature"
      | "invalid-envelope"
      | "invalid-json"
      | "duplicate-key"
      | "limit-exceeded"
      | "invalid-transport"
      | "invalid-payload"
      | "invalid-evaluation-input"
      | "context-mismatch"
      | "monotonicity-violation"
      | "equivocation",
  ) {
    super(code);
    this.name = "EffectivePolicyProtocolError";
  }
}

const encoder = new TextEncoder();
const rawDecoder = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const strictDecoder = new TextDecoder("utf-8", { fatal: true });
const maximumBytes = effectivePolicyProtocolLimitsV1.maximumWireBytes;
const maximumDepth = effectivePolicyProtocolLimitsV1.maximumDepth;
const maximumNodes = effectivePolicyProtocolLimitsV1.maximumNodes;
const maximumSafeInteger = Number.MAX_SAFE_INTEGER;
const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
// Brew's canonical fully-qualified package reference is the validated tap owner/repository/token.
const identityPattern =
  /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}\/[a-z0-9][a-z0-9+@._-]{0,127}$/;
const canonicalOriginPattern =
  /^https:\/\/[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*(?::[1-9][0-9]{0,4})?$/;

export function canonicalizeEffectivePolicyPayloadV1(
  payload: EffectivePolicyPayloadV1,
): Uint8Array {
  validatePayload(payload);
  const bytes = encoder.encode(writeCanonicalJson(payload));
  if (bytes.byteLength > maximumBytes) fail("limit-exceeded");
  return bytes;
}

export function decodeEffectivePolicyTransportV1(bytes: Uint8Array): EffectivePolicyBundleV1 {
  const value = decodeRawJson(bytes);
  validateEffectivePolicyBundle(value);
  return value as EffectivePolicyBundleV1;
}

export function decodePolicyTrustBootstrapTransportV1(bytes: Uint8Array): PolicyTrustBootstrapV1 {
  const value = decodeRawJson(bytes);
  validateBootstrap(value);
  return value as PolicyTrustBootstrapV1;
}

export function decodePolicyTrustTransitionTransportV1(bytes: Uint8Array): PolicyTrustTransitionV1 {
  const value = decodeRawJson(bytes);
  validateTransition(value);
  return value as PolicyTrustTransitionV1;
}

export function buildEffectivePolicySignedBytesV1(bundle: EffectivePolicyBundleV1): Uint8Array {
  validateEffectivePolicyBundle(bundle);
  return buildEffectivePolicySignedBytesFromEnvelope(bundle);
}

export function parseEffectivePolicySignedBytesV1(
  bytes: Uint8Array,
): EffectivePolicySignedEnvelopeV1 {
  const frames = parseFrames(bytes, 10);
  const frame = (index: number): Uint8Array => {
    const value = frames[index];
    if (value === undefined) fail("invalid-envelope");
    return value;
  };
  if (decodeAscii(frame(0)) !== effectivePolicyDomainV1 || !isExactVersion(frame(1))) {
    fail("invalid-envelope");
  }
  const envelope: EffectivePolicySignedEnvelopeV1 = {
    protocolVersion: 1,
    organizationId: encodeUuid(frame(2)),
    deviceId: encodeUuid(frame(3)),
    baselineRevision: decodeUnsigned64(frame(4)),
    effectiveRevision: decodeUnsigned64(frame(5)),
    signingKeyEpoch: decodeUnsigned64(frame(6)),
    issuedAt: decodeUnsigned64(frame(7)),
    canonicalPayloadSha256: encodeFixed(frame(8), 32),
    canonicalPayloadLength: decodeUnsigned64(frame(9)),
  };
  validateSignedEnvelope(envelope);
  return envelope;
}

export function verifyEffectivePolicySignatureV1(
  publicKey: string,
  signature: string,
  bundle: EffectivePolicyBundleV1,
): boolean {
  return verifySignature(publicKey, signature, buildEffectivePolicySignedBytesV1(bundle));
}

export function verifyEffectivePolicyBundleV1(
  trust: EffectivePolicyTrustContextV1,
  bundle: EffectivePolicyBundleV1,
): boolean {
  try {
    validateEffectivePolicyTrustContext(trust);
    validateEffectivePolicyBundle(bundle);
    if (
      bundle.organizationId !== trust.organizationId ||
      bundle.deviceId !== trust.deviceId ||
      bundle.signingKeyEpoch !== trust.signingKeyEpoch
    ) {
      return false;
    }
    const signature = bundle.signatures.find(({ epoch }) => epoch === trust.signingKeyEpoch);
    return (
      signature !== undefined &&
      verifyEffectivePolicySignatureV1(trust.policyRootPublicKey, signature.signature, bundle)
    );
  } catch {
    return false;
  }
}

export function authenticatedEffectivePolicyEnvelopeDigestV1(
  bundle: EffectivePolicyBundleV1,
): string {
  validateEffectivePolicyBundle(bundle);
  return createHash("sha256")
    .update(buildEffectivePolicySignedBytesV1(bundle))
    .update(encoder.encode(writeCanonicalJson(bundle.signatures)))
    .digest("base64url");
}

export function validateEffectivePolicyMonotonicityV1(
  bundle: EffectivePolicyBundleV1,
  current: EffectivePolicyAcceptedStateV1 | undefined,
): EffectivePolicyMonotonicityV1 {
  validateEffectivePolicyBundle(bundle);
  if (current === undefined) return "accept";
  if (
    bundle.signingKeyEpoch < current.signingKeyEpoch ||
    bundle.baselineRevision < current.baselineRevision ||
    bundle.effectiveRevision < current.effectiveRevision
  ) {
    fail("monotonicity-violation");
  }
  const sameCoordinates =
    bundle.signingKeyEpoch === current.signingKeyEpoch &&
    bundle.baselineRevision === current.baselineRevision &&
    bundle.effectiveRevision === current.effectiveRevision;
  if (!sameCoordinates && bundle.effectiveRevision === current.effectiveRevision) {
    fail("monotonicity-violation");
  }
  if (!sameCoordinates) return "accept";
  if (
    authenticatedEffectivePolicyEnvelopeDigestV1(bundle) !== current.authenticatedEnvelopeDigest ||
    bundle.canonicalPayloadSha256 !== current.canonicalPayloadSha256
  ) {
    fail("equivocation");
  }
  return "retry";
}

export function evaluateEffectivePolicyV1(
  payload: EffectivePolicyPayloadV1,
  input: EffectivePolicyEvaluationInputV1,
): EffectivePolicyEvaluationV1 {
  validatePayload(payload);
  return Object.freeze({
    formulae: evaluateSection(payload.formulae, input.installed.formulae, input.requested.formulae),
    casks: evaluateSection(payload.casks, input.installed.casks, input.requested.casks),
    localPathDenied: input.localPathInstall,
  });
}

export function evaluateEffectivePolicyPackageV1(
  payload: EffectivePolicyPayloadV1,
  input: PolicyPackageEvaluationInputV1,
): PolicyPackageAdmissionV1 {
  validatePayload(payload);
  validatePackageEvaluationInput(input);
  if (input.identity !== null) validateIdentity(input.identity);
  if (input.isLocalPath) return "denied";
  if (input.identity === null) return "denied";
  const section = input.kind === "formula" ? payload.formulae : payload.casks;
  if (section.prohibited.includes(input.identity)) return "denied";
  if (section.admission === "allowlist" && !section.allowed.includes(input.identity)) {
    return "denied";
  }
  return "admitted";
}

export function evaluateEffectivePolicyResolvedCollectionV1(
  payload: EffectivePolicyPayloadV1,
  inputs: readonly PolicyPackageEvaluationInputV1[],
): readonly PolicyPackageAdmissionV1[] {
  if (!Array.isArray(inputs)) fail("invalid-evaluation-input");
  return Object.freeze(inputs.map((input) => evaluateEffectivePolicyPackageV1(payload, input)));
}

export function buildPolicyTrustBootstrapSignedBytesV1(
  bootstrap: PolicyTrustBootstrapV1,
): Uint8Array {
  validateBootstrap(bootstrap);
  return concatenateFrames([
    encoder.encode(policyTrustBootstrapDomainV1),
    Uint8Array.of(1),
    decodeUuid(bootstrap.organizationId),
    decodeUuid(bootstrap.deviceId),
    decodeCanonicalBase64urlV1(bootstrap.deviceKeyFingerprint, 32),
    encodeUnsigned64(bootstrap.deviceAuthorityVersion),
    encoder.encode(bootstrap.canonicalOrigin),
    encodeUnsigned64(bootstrap.policyKeyEpoch),
    validateP256PublicKeyV1(bootstrap.policyRootPublicKey),
    decodeCanonicalBase64urlV1(bootstrap.policyRootFingerprint, 32),
  ]);
}

export function verifyPolicyTrustBootstrapSignatureV1(bootstrap: PolicyTrustBootstrapV1): boolean {
  return verifySignature(
    bootstrap.policyRootPublicKey,
    bootstrap.signature,
    buildPolicyTrustBootstrapSignedBytesV1(bootstrap),
  );
}

export function validatePolicyTrustBootstrapV1(
  bootstrap: PolicyTrustBootstrapV1,
  expected: PolicyTrustBootstrapContextV1,
): void {
  validateBootstrap(bootstrap);
  validateBootstrapContext(expected);
  for (const field of [
    "organizationId",
    "deviceId",
    "deviceKeyFingerprint",
    "deviceAuthorityVersion",
    "canonicalOrigin",
    "policyKeyEpoch",
  ] as const) {
    if (bootstrap[field] !== expected[field]) fail("context-mismatch");
  }
}

export function buildPolicyTrustTransitionSignedBytesV1(
  transition: PolicyTrustTransitionV1,
): Uint8Array {
  validateTransition(transition);
  return buildTransitionBytes(policyTrustTransitionDomainV1, transition);
}

export function buildPolicyTrustTransitionNewKeyProofBytesV1(
  transition: PolicyTrustTransitionV1,
): Uint8Array {
  validateTransition(transition);
  return buildTransitionBytes(policyTrustTransitionProofDomainV1, transition);
}

export function verifyPolicyTrustTransitionV1(
  currentPolicyRootPublicKey: string,
  transition: PolicyTrustTransitionV1,
): boolean {
  try {
    validateTransition(transition);
    if (
      computePolicyKeyFingerprintV1(currentPolicyRootPublicKey) !== transition.currentKeyFingerprint
    )
      return false;
    return (
      verifySignature(
        currentPolicyRootPublicKey,
        transition.rootSignature,
        buildPolicyTrustTransitionSignedBytesV1(transition),
      ) &&
      verifySignature(
        transition.nextPolicyRootPublicKey,
        transition.newKeyProof,
        buildPolicyTrustTransitionNewKeyProofBytesV1(transition),
      )
    );
  } catch {
    return false;
  }
}

export function validatePolicyTrustTransitionV1(
  transition: PolicyTrustTransitionV1,
  expected: PolicyTrustTransitionContextV1,
): void {
  validateTransition(transition);
  validateTransitionContext(expected);
  if (
    transition.organizationId !== expected.organizationId ||
    transition.currentKeyEpoch !== expected.currentKeyEpoch ||
    transition.currentKeyFingerprint !== expected.currentKeyFingerprint
  ) {
    fail("context-mismatch");
  }
}

export function computePolicyKeyFingerprintV1(publicKey: string): string {
  return createHash("sha256").update(validateP256PublicKeyV1(publicKey)).digest("base64url");
}

function buildEffectivePolicySignedBytesFromEnvelope(
  envelope: EffectivePolicySignedEnvelopeV1,
): Uint8Array {
  validateSignedEnvelope(envelope);
  return concatenateFrames([
    encoder.encode(effectivePolicyDomainV1),
    Uint8Array.of(1),
    decodeUuid(envelope.organizationId),
    decodeUuid(envelope.deviceId),
    encodeUnsigned64(envelope.baselineRevision),
    encodeUnsigned64(envelope.effectiveRevision),
    encodeUnsigned64(envelope.signingKeyEpoch),
    encodeUnsigned64(envelope.issuedAt),
    decodeCanonicalBase64urlV1(envelope.canonicalPayloadSha256, 32),
    encodeUnsigned64(envelope.canonicalPayloadLength),
  ]);
}

function buildTransitionBytes(domain: string, transition: PolicyTrustTransitionV1): Uint8Array {
  return concatenateFrames([
    encoder.encode(domain),
    Uint8Array.of(1),
    decodeUuid(transition.organizationId),
    encodeUnsigned64(transition.currentKeyEpoch),
    decodeCanonicalBase64urlV1(transition.currentKeyFingerprint, 32),
    encodeUnsigned64(transition.nextKeyEpoch),
    validateP256PublicKeyV1(transition.nextPolicyRootPublicKey),
    decodeCanonicalBase64urlV1(transition.nextKeyFingerprint, 32),
    encoder.encode(transition.schemaRevision),
  ]);
}

function evaluateSection(
  section: EffectivePolicySectionV1,
  installed: readonly string[],
  requested: readonly string[],
): EffectivePolicySectionEvaluationV1 {
  for (const identity of [...installed, ...requested]) validateIdentity(identity);
  const installedSet = new Set(installed);
  const allowed = new Set(section.allowed);
  const prohibited = new Set(section.prohibited);
  const missingRequired = section.required.filter((identity) => !installedSet.has(identity));
  const prohibitedPresent = installed.filter((identity) => prohibited.has(identity));
  const deniedRequested = requested.filter(
    (identity) =>
      prohibited.has(identity) || (section.admission === "allowlist" && !allowed.has(identity)),
  );
  return Object.freeze({
    missingRequired: Object.freeze(missingRequired),
    prohibitedPresent: Object.freeze(prohibitedPresent),
    deniedRequested: Object.freeze(deniedRequested),
  });
}

function validateEffectivePolicyBundle(value: unknown): asserts value is EffectivePolicyBundleV1 {
  if (!isRecord(value)) fail("invalid-transport");
  exactKeys(value, [
    "schemaId",
    "protocolVersion",
    "organizationId",
    "deviceId",
    "baselineRevision",
    "effectiveRevision",
    "signingKeyEpoch",
    "issuedAt",
    "payload",
    "canonicalPayloadSha256",
    "canonicalPayloadLength",
    "signatures",
  ]);
  if (value.schemaId !== "urn:brewmdm:protocol:effective-policy:v1" || value.protocolVersion !== 1)
    fail("invalid-transport");
  decodeUuid(textField(value, "organizationId", 36));
  decodeUuid(textField(value, "deviceId", 36));
  for (const field of [
    "baselineRevision",
    "effectiveRevision",
    "signingKeyEpoch",
    "issuedAt",
    "canonicalPayloadLength",
  ])
    safeIntegerField(value, field);
  validatePayload(value.payload);
  const canonicalPayload = canonicalizeEffectivePolicyPayloadV1(value.payload);
  if (
    value.canonicalPayloadLength !== canonicalPayload.byteLength ||
    value.canonicalPayloadSha256 !==
      createHash("sha256").update(canonicalPayload).digest("base64url")
  ) {
    fail("invalid-transport");
  }
  decodeCanonicalBase64urlV1(textField(value, "canonicalPayloadSha256", 43), 32);
  validateSignatures(value.signatures, Number(value.signingKeyEpoch));
}

function validateSignedEnvelope(value: unknown): asserts value is EffectivePolicySignedEnvelopeV1 {
  if (!isRecord(value)) fail("invalid-envelope");
  if (value.protocolVersion !== 1) fail("invalid-envelope");
  decodeUuid(textField(value, "organizationId", 36));
  decodeUuid(textField(value, "deviceId", 36));
  for (const field of [
    "baselineRevision",
    "effectiveRevision",
    "signingKeyEpoch",
    "issuedAt",
    "canonicalPayloadLength",
  ])
    safeIntegerField(value, field, "invalid-envelope");
  decodeCanonicalBase64urlV1(
    textField(value, "canonicalPayloadSha256", 43, "invalid-envelope"),
    32,
  );
}

function validateSignatures(value: unknown, currentEpoch: number): void {
  if (!Array.isArray(value) || value.length === 0 || value.length > 16) fail("invalid-transport");
  let previous = -1;
  for (const entry of value) {
    if (!isRecord(entry)) fail("invalid-transport");
    exactKeys(entry, ["epoch", "signature"]);
    const epoch = safeIntegerField(entry, "epoch");
    if (epoch <= previous || epoch > currentEpoch) fail("invalid-transport");
    validateP1363SignatureV1(textField(entry, "signature", 86));
    previous = epoch;
  }
  if (previous !== currentEpoch) fail("invalid-transport");
}

function validatePayload(value: unknown): asserts value is EffectivePolicyPayloadV1 {
  if (!isRecord(value)) fail("invalid-payload");
  exactKeys(value, ["schemaRevision", "formulae", "casks"], "invalid-payload");
  if (value.schemaRevision !== "brewmdm.effective-policy/v1") fail("invalid-payload");
  validateSection(value.formulae);
  validateSection(value.casks);
}

function validateSection(value: unknown): asserts value is EffectivePolicySectionV1 {
  if (!isRecord(value)) fail("invalid-payload");
  exactKeys(value, ["admission", "allowed", "required", "prohibited"], "invalid-payload");
  if (value.admission !== "open" && value.admission !== "allowlist") fail("invalid-payload");
  const allowed = identityList(value.allowed);
  const required = identityList(value.required);
  const prohibited = identityList(value.prohibited);
  if (value.admission === "open" && allowed.length !== 0) fail("invalid-payload");
  for (const identity of required) {
    if (prohibited.includes(identity)) fail("invalid-payload");
    if (value.admission === "allowlist" && !allowed.includes(identity)) fail("invalid-payload");
  }
}

function identityList(value: unknown): readonly string[] {
  if (!Array.isArray(value) || value.length > 4_096) fail("invalid-payload");
  let previous: string | undefined;
  for (const identity of value) {
    if (typeof identity !== "string") fail("invalid-payload");
    validateIdentity(identity);
    if (previous !== undefined && Buffer.compare(Buffer.from(previous), Buffer.from(identity)) >= 0)
      fail("invalid-payload");
    previous = identity;
  }
  return value;
}

function validateIdentity(value: string): void {
  if (value.length > 229 || !identityPattern.test(value)) fail("invalid-payload");
}

function validateBootstrap(value: unknown): asserts value is PolicyTrustBootstrapV1 {
  if (!isRecord(value)) fail("invalid-transport");
  exactKeys(value, [
    "schemaId",
    "protocolVersion",
    "organizationId",
    "deviceId",
    "deviceKeyFingerprint",
    "deviceAuthorityVersion",
    "canonicalOrigin",
    "policyKeyEpoch",
    "policyRootPublicKey",
    "policyRootFingerprint",
    "signature",
  ]);
  if (
    value.schemaId !== "urn:brewmdm:protocol:policy-trust-bootstrap:v1" ||
    value.protocolVersion !== 1
  )
    fail("invalid-transport");
  decodeUuid(textField(value, "organizationId", 36));
  decodeUuid(textField(value, "deviceId", 36));
  decodeCanonicalBase64urlV1(textField(value, "deviceKeyFingerprint", 43), 32);
  safeIntegerField(value, "deviceAuthorityVersion");
  validateCanonicalOrigin(textField(value, "canonicalOrigin", 2_048));
  safeIntegerField(value, "policyKeyEpoch");
  const root = textField(value, "policyRootPublicKey", 87);
  validateP256PublicKeyV1(root);
  if (computePolicyKeyFingerprintV1(root) !== value.policyRootFingerprint)
    fail("invalid-transport");
  decodeCanonicalBase64urlV1(textField(value, "policyRootFingerprint", 43), 32);
  validateP1363SignatureV1(textField(value, "signature", 86));
}

function validateBootstrapContext(value: PolicyTrustBootstrapContextV1): void {
  decodeUuid(value.organizationId);
  decodeUuid(value.deviceId);
  decodeCanonicalBase64urlV1(value.deviceKeyFingerprint, 32);
  validateSafeInteger(value.deviceAuthorityVersion, "context-mismatch");
  validateCanonicalOrigin(value.canonicalOrigin, "context-mismatch");
  validateSafeInteger(value.policyKeyEpoch, "context-mismatch");
}

function validateTransition(value: unknown): asserts value is PolicyTrustTransitionV1 {
  if (!isRecord(value)) fail("invalid-transport");
  exactKeys(value, [
    "schemaId",
    "protocolVersion",
    "organizationId",
    "currentKeyEpoch",
    "currentKeyFingerprint",
    "nextKeyEpoch",
    "nextPolicyRootPublicKey",
    "nextKeyFingerprint",
    "schemaRevision",
    "rootSignature",
    "newKeyProof",
  ]);
  if (
    value.schemaId !== "urn:brewmdm:protocol:policy-trust-transition:v1" ||
    value.protocolVersion !== 1
  )
    fail("invalid-transport");
  decodeUuid(textField(value, "organizationId", 36));
  const currentEpoch = safeIntegerField(value, "currentKeyEpoch");
  const nextEpoch = safeIntegerField(value, "nextKeyEpoch");
  if (nextEpoch !== currentEpoch + 1) fail("invalid-transport");
  const currentKeyFingerprint = textField(value, "currentKeyFingerprint", 43);
  decodeCanonicalBase64urlV1(currentKeyFingerprint, 32);
  const nextKey = textField(value, "nextPolicyRootPublicKey", 87);
  validateP256PublicKeyV1(nextKey);
  const nextKeyFingerprint = textField(value, "nextKeyFingerprint", 43);
  if (computePolicyKeyFingerprintV1(nextKey) !== nextKeyFingerprint) fail("invalid-transport");
  decodeCanonicalBase64urlV1(nextKeyFingerprint, 32);
  if (nextKeyFingerprint === currentKeyFingerprint) fail("invalid-transport");
  if (value.schemaRevision !== "brewmdm.policy-trust-transition/v1") fail("invalid-transport");
  validateP1363SignatureV1(textField(value, "rootSignature", 86));
  validateP1363SignatureV1(textField(value, "newKeyProof", 86));
}

function validateTransitionContext(value: PolicyTrustTransitionContextV1): void {
  decodeUuid(value.organizationId);
  validateSafeInteger(value.currentKeyEpoch, "context-mismatch");
  decodeCanonicalBase64urlV1(value.currentKeyFingerprint, 32);
}

function validateEffectivePolicyTrustContext(value: EffectivePolicyTrustContextV1): void {
  if (!isRecord(value)) fail("context-mismatch");
  decodeUuid(textField(value, "organizationId", 36, "context-mismatch"));
  decodeUuid(textField(value, "deviceId", 36, "context-mismatch"));
  const signingKeyEpoch = safeIntegerField(value, "signingKeyEpoch", "context-mismatch");
  const policyRootPublicKey = textField(value, "policyRootPublicKey", 87, "context-mismatch");
  validateP256PublicKeyV1(policyRootPublicKey);
  const policyRootFingerprint = textField(value, "policyRootFingerprint", 43, "context-mismatch");
  decodeCanonicalBase64urlV1(policyRootFingerprint, 32);
  if (
    computePolicyKeyFingerprintV1(policyRootPublicKey) !== policyRootFingerprint ||
    signingKeyEpoch < 0
  ) {
    fail("context-mismatch");
  }
}

function validatePackageEvaluationInput(
  value: unknown,
): asserts value is PolicyPackageEvaluationInputV1 {
  if (!isRecord(value)) fail("invalid-evaluation-input");
  if (value.kind !== "formula" && value.kind !== "cask") fail("invalid-evaluation-input");
  if (value.identity !== null && typeof value.identity !== "string")
    fail("invalid-evaluation-input");
  if (typeof value.isLocalPath !== "boolean") fail("invalid-evaluation-input");
}

function verifySignature(publicKey: string, signature: string, signedBytes: Uint8Array): boolean {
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
    return verify("sha256", signedBytes, { key, dsaEncoding: "ieee-p1363" }, signatureBytes);
  } catch {
    return false;
  }
}

function decodeRawJson(bytes: Uint8Array): Record<string, unknown> {
  if (bytes.byteLength > maximumBytes) fail("limit-exceeded");
  let text: string;
  try {
    text = rawDecoder.decode(bytes);
  } catch {
    fail("invalid-json");
  }
  new JsonPreflight(text).run();
  let value: unknown;
  try {
    value = JSON.parse(text) as unknown;
  } catch {
    fail("invalid-json");
  }
  if (!isRecord(value)) fail("invalid-transport");
  return value;
}

class JsonPreflight {
  private index = 0;
  private nodes = 0;
  constructor(private readonly text: string) {}

  run(): void {
    this.space();
    this.value(0);
    this.space();
    if (this.index !== this.text.length) fail("invalid-json");
  }

  private value(depth: number): void {
    if (this.nodes >= maximumNodes) fail("limit-exceeded");
    this.nodes += 1;
    const current = this.text[this.index];
    if (current === "{") {
      this.object(depth + 1);
      return;
    }
    if (current === "[") {
      this.array(depth + 1);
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
    const number = /^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?/.exec(
      this.text.slice(this.index),
    );
    if (number === null) fail("invalid-json");
    this.index += number[0].length;
  }

  private object(depth: number): void {
    if (depth > maximumDepth) fail("limit-exceeded");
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
      this.value(depth);
      this.space();
      if (this.take("}")) return;
      if (!this.take(",")) fail("invalid-json");
      this.space();
    }
  }

  private array(depth: number): void {
    if (depth > maximumDepth) fail("limit-exceeded");
    this.index += 1;
    this.space();
    if (this.take("]")) return;
    for (;;) {
      this.value(depth);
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
          if (!/^[0-9a-fA-F]{4}$/.test(this.text.slice(this.index + 1, this.index + 5)))
            fail("invalid-json");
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

function parseFrames(bytes: Uint8Array, count: number): Uint8Array[] {
  let offset = 0;
  const values: Uint8Array[] = [];
  while (values.length < count) {
    if (offset + 2 > bytes.length) fail("invalid-envelope");
    const length = (Number(bytes[offset]) << 8) | Number(bytes[offset + 1]);
    offset += 2;
    if (offset + length > bytes.length) fail("invalid-envelope");
    values.push(bytes.slice(offset, offset + length));
    offset += length;
  }
  if (offset !== bytes.length) fail("invalid-envelope");
  return values;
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

function decodeUuid(value: string): Uint8Array {
  if (!uuidPattern.test(value)) fail("invalid-envelope");
  return Uint8Array.from(Buffer.from(value.replaceAll("-", ""), "hex"));
}

function encodeUuid(value: Uint8Array): string {
  if (value.length !== 16) fail("invalid-envelope");
  const hex = Buffer.from(value).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function encodeUnsigned64(value: number): Uint8Array {
  validateSafeInteger(value, "invalid-envelope");
  const output = new Uint8Array(8);
  let remaining = BigInt(value);
  for (let index = 7; index >= 0; index -= 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return output;
}

function decodeUnsigned64(value: Uint8Array): number {
  if (value.length !== 8) fail("invalid-envelope");
  let number = 0n;
  for (const byte of value) number = (number << 8n) | BigInt(byte);
  if (number > BigInt(maximumSafeInteger)) fail("invalid-envelope");
  return Number(number);
}

function isExactVersion(value: Uint8Array): boolean {
  return value.length === 1 && value[0] === 1;
}

function encodeFixed(value: Uint8Array, length: number): string {
  if (value.length !== length) fail("invalid-envelope");
  return encodeCanonicalBase64urlV1(value);
}

function decodeAscii(value: Uint8Array): string {
  let decoded: string;
  try {
    decoded = strictDecoder.decode(value);
  } catch {
    fail("invalid-envelope");
  }
  if (!/^[\x20-\x7e]+$/.test(decoded)) fail("invalid-envelope");
  return decoded;
}

function validateCanonicalOrigin(
  value: string,
  error: EffectivePolicyProtocolError["code"] = "invalid-transport",
): void {
  if (encoder.encode(value).byteLength > 253 || !canonicalOriginPattern.test(value)) fail(error);
  const portSeparator = value.lastIndexOf(":");
  const port = Number(value.slice(portSeparator + 1));
  if (portSeparator > "https://".length && (port === 443 || port > 65_535)) {
    fail(error);
  }
}

function writeCanonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string")
    return JSON.stringify(value);
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) fail("invalid-payload");
    return String(value);
  }
  if (Array.isArray(value)) return `[${value.map(writeCanonicalJson).join(",")}]`;
  if (isRecord(value)) {
    return `{${Object.keys(value)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${writeCanonicalJson(value[key])}`)
      .join(",")}}`;
  }
  fail("invalid-payload");
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function textField(
  value: Record<string, unknown>,
  key: string,
  maximumBytes: number,
  error: EffectivePolicyProtocolError["code"] = "invalid-transport",
): string {
  const text = value[key];
  if (typeof text !== "string" || encoder.encode(text).byteLength > maximumBytes) fail(error);
  return text;
}

function safeIntegerField(
  value: Record<string, unknown>,
  key: string,
  error: EffectivePolicyProtocolError["code"] = "invalid-transport",
): number {
  const number = value[key];
  if (typeof number !== "number") fail(error);
  validateSafeInteger(number, error);
  return number;
}

function validateSafeInteger(value: number, error: EffectivePolicyProtocolError["code"]): void {
  if (!Number.isSafeInteger(value) || value < 0 || value > maximumSafeInteger) fail(error);
}

function exactKeys(
  value: Record<string, unknown>,
  expected: readonly string[],
  error: EffectivePolicyProtocolError["code"] = "invalid-transport",
): void {
  const actual = Object.keys(value).sort();
  const sortedExpected = [...expected].sort();
  if (
    actual.length !== sortedExpected.length ||
    actual.some((key, index) => key !== sortedExpected[index])
  )
    fail(error);
}

function isScalarString(value: string): boolean {
  for (let index = 0; index < value.length; index += 1) {
    const unit = value.charCodeAt(index);
    if (unit >= 0xd800 && unit <= 0xdbff) {
      const next = value.charCodeAt(index + 1);
      if (next < 0xdc00 || next > 0xdfff) return false;
      index += 1;
    } else if (unit >= 0xdc00 && unit <= 0xdfff) {
      return false;
    }
  }
  return true;
}

function fail(code: EffectivePolicyProtocolError["code"]): never {
  throw new EffectivePolicyProtocolError(code);
}
