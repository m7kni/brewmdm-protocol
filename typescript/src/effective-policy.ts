import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  encodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "./device-authentication.js";
import {
  effectivePolicyProtocolLimitsV2,
  effectivePolicyProtocolSchemaConstraintsV2,
  effectivePolicyProtocolSchemaIdsV2,
  effectivePolicyProtocolSchemaPatternsV2,
} from "./effective-policy-generated.js";
import type {
  EffectivePolicyAdmissionV2,
  EffectivePolicyBundleV2,
  EffectivePolicyPayloadV2,
  EffectivePolicySectionV2,
  EffectivePolicySignatureV2,
  PolicyTrustBootstrapV2,
  PolicyTrustTransitionV2,
} from "./effective-policy-generated.js";

export const effectivePolicyDomainV2 = "brewmdm.effective-policy";
export const policyTrustBootstrapDomainV2 = "brewmdm.policy-trust-bootstrap";
export const policyTrustTransitionDomainV2 = "brewmdm.policy-trust-transition";
export const policyTrustTransitionProofDomainV2 = "brewmdm.policy-trust-transition-proof";

export { effectivePolicyProtocolLimitsV2, effectivePolicyProtocolSchemaIdsV2 };
export type {
  EffectivePolicyAdmissionV2,
  EffectivePolicyBundleV2,
  EffectivePolicyPayloadV2,
  EffectivePolicySectionV2,
  EffectivePolicySignatureV2,
  PolicyTrustBootstrapV2,
  PolicyTrustTransitionV2,
};

export interface EffectivePolicySignedEnvelopeV2 {
  readonly protocolVersion: 2;
  readonly instanceId: string;
  readonly deviceId: string;
  readonly baselineRevision: number;
  readonly effectiveRevision: number;
  readonly signingKeyEpoch: number;
  readonly issuedAt: number;
  readonly canonicalPayloadSha256: string;
  readonly canonicalPayloadLength: number;
}

export interface EffectivePolicyTrustContextV2 {
  readonly instanceId: string;
  readonly deviceId: string;
  readonly signingKeyEpoch: number;
  readonly policyRootPublicKey: string;
  readonly policyRootFingerprint: string;
}

export interface PolicyTrustBootstrapContextV2 {
  readonly instanceId: string;
  readonly deviceId: string;
  readonly deviceKeyFingerprint: string;
  readonly deviceAuthorityVersion: number;
  readonly canonicalOrigin: string;
  readonly policyKeyEpoch: number;
}

export interface PolicyTrustTransitionContextV2 {
  readonly instanceId: string;
  readonly currentKeyEpoch: number;
  readonly currentKeyFingerprint: string;
}

export interface EffectivePolicyEvaluationInputV2 {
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

export interface EffectivePolicySectionEvaluationV2 {
  readonly missingRequired: readonly string[];
  readonly prohibitedPresent: readonly string[];
  readonly deniedRequested: readonly string[];
}

export interface EffectivePolicyEvaluationV2 {
  readonly formulae: EffectivePolicySectionEvaluationV2;
  readonly casks: EffectivePolicySectionEvaluationV2;
  readonly localPathDenied: boolean;
}

export type PolicyPackageKindV2 = "formula" | "cask";

export interface PolicyPackageEvaluationInputV2 {
  readonly kind: PolicyPackageKindV2;
  readonly identity: string | null;
  readonly isLocalPath: boolean;
}

export type PolicyPackageAdmissionV2 = "admitted" | "denied";

export interface EffectivePolicyAcceptedStateV2 {
  readonly signingKeyEpoch: number;
  readonly baselineRevision: number;
  readonly effectiveRevision: number;
  readonly authenticatedEnvelopeDigest: string;
  readonly canonicalPayloadSha256: string;
}

export type EffectivePolicyMonotonicityV2 = "accept" | "retry";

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
const maximumIngressBytes = effectivePolicyProtocolLimitsV2.outerIngressBytes;
const maximumCanonicalPayloadBytes = effectivePolicyProtocolLimitsV2.canonicalPayloadBytes;
const maximumDepth = effectivePolicyProtocolLimitsV2.nestingDepth;
const maximumNodes = effectivePolicyProtocolLimitsV2.aggregateJsonNodes;
const maximumSafeInteger = effectivePolicyProtocolLimitsV2.maximumSafeInteger;
const maximumFrameBytes = 2 ** (effectivePolicyProtocolLimitsV2.frameLengthBytes * 8) - 1;
const effectivePolicyUuidPattern = new RegExp(
  effectivePolicyProtocolSchemaPatternsV2.effectivePolicyUuid,
);
const effectivePolicyPackageIdentityPattern = new RegExp(
  effectivePolicyProtocolSchemaPatternsV2.effectivePolicyPackageIdentity,
);
const effectivePolicySpdxLicenceIdentifierPattern = new RegExp(
  effectivePolicyProtocolSchemaPatternsV2.effectivePolicySpdxLicenceIdentifier,
);
const effectivePolicyTapIdentityPattern = new RegExp(
  effectivePolicyProtocolSchemaPatternsV2.effectivePolicyTapIdentity,
);
const policyTrustBootstrapCanonicalOriginPattern = new RegExp(
  effectivePolicyProtocolSchemaPatternsV2.policyTrustBootstrapCanonicalOrigin,
);
const effectivePolicyAdministratorContactEmailPattern = new RegExp(
  effectivePolicyProtocolSchemaPatternsV2.effectivePolicyAdministratorContactEmail,
);
const effectivePolicyUpgradeSafetyBlockingProcessPattern = new RegExp(
  effectivePolicyProtocolSchemaPatternsV2.effectivePolicyUpgradeSafetyBlockingProcessIdentifier,
);
const effectivePolicyUpgradeSafetyTimeZonePattern = new RegExp(
  effectivePolicyProtocolSchemaPatternsV2.effectivePolicyUpgradeSafetyTimeZone,
);

export function canonicalizeEffectivePolicyPayloadV2(
  payload: EffectivePolicyPayloadV2,
): Uint8Array {
  validatePayload(payload);
  const bytes = encoder.encode(writeCanonicalJson(payload));
  if (bytes.byteLength > maximumCanonicalPayloadBytes) fail("limit-exceeded");
  return bytes;
}

export function decodeEffectivePolicyTransportV2(bytes: Uint8Array): EffectivePolicyBundleV2 {
  const value = decodeRawJson(bytes);
  validateEffectivePolicyBundle(value);
  return value as EffectivePolicyBundleV2;
}

export function decodeEffectivePolicyPayloadV2(bytes: Uint8Array): EffectivePolicyPayloadV2 {
  const value = decodeRawJson(bytes);
  validatePayload(value);
  return value as unknown as EffectivePolicyPayloadV2;
}

export function decodePolicyTrustBootstrapTransportV2(bytes: Uint8Array): PolicyTrustBootstrapV2 {
  const value = decodeRawJson(bytes);
  validateBootstrap(value);
  return value as PolicyTrustBootstrapV2;
}

export function decodePolicyTrustTransitionTransportV2(bytes: Uint8Array): PolicyTrustTransitionV2 {
  const value = decodeRawJson(bytes);
  validateTransition(value);
  return value as PolicyTrustTransitionV2;
}

export function buildEffectivePolicySignedBytesV2(bundle: EffectivePolicyBundleV2): Uint8Array {
  validateEffectivePolicyBundle(bundle);
  return buildEffectivePolicySignedBytesFromEnvelope(bundle);
}

export function parseEffectivePolicySignedBytesV2(
  bytes: Uint8Array,
): EffectivePolicySignedEnvelopeV2 {
  const frames = parseFrames(bytes, effectivePolicyProtocolLimitsV2.effectivePolicySignedFrames);
  const frame = (index: number): Uint8Array => {
    const value = frames[index];
    if (value === undefined) fail("invalid-envelope");
    return value;
  };
  if (decodeAscii(frame(0)) !== effectivePolicyDomainV2 || !isExactVersion(frame(1))) {
    fail("invalid-envelope");
  }
  const envelope: EffectivePolicySignedEnvelopeV2 = {
    protocolVersion: 2,
    instanceId: encodeUuid(frame(2)),
    deviceId: encodeUuid(frame(3)),
    baselineRevision: decodeUnsigned64(frame(4)),
    effectiveRevision: decodeUnsigned64(frame(5)),
    signingKeyEpoch: decodeUnsigned64(frame(6)),
    issuedAt: decodeUnsigned64(frame(7)),
    canonicalPayloadSha256: encodeFixed(
      frame(8),
      effectivePolicyProtocolLimitsV2.payloadDigestBytes,
    ),
    canonicalPayloadLength: decodeUnsigned64(frame(9)),
  };
  validateSignedEnvelope(envelope);
  return envelope;
}

export function verifyEffectivePolicySignatureV2(
  publicKey: string,
  signature: string,
  bundle: EffectivePolicyBundleV2,
): boolean {
  return verifySignature(publicKey, signature, buildEffectivePolicySignedBytesV2(bundle));
}

export function verifyEffectivePolicyBundleV2(
  trust: EffectivePolicyTrustContextV2,
  bundle: EffectivePolicyBundleV2,
): boolean {
  try {
    validateEffectivePolicyTrustContext(trust);
    validateEffectivePolicyBundle(bundle);
    if (
      bundle.instanceId !== trust.instanceId ||
      bundle.deviceId !== trust.deviceId ||
      bundle.signingKeyEpoch !== trust.signingKeyEpoch
    ) {
      return false;
    }
    const signature = bundle.signatures.find(({ epoch }) => epoch === trust.signingKeyEpoch);
    return (
      signature !== undefined &&
      verifyEffectivePolicySignatureV2(trust.policyRootPublicKey, signature.signature, bundle)
    );
  } catch {
    return false;
  }
}

export function authenticatedEffectivePolicyEnvelopeDigestV2(
  bundle: EffectivePolicyBundleV2,
): string {
  validateEffectivePolicyBundle(bundle);
  return createHash("sha256")
    .update(buildEffectivePolicySignedBytesV2(bundle))
    .update(encoder.encode(writeCanonicalJson(bundle.signatures)))
    .digest("base64url");
}

export function validateEffectivePolicyMonotonicityV2(
  bundle: EffectivePolicyBundleV2,
  current: EffectivePolicyAcceptedStateV2 | undefined,
): EffectivePolicyMonotonicityV2 {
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
    authenticatedEffectivePolicyEnvelopeDigestV2(bundle) !== current.authenticatedEnvelopeDigest ||
    bundle.canonicalPayloadSha256 !== current.canonicalPayloadSha256
  ) {
    fail("equivocation");
  }
  return "retry";
}

export function evaluateEffectivePolicyV2(
  payload: EffectivePolicyPayloadV2,
  input: EffectivePolicyEvaluationInputV2,
): EffectivePolicyEvaluationV2 {
  validatePayload(payload);
  return Object.freeze({
    formulae: evaluateSection(payload.formulae, input.installed.formulae, input.requested.formulae),
    casks: evaluateSection(payload.casks, input.installed.casks, input.requested.casks),
    localPathDenied: input.localPathInstall,
  });
}

export function evaluateEffectivePolicyPackageV2(
  payload: EffectivePolicyPayloadV2,
  input: PolicyPackageEvaluationInputV2,
): PolicyPackageAdmissionV2 {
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

export function evaluateEffectivePolicyResolvedCollectionV2(
  payload: EffectivePolicyPayloadV2,
  inputs: readonly PolicyPackageEvaluationInputV2[],
): readonly PolicyPackageAdmissionV2[] {
  if (!Array.isArray(inputs)) fail("invalid-evaluation-input");
  return Object.freeze(inputs.map((input) => evaluateEffectivePolicyPackageV2(payload, input)));
}

export function buildPolicyTrustBootstrapSignedBytesV2(
  bootstrap: PolicyTrustBootstrapV2,
): Uint8Array {
  validateBootstrap(bootstrap);
  return concatenateFrames([
    encoder.encode(policyTrustBootstrapDomainV2),
    Uint8Array.of(2),
    decodeUuid(bootstrap.instanceId),
    decodeUuid(bootstrap.deviceId),
    decodeCanonicalBase64urlV1(
      bootstrap.deviceKeyFingerprint,
      effectivePolicyProtocolLimitsV2.payloadDigestBytes,
    ),
    encodeUnsigned64(bootstrap.deviceAuthorityVersion),
    encoder.encode(bootstrap.canonicalOrigin),
    encodeUnsigned64(bootstrap.policyKeyEpoch),
    validateP256PublicKeyV1(bootstrap.policyRootPublicKey),
    decodeCanonicalBase64urlV1(
      bootstrap.policyRootFingerprint,
      effectivePolicyProtocolLimitsV2.payloadDigestBytes,
    ),
  ]);
}

export function verifyPolicyTrustBootstrapSignatureV2(bootstrap: PolicyTrustBootstrapV2): boolean {
  return verifySignature(
    bootstrap.policyRootPublicKey,
    bootstrap.signature,
    buildPolicyTrustBootstrapSignedBytesV2(bootstrap),
  );
}

export function validatePolicyTrustBootstrapV2(
  bootstrap: PolicyTrustBootstrapV2,
  expected: PolicyTrustBootstrapContextV2,
): void {
  validateBootstrap(bootstrap);
  validateBootstrapContext(expected);
  for (const field of [
    "instanceId",
    "deviceId",
    "deviceKeyFingerprint",
    "deviceAuthorityVersion",
    "canonicalOrigin",
    "policyKeyEpoch",
  ] as const) {
    if (bootstrap[field] !== expected[field]) fail("context-mismatch");
  }
}

export function buildPolicyTrustTransitionSignedBytesV2(
  transition: PolicyTrustTransitionV2,
): Uint8Array {
  validateTransition(transition);
  return buildTransitionBytes(policyTrustTransitionDomainV2, transition);
}

export function buildPolicyTrustTransitionNewKeyProofBytesV2(
  transition: PolicyTrustTransitionV2,
): Uint8Array {
  validateTransition(transition);
  return buildTransitionBytes(policyTrustTransitionProofDomainV2, transition);
}

export function verifyPolicyTrustTransitionV2(
  currentPolicyRootPublicKey: string,
  transition: PolicyTrustTransitionV2,
): boolean {
  try {
    validateTransition(transition);
    if (
      computePolicyKeyFingerprintV2(currentPolicyRootPublicKey) !== transition.currentKeyFingerprint
    )
      return false;
    return (
      verifySignature(
        currentPolicyRootPublicKey,
        transition.rootSignature,
        buildPolicyTrustTransitionSignedBytesV2(transition),
      ) &&
      verifySignature(
        transition.nextPolicyRootPublicKey,
        transition.newKeyProof,
        buildPolicyTrustTransitionNewKeyProofBytesV2(transition),
      )
    );
  } catch {
    return false;
  }
}

export function validatePolicyTrustTransitionV2(
  transition: PolicyTrustTransitionV2,
  expected: PolicyTrustTransitionContextV2,
): void {
  validateTransition(transition);
  validateTransitionContext(expected);
  if (
    transition.instanceId !== expected.instanceId ||
    transition.currentKeyEpoch !== expected.currentKeyEpoch ||
    transition.currentKeyFingerprint !== expected.currentKeyFingerprint
  ) {
    fail("context-mismatch");
  }
}

export function computePolicyKeyFingerprintV2(publicKey: string): string {
  return createHash("sha256").update(validateP256PublicKeyV1(publicKey)).digest("base64url");
}

function buildEffectivePolicySignedBytesFromEnvelope(
  envelope: EffectivePolicySignedEnvelopeV2,
): Uint8Array {
  validateSignedEnvelope(envelope);
  return concatenateFrames([
    encoder.encode(effectivePolicyDomainV2),
    Uint8Array.of(2),
    decodeUuid(envelope.instanceId),
    decodeUuid(envelope.deviceId),
    encodeUnsigned64(envelope.baselineRevision),
    encodeUnsigned64(envelope.effectiveRevision),
    encodeUnsigned64(envelope.signingKeyEpoch),
    encodeUnsigned64(envelope.issuedAt),
    decodeCanonicalBase64urlV1(
      envelope.canonicalPayloadSha256,
      effectivePolicyProtocolLimitsV2.payloadDigestBytes,
    ),
    encodeUnsigned64(envelope.canonicalPayloadLength),
  ]);
}

function buildTransitionBytes(domain: string, transition: PolicyTrustTransitionV2): Uint8Array {
  return concatenateFrames([
    encoder.encode(domain),
    Uint8Array.of(2),
    decodeUuid(transition.instanceId),
    encodeUnsigned64(transition.currentKeyEpoch),
    decodeCanonicalBase64urlV1(
      transition.currentKeyFingerprint,
      effectivePolicyProtocolLimitsV2.payloadDigestBytes,
    ),
    encodeUnsigned64(transition.nextKeyEpoch),
    validateP256PublicKeyV1(transition.nextPolicyRootPublicKey),
    decodeCanonicalBase64urlV1(
      transition.nextKeyFingerprint,
      effectivePolicyProtocolLimitsV2.payloadDigestBytes,
    ),
    encoder.encode(transition.schemaRevision),
  ]);
}

function evaluateSection(
  section: EffectivePolicySectionV2,
  installed: readonly string[],
  requested: readonly string[],
): EffectivePolicySectionEvaluationV2 {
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

function validateEffectivePolicyBundle(value: unknown): asserts value is EffectivePolicyBundleV2 {
  if (!isRecord(value)) fail("invalid-transport");
  exactKeys(value, [
    "schemaId",
    "protocolVersion",
    "instanceId",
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
  if (value.schemaId !== "urn:brewmdm:protocol:effective-policy:v2" || value.protocolVersion !== 2)
    fail("invalid-transport");
  decodeUuid(textField(value, "instanceId", effectivePolicyProtocolLimitsV2.uuidTextBytes));
  decodeUuid(textField(value, "deviceId", effectivePolicyProtocolLimitsV2.uuidTextBytes));
  for (const field of ["baselineRevision", "effectiveRevision", "signingKeyEpoch", "issuedAt"])
    safeIntegerField(value, field);
  const canonicalPayloadLength = safeIntegerField(value, "canonicalPayloadLength");
  if (
    canonicalPayloadLength >
    effectivePolicyProtocolSchemaConstraintsV2.effectivePolicyCanonicalPayloadLengthMaximum
  )
    fail("invalid-transport");
  validatePayload(value.payload);
  const canonicalPayload = canonicalizeEffectivePolicyPayloadV2(value.payload);
  if (
    canonicalPayloadLength !== canonicalPayload.byteLength ||
    value.canonicalPayloadSha256 !==
      createHash("sha256").update(canonicalPayload).digest("base64url")
  ) {
    fail("invalid-transport");
  }
  decodeCanonicalBase64urlV1(
    textField(
      value,
      "canonicalPayloadSha256",
      effectivePolicyProtocolLimitsV2.base64url32TextBytes,
    ),
    effectivePolicyProtocolLimitsV2.payloadDigestBytes,
  );
  validateSignatures(value.signatures, Number(value.signingKeyEpoch));
}

function validateSignedEnvelope(value: unknown): asserts value is EffectivePolicySignedEnvelopeV2 {
  if (!isRecord(value)) fail("invalid-envelope");
  if (value.protocolVersion !== 2) fail("invalid-envelope");
  decodeUuid(textField(value, "instanceId", effectivePolicyProtocolLimitsV2.uuidTextBytes));
  decodeUuid(textField(value, "deviceId", effectivePolicyProtocolLimitsV2.uuidTextBytes));
  for (const field of ["baselineRevision", "effectiveRevision", "signingKeyEpoch", "issuedAt"])
    safeIntegerField(value, field, "invalid-envelope");
  const canonicalPayloadLength = safeIntegerField(
    value,
    "canonicalPayloadLength",
    "invalid-envelope",
  );
  if (
    canonicalPayloadLength >
    effectivePolicyProtocolSchemaConstraintsV2.effectivePolicyCanonicalPayloadLengthMaximum
  )
    fail("invalid-envelope");
  decodeCanonicalBase64urlV1(
    textField(
      value,
      "canonicalPayloadSha256",
      effectivePolicyProtocolLimitsV2.base64url32TextBytes,
      "invalid-envelope",
    ),
    effectivePolicyProtocolLimitsV2.payloadDigestBytes,
  );
}

function validateSignatures(value: unknown, currentEpoch: number): void {
  if (
    !Array.isArray(value) ||
    value.length === 0 ||
    value.length > effectivePolicyProtocolLimitsV2.maximumSignatures
  )
    fail("invalid-transport");
  let previous = -1;
  for (const entry of value) {
    if (!isRecord(entry)) fail("invalid-transport");
    exactKeys(entry, ["epoch", "signature"]);
    const epoch = safeIntegerField(entry, "epoch");
    if (epoch <= previous || epoch > currentEpoch) fail("invalid-transport");
    validateP1363SignatureV1(
      textField(entry, "signature", effectivePolicyProtocolLimitsV2.p1363SignatureTextBytes),
    );
    previous = epoch;
  }
  if (previous !== currentEpoch) fail("invalid-transport");
}

function validatePayload(value: unknown): asserts value is EffectivePolicyPayloadV2 {
  if (!isRecord(value)) fail("invalid-payload");
  exactOptionalKeys(
    value,
    ["schemaRevision", "formulae", "casks"],
    [
      "forbiddenLicences",
      "forbiddenPackages",
      "allowedTaps",
      "administratorContact",
      "upgradeSafety",
    ],
  );
  if (value.schemaRevision !== "brewmdm.effective-policy/v2") fail("invalid-payload");
  validateSection(value.formulae);
  validateSection(value.casks);
  if (Object.hasOwn(value, "forbiddenLicences")) forbiddenLicenceList(value.forbiddenLicences);
  if (Object.hasOwn(value, "forbiddenPackages")) forbiddenPackageList(value.forbiddenPackages);
  if (Object.hasOwn(value, "allowedTaps")) allowedTapList(value.allowedTaps);
  if (Object.hasOwn(value, "administratorContact"))
    administratorContact(value.administratorContact);
  if (Object.hasOwn(value, "upgradeSafety")) upgradeSafety(value.upgradeSafety);
}

function upgradeSafety(value: unknown): void {
  if (!isRecord(value)) fail("invalid-payload");
  exactKeys(value, ["quietHours", "packages"], "invalid-payload");
  if (!isRecord(value.quietHours)) fail("invalid-payload");
  exactKeys(value.quietHours, ["startMinute", "endMinute", "timeZone"], "invalid-payload");
  if (
    !Number.isSafeInteger(value.quietHours.startMinute) ||
    Number(value.quietHours.startMinute) < 0 ||
    Number(value.quietHours.startMinute) >
      effectivePolicyProtocolLimitsV2.upgradeSafetyMinuteOfDayMaximum ||
    !Number.isSafeInteger(value.quietHours.endMinute) ||
    Number(value.quietHours.endMinute) < 0 ||
    Number(value.quietHours.endMinute) >
      effectivePolicyProtocolLimitsV2.upgradeSafetyMinuteOfDayMaximum ||
    typeof value.quietHours.timeZone !== "string" ||
    !effectivePolicyUpgradeSafetyTimeZonePattern.test(value.quietHours.timeZone)
  )
    fail("invalid-payload");
  if (
    !Array.isArray(value.packages) ||
    value.packages.length > effectivePolicyProtocolLimitsV2.upgradeSafetyPackageEntries
  )
    fail("invalid-payload");
  let previous = "";
  for (const entry of value.packages) {
    if (!isRecord(entry)) fail("invalid-payload");
    exactKeys(
      entry,
      [
        "package",
        "targetVersion",
        "upgradeRequirementId",
        "deadlineAt",
        "blockingBehavior",
        "blockingProcesses",
      ],
      "invalid-payload",
    );
    if (!isRecord(entry.package)) fail("invalid-payload");
    exactKeys(entry.package, ["kind", "identity"], "invalid-payload");
    if (
      (entry.package.kind !== "formula" && entry.package.kind !== "cask") ||
      typeof entry.package.identity !== "string"
    )
      fail("invalid-payload");
    validateIdentity(entry.package.identity);
    const key = `${entry.package.kind}\0${entry.package.identity}`;
    if (
      key <= previous ||
      typeof entry.targetVersion !== "string" ||
      encoder.encode(entry.targetVersion).byteLength === 0 ||
      encoder.encode(entry.targetVersion).byteLength >
        effectivePolicyProtocolLimitsV2.upgradeSafetyTargetVersionUtf8Bytes ||
      typeof entry.upgradeRequirementId !== "string" ||
      !effectivePolicyUuidPattern.test(entry.upgradeRequirementId) ||
      (entry.deadlineAt !== null &&
        (!Number.isSafeInteger(entry.deadlineAt) ||
          Number(entry.deadlineAt) < 0 ||
          Number(entry.deadlineAt) > effectivePolicyProtocolLimitsV2.maximumSafeInteger)) ||
      typeof entry.blockingBehavior !== "string" ||
      !["defer", "notify-then-proceed", "proceed"].includes(entry.blockingBehavior) ||
      !Array.isArray(entry.blockingProcesses) ||
      entry.blockingProcesses.length >
        effectivePolicyProtocolLimitsV2.blockingProcessIdentifiersPerPackage ||
      (entry.blockingBehavior === "defer" && entry.blockingProcesses.length === 0)
    )
      fail("invalid-payload");
    let previousBlocker = "";
    for (const process of entry.blockingProcesses) {
      if (!isRecord(process)) fail("invalid-payload");
      exactKeys(process, ["kind", "value"], "invalid-payload");
      if (
        process.kind !== "bundle-identifier" ||
        typeof process.value !== "string" ||
        encoder.encode(process.value).byteLength >
          effectivePolicyProtocolLimitsV2.blockingProcessIdentifierUtf8Bytes ||
        !effectivePolicyUpgradeSafetyBlockingProcessPattern.test(process.value) ||
        process.value <= previousBlocker
      )
        fail("invalid-payload");
      previousBlocker = process.value;
    }
    previous = key;
  }
}

function administratorContact(value: unknown): void {
  if (!isRecord(value)) fail("invalid-payload");
  exactKeys(value, ["email"], "invalid-payload");
  const email = value.email;
  if (
    typeof email !== "string" ||
    encoder.encode(email).byteLength >
      effectivePolicyProtocolSchemaConstraintsV2.effectivePolicyAdministratorContactEmailMaxLength ||
    !effectivePolicyAdministratorContactEmailPattern.test(email)
  )
    fail("invalid-payload");
}

function forbiddenLicenceList(value: unknown): void {
  if (
    !Array.isArray(value) ||
    value.length > effectivePolicyProtocolLimitsV2.forbiddenLicenceEntries
  )
    fail("invalid-payload");
  let previous: string | undefined;
  for (const identifier of value) {
    if (
      typeof identifier !== "string" ||
      encoder.encode(identifier).byteLength >
        effectivePolicyProtocolSchemaConstraintsV2.effectivePolicyForbiddenLicenceIdentifierMaxLength ||
      !effectivePolicySpdxLicenceIdentifierPattern.test(identifier) ||
      (previous !== undefined &&
        Buffer.compare(Buffer.from(previous), Buffer.from(identifier)) >= 0)
    )
      fail("invalid-payload");
    previous = identifier;
  }
}

function forbiddenPackageList(value: unknown): void {
  if (
    !Array.isArray(value) ||
    value.length > effectivePolicyProtocolLimitsV2.forbiddenPackageEntries
  )
    fail("invalid-payload");
  let previous: string | undefined;
  for (const entry of value) {
    if (!isRecord(entry)) fail("invalid-payload");
    exactKeys(entry, ["kind", "identity"], "invalid-payload");
    if ((entry.kind !== "formula" && entry.kind !== "cask") || typeof entry.identity !== "string")
      fail("invalid-payload");
    validateIdentity(entry.identity);
    const key = `${entry.kind}\0${entry.identity}`;
    if (previous !== undefined && key <= previous) fail("invalid-payload");
    previous = key;
  }
}

function allowedTapList(value: unknown): void {
  if (!Array.isArray(value) || value.length > effectivePolicyProtocolLimitsV2.allowedTapsEntries)
    fail("invalid-payload");
  let previous: string | undefined;
  for (const tap of value) {
    if (
      typeof tap !== "string" ||
      encoder.encode(tap).byteLength >
        effectivePolicyProtocolSchemaConstraintsV2.effectivePolicyAllowedTapMaxLength ||
      !effectivePolicyTapIdentityPattern.test(tap) ||
      (previous !== undefined && Buffer.compare(Buffer.from(previous), Buffer.from(tap)) >= 0)
    )
      fail("invalid-payload");
    previous = tap;
  }
}

function validateSection(value: unknown): asserts value is EffectivePolicySectionV2 {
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
  if (!Array.isArray(value) || value.length > effectivePolicyProtocolLimitsV2.policySectionEntries)
    fail("invalid-payload");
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
  if (
    encoder.encode(value).byteLength >
      effectivePolicyProtocolSchemaConstraintsV2.effectivePolicyPackageIdentityMaxLength ||
    !effectivePolicyPackageIdentityPattern.test(value)
  )
    fail("invalid-payload");
}

function validateBootstrap(value: unknown): asserts value is PolicyTrustBootstrapV2 {
  if (!isRecord(value)) fail("invalid-transport");
  exactKeys(value, [
    "schemaId",
    "protocolVersion",
    "instanceId",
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
    value.schemaId !== "urn:brewmdm:protocol:policy-trust-bootstrap:v2" ||
    value.protocolVersion !== 2
  )
    fail("invalid-transport");
  decodeUuid(textField(value, "instanceId", effectivePolicyProtocolLimitsV2.uuidTextBytes));
  decodeUuid(textField(value, "deviceId", effectivePolicyProtocolLimitsV2.uuidTextBytes));
  decodeCanonicalBase64urlV1(
    textField(value, "deviceKeyFingerprint", effectivePolicyProtocolLimitsV2.base64url32TextBytes),
    effectivePolicyProtocolLimitsV2.payloadDigestBytes,
  );
  safeIntegerField(value, "deviceAuthorityVersion");
  validateCanonicalOrigin(
    textField(value, "canonicalOrigin", effectivePolicyProtocolLimitsV2.canonicalOriginUtf8Bytes),
  );
  safeIntegerField(value, "policyKeyEpoch");
  const root = textField(
    value,
    "policyRootPublicKey",
    effectivePolicyProtocolLimitsV2.p256PublicKeyTextBytes,
  );
  validateP256PublicKeyV1(root);
  if (computePolicyKeyFingerprintV2(root) !== value.policyRootFingerprint)
    fail("invalid-transport");
  decodeCanonicalBase64urlV1(
    textField(value, "policyRootFingerprint", effectivePolicyProtocolLimitsV2.base64url32TextBytes),
    effectivePolicyProtocolLimitsV2.payloadDigestBytes,
  );
  validateP1363SignatureV1(
    textField(value, "signature", effectivePolicyProtocolLimitsV2.p1363SignatureTextBytes),
  );
}

function validateBootstrapContext(value: PolicyTrustBootstrapContextV2): void {
  decodeUuid(value.instanceId);
  decodeUuid(value.deviceId);
  decodeCanonicalBase64urlV1(
    value.deviceKeyFingerprint,
    effectivePolicyProtocolLimitsV2.payloadDigestBytes,
  );
  validateSafeInteger(value.deviceAuthorityVersion, "context-mismatch");
  validateCanonicalOrigin(value.canonicalOrigin, "context-mismatch");
  validateSafeInteger(value.policyKeyEpoch, "context-mismatch");
}

function validateTransition(value: unknown): asserts value is PolicyTrustTransitionV2 {
  if (!isRecord(value)) fail("invalid-transport");
  exactKeys(value, [
    "schemaId",
    "protocolVersion",
    "instanceId",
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
    value.schemaId !== "urn:brewmdm:protocol:policy-trust-transition:v2" ||
    value.protocolVersion !== 2
  )
    fail("invalid-transport");
  decodeUuid(textField(value, "instanceId", effectivePolicyProtocolLimitsV2.uuidTextBytes));
  const currentEpoch = safeIntegerField(value, "currentKeyEpoch");
  const nextEpoch = safeIntegerField(value, "nextKeyEpoch");
  if (nextEpoch !== currentEpoch + 1) fail("invalid-transport");
  const currentKeyFingerprint = textField(
    value,
    "currentKeyFingerprint",
    effectivePolicyProtocolLimitsV2.base64url32TextBytes,
  );
  decodeCanonicalBase64urlV1(
    currentKeyFingerprint,
    effectivePolicyProtocolLimitsV2.payloadDigestBytes,
  );
  const nextKey = textField(
    value,
    "nextPolicyRootPublicKey",
    effectivePolicyProtocolLimitsV2.p256PublicKeyTextBytes,
  );
  validateP256PublicKeyV1(nextKey);
  const nextKeyFingerprint = textField(
    value,
    "nextKeyFingerprint",
    effectivePolicyProtocolLimitsV2.base64url32TextBytes,
  );
  if (computePolicyKeyFingerprintV2(nextKey) !== nextKeyFingerprint) fail("invalid-transport");
  decodeCanonicalBase64urlV1(
    nextKeyFingerprint,
    effectivePolicyProtocolLimitsV2.payloadDigestBytes,
  );
  if (nextKeyFingerprint === currentKeyFingerprint) fail("invalid-transport");
  if (value.schemaRevision !== "brewmdm.policy-trust-transition/v2") fail("invalid-transport");
  validateP1363SignatureV1(
    textField(value, "rootSignature", effectivePolicyProtocolLimitsV2.p1363SignatureTextBytes),
  );
  validateP1363SignatureV1(
    textField(value, "newKeyProof", effectivePolicyProtocolLimitsV2.p1363SignatureTextBytes),
  );
}

function validateTransitionContext(value: PolicyTrustTransitionContextV2): void {
  decodeUuid(value.instanceId);
  validateSafeInteger(value.currentKeyEpoch, "context-mismatch");
  decodeCanonicalBase64urlV1(
    value.currentKeyFingerprint,
    effectivePolicyProtocolLimitsV2.payloadDigestBytes,
  );
}

function validateEffectivePolicyTrustContext(value: EffectivePolicyTrustContextV2): void {
  if (!isRecord(value)) fail("context-mismatch");
  decodeUuid(
    textField(
      value,
      "instanceId",
      effectivePolicyProtocolLimitsV2.uuidTextBytes,
      "context-mismatch",
    ),
  );
  decodeUuid(
    textField(value, "deviceId", effectivePolicyProtocolLimitsV2.uuidTextBytes, "context-mismatch"),
  );
  const signingKeyEpoch = safeIntegerField(value, "signingKeyEpoch", "context-mismatch");
  const policyRootPublicKey = textField(
    value,
    "policyRootPublicKey",
    effectivePolicyProtocolLimitsV2.p256PublicKeyTextBytes,
    "context-mismatch",
  );
  validateP256PublicKeyV1(policyRootPublicKey);
  const policyRootFingerprint = textField(
    value,
    "policyRootFingerprint",
    effectivePolicyProtocolLimitsV2.base64url32TextBytes,
    "context-mismatch",
  );
  decodeCanonicalBase64urlV1(
    policyRootFingerprint,
    effectivePolicyProtocolLimitsV2.payloadDigestBytes,
  );
  if (
    computePolicyKeyFingerprintV2(policyRootPublicKey) !== policyRootFingerprint ||
    signingKeyEpoch < 0
  ) {
    fail("context-mismatch");
  }
}

function validatePackageEvaluationInput(
  value: unknown,
): asserts value is PolicyPackageEvaluationInputV2 {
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
        y: encodeCanonicalBase64urlV1(
          point.subarray(
            1 + (effectivePolicyProtocolLimitsV2.publicKeyBytes - 1) / 2,
            effectivePolicyProtocolLimitsV2.publicKeyBytes,
          ),
        ),
      },
      format: "jwk",
    });
    return verify("sha256", signedBytes, { key, dsaEncoding: "ieee-p1363" }, signatureBytes);
  } catch {
    return false;
  }
}

function decodeRawJson(bytes: Uint8Array): Record<string, unknown> {
  if (bytes.byteLength > maximumIngressBytes) fail("limit-exceeded");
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
    const number = /^(?:0|[1-9][0-9]*)/.exec(this.text.slice(this.index));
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
      const start = this.index;
      const key = this.string();
      if (this.text.slice(start, this.index).includes("\\")) fail("invalid-json");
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
    if (value.length > maximumFrameBytes) fail("invalid-envelope");
    output[offset] = value.length >>> 8;
    output[offset + 1] = value.length & 0xff;
    output.set(value, offset + 2);
    offset += 2 + value.length;
  }
  return output;
}

function decodeUuid(value: string): Uint8Array {
  if (!effectivePolicyUuidPattern.test(value)) fail("invalid-envelope");
  return Uint8Array.from(Buffer.from(value.replaceAll("-", ""), "hex"));
}

function encodeUuid(value: Uint8Array): string {
  if (value.length !== effectivePolicyProtocolLimitsV2.uuidBytes) fail("invalid-envelope");
  const hex = Buffer.from(value).toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

function encodeUnsigned64(value: number): Uint8Array {
  validateSafeInteger(value, "invalid-envelope");
  const output = new Uint8Array(effectivePolicyProtocolLimitsV2.unsignedIntegerFrameBytes);
  let remaining = BigInt(value);
  for (let index = 7; index >= 0; index -= 1) {
    output[index] = Number(remaining & 0xffn);
    remaining >>= 8n;
  }
  return output;
}

function decodeUnsigned64(value: Uint8Array): number {
  if (value.length !== effectivePolicyProtocolLimitsV2.unsignedIntegerFrameBytes)
    fail("invalid-envelope");
  let number = 0n;
  for (const byte of value) number = (number << 8n) | BigInt(byte);
  if (number > BigInt(maximumSafeInteger)) fail("invalid-envelope");
  return Number(number);
}

function isExactVersion(value: Uint8Array): boolean {
  return value.length === 1 && value[0] === 2;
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

/** Applies the bootstrap schema's origin grammar and limits without normalising the value. */
export function isCanonicalHttpsOriginV2(value: string): boolean {
  try {
    validateCanonicalOrigin(value);
    return true;
  } catch {
    return false;
  }
}

function validateCanonicalOrigin(
  value: string,
  error: EffectivePolicyProtocolError["code"] = "invalid-transport",
): void {
  if (
    encoder.encode(value).byteLength >
      effectivePolicyProtocolSchemaConstraintsV2.policyTrustBootstrapCanonicalOriginMaxLength ||
    !policyTrustBootstrapCanonicalOriginPattern.test(value)
  )
    fail(error);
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

function exactOptionalKeys(
  value: Record<string, unknown>,
  required: readonly string[],
  optional: readonly string[],
): void {
  for (const key of required) if (!Object.hasOwn(value, key)) fail("invalid-payload");
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) if (!allowed.has(key)) fail("invalid-payload");
}

function isScalarString(value: string): boolean {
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

function fail(code: EffectivePolicyProtocolError["code"]): never {
  throw new EffectivePolicyProtocolError(code);
}
