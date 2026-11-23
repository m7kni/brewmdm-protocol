import { createHash, createPublicKey, verify } from "node:crypto";
import {
  decodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "./device-authentication.js";
import {
  type EndpointUpdateFailureCauseV1,
  type EndpointUpdateFailureStageV1,
  type EndpointUpdateFailureV1,
  type EndpointUpdateManifestV1,
  type EndpointUpdateRefusalRequestV1,
  type EndpointUpdateResolveResponseV1,
  type EndpointUpdateRolloutV1,
  type EndpointUpdateStageRequestV1,
  type EndpointUpdateTerminalOutcomeRequestV1,
  endpointUpdateFailureCausesV1,
  endpointUpdateFailureStagesV1,
  endpointUpdateLimitsV1,
  endpointUpdateRolloutLimitsV1,
  endpointUpdateTrustRootsV1,
  type RollbackDirectiveV1,
} from "./endpoint-update-generated.js";
import { preflightEndpointUpdateJSONV1 } from "./endpoint-update-json-preflight.js";

export type {
  EndpointUpdateChannelV1,
  EndpointUpdateCompatibilityV1,
  EndpointUpdateFailureCauseV1,
  EndpointUpdateFailureStageV1,
  EndpointUpdateFailureV1,
  EndpointUpdateManifestV1,
  EndpointUpdateRefusalRequestV1,
  EndpointUpdateAssignmentV1,
  EndpointUpdateResolveResponseV1,
  EndpointUpdateRollbackAssignmentV1,
  EndpointUpdateRolloutManifestV1,
  EndpointUpdateRolloutManifestsV1,
  EndpointUpdateRolloutPromotionHistoryEntryV1,
  EndpointUpdateRolloutPromotionReasonV1,
  EndpointUpdateRolloutRingsV1,
  EndpointUpdateRolloutRingV1,
  EndpointUpdateRolloutStateV1,
  EndpointUpdateRolloutV1,
  EndpointUpdateStageRequestV1,
  EndpointUpdateTerminalOutcomeRequestV1,
  EndpointUpdateTerminalOutcomeV1,
  RollbackDirectiveV1,
} from "./endpoint-update-generated.js";
export {
  endpointUpdateFailureCausesV1,
  endpointUpdateFailureStagesV1,
  endpointUpdateLimitsV1,
  endpointUpdateRolloutLimitsV1,
  endpointUpdateTrustRootsV1,
} from "./endpoint-update-generated.js";

export const endpointUpdateManifestDomainV1 = "brewmdm.endpoint-update-manifest";
export const rollbackDirectiveDomainV1 = "brewmdm.rollback-directive";

export class EndpointUpdateProtocolError extends Error {
  constructor(readonly code: "invalid-transport" | "invalid-envelope" | "invalid-signature") {
    super(code);
    this.name = "EndpointUpdateProtocolError";
  }
}

const encoder = new TextEncoder();
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/u;
const packageIdentifier = /^[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+$/u;
const teamIdentifier = /^[A-Z0-9]{10}$/u;
const version = /^[0-9A-Za-z][0-9A-Za-z.+_-]*$/u;
export function decodeEndpointUpdateManifestV1(bytes: Uint8Array): EndpointUpdateManifestV1 {
  return decode(
    bytes,
    [
      "schemaId",
      "protocolVersion",
      "manifestId",
      "projectTrustRootId",
      "packageIdentifier",
      "developerTeamIdentifier",
      "releaseVersion",
      "packageSizeBytes",
      "packageSha256",
      "compatibility",
      "channel",
      "rolloutRing",
      "rollbackFloor",
      "issuedAt",
      "expiresAt",
      "signature",
    ],
    validManifest,
  ) as EndpointUpdateManifestV1;
}

export function decodeRollbackDirectiveV1(bytes: Uint8Array): RollbackDirectiveV1 {
  return decode(
    bytes,
    [
      "schemaId",
      "protocolVersion",
      "directiveId",
      "rollbackTrustRootId",
      "fromManifestDigest",
      "toManifestDigest",
      "rollbackFloor",
      "issuedAt",
      "expiresAt",
      "signature",
    ],
    validRollback,
  ) as RollbackDirectiveV1;
}

export function decodeEndpointUpdateRolloutV1(bytes: Uint8Array): EndpointUpdateRolloutV1 {
  return decode(
    bytes,
    [
      "schemaId",
      "protocolVersion",
      "releaseId",
      "releaseVersion",
      "manifests",
      "rings",
      "promotionHistory",
    ],
    validRollout,
  ) as EndpointUpdateRolloutV1;
}

export function decodeEndpointUpdateResolveResponseV1(
  bytes: Uint8Array,
): EndpointUpdateResolveResponseV1 {
  return decode(
    bytes,
    ["assignment", "rollbackAssignment", "pollAfterSeconds"],
    validResolveResponse,
    new Set(["pollAfterSeconds"]),
  ) as EndpointUpdateResolveResponseV1;
}

export function decodeEndpointUpdateStageRequestV1(
  bytes: Uint8Array,
): EndpointUpdateStageRequestV1 {
  return decode(bytes, ["manifestId"], validStageRequest) as EndpointUpdateStageRequestV1;
}

/**
 * A pre-terminal refusal: an assignment the endpoint is repeatedly declining,
 * which without this report is indistinguishable from one it has not attempted.
 */
export function decodeEndpointUpdateRefusalRequestV1(
  bytes: Uint8Array,
): EndpointUpdateRefusalRequestV1 {
  return decode(
    bytes,
    ["manifestId", "stage", "cause"],
    validRefusalRequest,
  ) as EndpointUpdateRefusalRequestV1;
}

export function decodeEndpointUpdateTerminalOutcomeRequestV1(
  bytes: Uint8Array,
): EndpointUpdateTerminalOutcomeRequestV1 {
  return decode(
    bytes,
    ["manifestId", "outcome", "failure"],
    validTerminalOutcomeRequest,
  ) as EndpointUpdateTerminalOutcomeRequestV1;
}

export function buildEndpointUpdateManifestSignedBytesV1(
  manifest: EndpointUpdateManifestV1,
): Uint8Array {
  if (!validManifest(manifest, false)) fail("invalid-envelope");
  return frame([
    encoder.encode(endpointUpdateManifestDomainV1),
    Uint8Array.of(endpointUpdateLimitsV1.protocolVersion),
    uuidBytes(manifest.manifestId),
    encoder.encode(manifest.projectTrustRootId),
    encoder.encode(manifest.packageIdentifier),
    encoder.encode(manifest.developerTeamIdentifier),
    encoder.encode(manifest.releaseVersion),
    unsigned(manifest.packageSizeBytes),
    digest(manifest.packageSha256),
    encoder.encode(manifest.compatibility.minimumAgentVersion),
    encoder.encode(manifest.compatibility.maximumAgentVersion),
    encoder.encode(manifest.compatibility.minimumMacOSVersion),
    encoder.encode(manifest.compatibility.maximumMacOSVersion),
    encoder.encode(manifest.channel),
    encoder.encode(manifest.rolloutRing),
    unsigned(manifest.rollbackFloor),
    unsigned(manifest.issuedAt),
    unsigned(manifest.expiresAt),
  ]);
}

export function buildRollbackDirectiveSignedBytesV1(directive: RollbackDirectiveV1): Uint8Array {
  if (!validRollback(directive, false)) fail("invalid-envelope");
  return frame([
    encoder.encode(rollbackDirectiveDomainV1),
    Uint8Array.of(endpointUpdateLimitsV1.protocolVersion),
    uuidBytes(directive.directiveId),
    encoder.encode(directive.rollbackTrustRootId),
    digest(directive.fromManifestDigest),
    digest(directive.toManifestDigest),
    unsigned(directive.rollbackFloor),
    unsigned(directive.issuedAt),
    unsigned(directive.expiresAt),
  ]);
}

export function endpointUpdateManifestDigestV1(manifest: EndpointUpdateManifestV1): string {
  return createHash("sha256")
    .update(buildEndpointUpdateManifestSignedBytesV1(manifest))
    .digest("base64url");
}

export function verifyEndpointUpdateManifestV1(manifest: EndpointUpdateManifestV1): boolean {
  if (!validManifest(manifest)) fail("invalid-envelope");
  const root = projectReleaseRoot(manifest.projectTrustRootId, "production");
  if (root === undefined) return false;
  return verifySigned(
    buildEndpointUpdateManifestSignedBytesV1(manifest),
    manifest.signature,
    root.publicKey,
  );
}

export function verifyRollbackDirectiveV1(directive: RollbackDirectiveV1): boolean {
  if (!validRollback(directive)) fail("invalid-envelope");
  const root = rollbackRoot(directive.rollbackTrustRootId, "production");
  if (root === undefined) return false;
  return verifySigned(
    buildRollbackDirectiveSignedBytesV1(directive),
    directive.signature,
    root.publicKey,
  );
}

// verifyEndpointUpdateManifestTestVectorV1 verifies only roots explicitly marked
// test-only. Production callers must use verifyEndpointUpdateManifestV1.
export function verifyEndpointUpdateManifestTestVectorV1(
  manifest: EndpointUpdateManifestV1,
): boolean {
  if (!validManifest(manifest)) fail("invalid-envelope");
  const root = projectReleaseRoot(manifest.projectTrustRootId, "test-only");
  if (root === undefined) return false;
  return verifySigned(
    buildEndpointUpdateManifestSignedBytesV1(manifest),
    manifest.signature,
    root.publicKey,
  );
}

export function verifyRollbackDirectiveTestVectorV1(directive: RollbackDirectiveV1): boolean {
  if (!validRollback(directive)) fail("invalid-envelope");
  const root = rollbackRoot(directive.rollbackTrustRootId, "test-only");
  if (root === undefined) return false;
  return verifySigned(
    buildRollbackDirectiveSignedBytesV1(directive),
    directive.signature,
    root.publicKey,
  );
}

function projectReleaseRoot(id: unknown, eligibility?: "production" | "test-only") {
  return [
    ...endpointUpdateTrustRootsV1.official.projectRelease.active,
    ...endpointUpdateTrustRootsV1.official.projectRelease.overlap,
  ].find(
    (root) => root.id === id && (eligibility === undefined || root.eligibility === eligibility),
  );
}

function rollbackRoot(id: unknown, eligibility?: "production" | "test-only") {
  return [
    ...endpointUpdateTrustRootsV1.official.rollback.active,
    ...endpointUpdateTrustRootsV1.official.rollback.overlap,
  ].find(
    (root) => root.id === id && (eligibility === undefined || root.eligibility === eligibility),
  );
}

function decode(
  bytes: Uint8Array,
  fields: readonly string[],
  validate: (value: unknown) => boolean,
  canonicalUnsignedIntegerFields: ReadonlySet<string> = new Set(),
): unknown {
  if (bytes.byteLength > endpointUpdateLimitsV1.outerIngressBytes) fail("invalid-transport");
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
    preflightEndpointUpdateJSONV1(text, canonicalUnsignedIntegerFields);
  } catch {
    fail("invalid-transport");
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    fail("invalid-transport");
  }
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    Object.keys(value as object).length !== fields.length ||
    !fields.every((field) => Object.hasOwn(value as object, field)) ||
    !validate(value)
  )
    fail("invalid-transport");
  return value;
}

function validManifest(value: unknown, requireSignature = true): value is EndpointUpdateManifestV1 {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const m = value as Record<string, unknown>;
  const c = m.compatibility as Record<string, unknown> | null;
  return (
    m.schemaId === "urn:brewmdm:protocol:endpoint-update-manifest:v1" &&
    m.protocolVersion === endpointUpdateLimitsV1.protocolVersion &&
    string(m.manifestId, uuid, endpointUpdateLimitsV1.uuidTextBytes) &&
    projectReleaseRoot(m.projectTrustRootId) !== undefined &&
    string(
      m.packageIdentifier,
      packageIdentifier,
      endpointUpdateLimitsV1.packageIdentifierUtf8Bytes,
    ) &&
    string(
      m.developerTeamIdentifier,
      teamIdentifier,
      endpointUpdateLimitsV1.developerTeamIdentifierAsciiBytes,
    ) &&
    string(m.releaseVersion, version, endpointUpdateLimitsV1.releaseVersionUtf8Bytes) &&
    integer(m.packageSizeBytes) &&
    Number(m.packageSizeBytes) >= endpointUpdateLimitsV1.minimumPackageSizeBytes &&
    Number(m.packageSizeBytes) <= endpointUpdateLimitsV1.maximumPackageSizeBytes &&
    base64(m.packageSha256, endpointUpdateLimitsV1.digestBytes) &&
    c !== null &&
    typeof c === "object" &&
    !Array.isArray(c) &&
    Object.keys(c).length === 4 &&
    [
      "minimumAgentVersion",
      "maximumAgentVersion",
      "minimumMacOSVersion",
      "maximumMacOSVersion",
    ].every((key) =>
      string(c[key], version, endpointUpdateLimitsV1.compatibilityVersionUtf8Bytes),
    ) &&
    (m.channel === "stable" || m.channel === "beta") &&
    (m.rolloutRing === "canary" || m.rolloutRing === "early" || m.rolloutRing === "broad") &&
    integer(m.rollbackFloor) &&
    integer(m.issuedAt) &&
    integer(m.expiresAt) &&
    Number(m.expiresAt) > Number(m.issuedAt) &&
    Number(m.expiresAt) - Number(m.issuedAt) <= endpointUpdateLimitsV1.manifestValiditySeconds &&
    (!requireSignature || base64(m.signature, endpointUpdateLimitsV1.signatureBytes))
  );
}

function validResolveResponse(value: unknown): value is EndpointUpdateResolveResponseV1 {
  if (!object(value, ["assignment", "rollbackAssignment", "pollAfterSeconds"])) return false;
  const response = value as Record<string, unknown>;
  if (
    response.pollAfterSeconds !== endpointUpdateRolloutLimitsV1.assignmentPollIntervalFloorSeconds
  )
    return false;
  const assignment = response.assignment;
  const rollbackAssignment = response.rollbackAssignment;
  return (
    (assignment === null && rollbackAssignment === null) ||
    (validAssignment(assignment) && rollbackAssignment === null) ||
    (assignment === null && validRollbackAssignment(rollbackAssignment))
  );
}

function validAssignment(value: unknown): boolean {
  return object(value, ["manifest"]) && validManifest((value as Record<string, unknown>).manifest);
}

function validRollbackAssignment(value: unknown): boolean {
  if (!object(value, ["directive", "destinationManifest"])) return false;
  const assignment = value as Record<string, unknown>;
  return validRollback(assignment.directive) && validManifest(assignment.destinationManifest);
}

function validStageRequest(value: unknown): value is EndpointUpdateStageRequestV1 {
  return (
    object(value, ["manifestId"]) &&
    string(
      (value as Record<string, unknown>).manifestId,
      uuid,
      endpointUpdateLimitsV1.uuidTextBytes,
    )
  );
}

function validFailureStage(value: unknown): value is EndpointUpdateFailureStageV1 {
  return (
    typeof value === "string" &&
    (endpointUpdateFailureStagesV1 as readonly string[]).includes(value)
  );
}

function validFailureCause(value: unknown): value is EndpointUpdateFailureCauseV1 {
  return (
    typeof value === "string" &&
    (endpointUpdateFailureCausesV1 as readonly string[]).includes(value)
  );
}

function validFailure(value: unknown): value is EndpointUpdateFailureV1 {
  if (!object(value, ["stage", "cause"])) return false;
  const failure = value as Record<string, unknown>;
  return validFailureStage(failure.stage) && validFailureCause(failure.cause);
}

function validRefusalRequest(value: unknown): value is EndpointUpdateRefusalRequestV1 {
  if (!object(value, ["manifestId", "stage", "cause"])) return false;
  const request = value as Record<string, unknown>;
  return (
    string(request.manifestId, uuid, endpointUpdateLimitsV1.uuidTextBytes) &&
    validFailureStage(request.stage) &&
    validFailureCause(request.cause)
  );
}

function validTerminalOutcomeRequest(
  value: unknown,
): value is EndpointUpdateTerminalOutcomeRequestV1 {
  if (!object(value, ["manifestId", "outcome", "failure"])) return false;
  const request = value as Record<string, unknown>;
  if (!string(request.manifestId, uuid, endpointUpdateLimitsV1.uuidTextBytes)) return false;
  // An `applied` carrying a failure, or a `failed` carrying none, reads as
  // attributed when it is not -- worse than the boolean this replaces.
  if (request.outcome === "applied") return request.failure === null;
  if (request.outcome === "failed") return validFailure(request.failure);
  return false;
}

function object(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function validRollout(value: unknown): value is EndpointUpdateRolloutV1 {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const rollout = value as Record<string, unknown>;
  return (
    rollout.schemaId === "urn:brewmdm:protocol:endpoint-update-rollout:v1" &&
    rollout.protocolVersion === endpointUpdateLimitsV1.protocolVersion &&
    string(rollout.releaseId, uuid, endpointUpdateLimitsV1.uuidTextBytes) &&
    string(rollout.releaseVersion, version, endpointUpdateLimitsV1.releaseVersionUtf8Bytes) &&
    validRolloutManifests(rollout.manifests) &&
    validRolloutRings(rollout.rings) &&
    Array.isArray(rollout.promotionHistory) &&
    rollout.promotionHistory.length <=
      endpointUpdateRolloutLimitsV1.promotionHistoryEntriesMaximum &&
    rollout.promotionHistory.every(validPromotionHistoryEntry)
  );
}

function validRolloutManifests(value: unknown): boolean {
  if (!exactObject(value, ["canary", "early", "broad"])) return false;
  return ["canary", "early", "broad"].every((ring) => {
    const reference = (value as Record<string, unknown>)[ring];
    return (
      exactObject(reference, ["manifestId", "manifestDigest"]) &&
      string(
        (reference as Record<string, unknown>).manifestId,
        uuid,
        endpointUpdateLimitsV1.uuidTextBytes,
      ) &&
      base64(
        (reference as Record<string, unknown>).manifestDigest,
        endpointUpdateLimitsV1.digestBytes,
      )
    );
  });
}

function validRolloutRings(value: unknown): boolean {
  return (
    exactObject(value, ["canary", "early", "broad"]) &&
    ["canary", "early", "broad"].every((ring) =>
      validRolloutState((value as Record<string, unknown>)[ring]),
    )
  );
}

function validPromotionHistoryEntry(value: unknown): boolean {
  if (!exactObject(value, ["ring", "fromState", "toState", "reason", "actorUserId", "occurredAt"]))
    return false;
  const entry = value as Record<string, unknown>;
  return (
    (entry.ring === "canary" || entry.ring === "early" || entry.ring === "broad") &&
    validRolloutState(entry.fromState) &&
    validRolloutState(entry.toState) &&
    (entry.reason === "manual-promotion" ||
      entry.reason === "manual-halt" ||
      entry.reason === "automatic-failure-threshold") &&
    (entry.actorUserId === null ||
      string(entry.actorUserId, uuid, endpointUpdateLimitsV1.uuidTextBytes)) &&
    validRFC3339(entry.occurredAt)
  );
}

function exactObject(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function validRolloutState(value: unknown): boolean {
  return value === "pending" || value === "active" || value === "halted" || value === "complete";
}

function validRFC3339(value: unknown): boolean {
  if (
    typeof value !== "string" ||
    !/^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-9]{2})$/u.test(
      value,
    )
  )
    return false;
  return Number.isFinite(Date.parse(value));
}

function validRollback(value: unknown, requireSignature = true): value is RollbackDirectiveV1 {
  if (typeof value !== "object" || value === null || Array.isArray(value)) return false;
  const d = value as Record<string, unknown>;
  return (
    d.schemaId === "urn:brewmdm:protocol:rollback-directive:v1" &&
    d.protocolVersion === endpointUpdateLimitsV1.protocolVersion &&
    string(d.directiveId, uuid, endpointUpdateLimitsV1.uuidTextBytes) &&
    rollbackRoot(d.rollbackTrustRootId) !== undefined &&
    base64(d.fromManifestDigest, endpointUpdateLimitsV1.digestBytes) &&
    base64(d.toManifestDigest, endpointUpdateLimitsV1.digestBytes) &&
    d.fromManifestDigest !== d.toManifestDigest &&
    integer(d.rollbackFloor) &&
    integer(d.issuedAt) &&
    integer(d.expiresAt) &&
    Number(d.expiresAt) > Number(d.issuedAt) &&
    Number(d.expiresAt) - Number(d.issuedAt) <= endpointUpdateLimitsV1.manifestValiditySeconds &&
    (!requireSignature || base64(d.signature, endpointUpdateLimitsV1.signatureBytes))
  );
}

function string(value: unknown, pattern: RegExp, max: number): value is string {
  return (
    typeof value === "string" && encoder.encode(value).byteLength <= max && pattern.test(value)
  );
}
function integer(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= endpointUpdateLimitsV1.maximumSafeInteger
  );
}
function base64(value: unknown, length: number): value is string {
  try {
    return (
      typeof value === "string" && decodeCanonicalBase64urlV1(value, length).byteLength === length
    );
  } catch {
    return false;
  }
}
function digest(value: string): Uint8Array {
  if (!base64(value, endpointUpdateLimitsV1.digestBytes)) fail("invalid-envelope");
  return decodeCanonicalBase64urlV1(value, endpointUpdateLimitsV1.digestBytes);
}
function uuidBytes(value: string): Uint8Array {
  if (!string(value, uuid, endpointUpdateLimitsV1.uuidTextBytes)) fail("invalid-envelope");
  return Uint8Array.from(Buffer.from(value.replaceAll("-", ""), "hex"));
}
function unsigned(value: number): Uint8Array {
  if (!integer(value)) fail("invalid-envelope");
  const bytes = new Uint8Array(endpointUpdateLimitsV1.unsignedIntegerFrameBytes);
  new DataView(bytes.buffer).setBigUint64(0, BigInt(value));
  return bytes;
}
function frame(parts: readonly Uint8Array[]): Uint8Array {
  if (
    parts.length !== endpointUpdateLimitsV1.endpointUpdateManifestSignedFrames &&
    parts.length !== endpointUpdateLimitsV1.rollbackDirectiveSignedFrames
  )
    fail("invalid-envelope");
  const bytes = new Uint8Array(parts.reduce((size, part) => size + 2 + part.byteLength, 0));
  let offset = 0;
  for (const part of parts) {
    if (part.byteLength > 0xffff) fail("invalid-envelope");
    new DataView(bytes.buffer).setUint16(offset, part.byteLength);
    offset += 2;
    bytes.set(part, offset);
    offset += part.byteLength;
  }
  return bytes;
}
function verifySigned(bytes: Uint8Array, signature: string, publicKey: string): boolean {
  try {
    const key = validateP256PublicKeyV1(publicKey);
    const signatureBytes = validateP1363SignatureV1(signature);
    const publicKeyObject = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: Buffer.from(key.subarray(1, 33)).toString("base64url"),
        y: Buffer.from(key.subarray(33)).toString("base64url"),
      },
      format: "jwk",
    });
    return verify(
      "sha256",
      bytes,
      { key: publicKeyObject, dsaEncoding: "ieee-p1363" },
      signatureBytes,
    );
  } catch {
    fail("invalid-signature");
  }
}
function fail(code: EndpointUpdateProtocolError["code"]): never {
  throw new EndpointUpdateProtocolError(code);
}
