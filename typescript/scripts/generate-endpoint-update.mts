import { createHash } from "node:crypto";

type Json = Record<string, unknown>;
type TrustRoot = {
  readonly id: string;
  readonly eligibility: "production" | "test-only";
  readonly publicKey: string;
};

function requireNumber(source: Json, name: string): number {
  const value = source[name];
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0)
    throw new Error(`endpoint update limit ${name} must be a non-negative safe integer`);
  return value;
}

function requireExactKeys(source: Json, fields: readonly string[], label: string): void {
  const keys = Object.keys(source);
  if (keys.length !== fields.length || !fields.every((field) => keys.includes(field)))
    throw new Error(`unsupported endpoint update ${label} keys`);
}

function requireSchema(source: Json, id: string, fields: readonly string[]): void {
  if (source.$id !== id || source.type !== "object" || source.additionalProperties !== false)
    throw new Error(`unsupported endpoint update schema ${id}`);
  const required = source.required;
  if (
    !Array.isArray(required) ||
    required.length !== fields.length ||
    !fields.every((field) => required.includes(field))
  )
    throw new Error(`unsupported endpoint update schema fields for ${id}`);
}

function requireRolloutSchema(source: Json): void {
  requireSchema(source, "urn:brewmdm:protocol:endpoint-update-rollout:v1", [
    "schemaId",
    "protocolVersion",
    "releaseId",
    "releaseVersion",
    "manifests",
    "rings",
    "promotionHistory",
  ]);
  const definitions = source.$defs;
  if (typeof definitions !== "object" || definitions === null || Array.isArray(definitions))
    throw new Error("unsupported endpoint update rollout definitions");
  requireExactKeys(
    definitions as Json,
    [
      "uuid",
      "digest",
      "endpointUpdateVersion",
      "ring",
      "state",
      "manifestReference",
      "manifests",
      "rings",
      "promotionHistoryEntry",
    ],
    "rollout definitions",
  );
  const ring = (definitions as Json).ring as Json | undefined;
  const state = (definitions as Json).state as Json | undefined;
  if (
    !Array.isArray(ring?.enum) ||
    ring.enum.join(",") !== "canary,early,broad" ||
    !Array.isArray(state?.enum) ||
    state.enum.join(",") !== "pending,active,halted,complete"
  )
    throw new Error("unsupported endpoint update rollout ring or state vocabulary");
}

// The failure stage and cause vocabularies are asserted literally here, not
// merely read out of the schema, for the same reason the rollout ring and state
// vocabularies are: a vocabulary nothing pins can drift silently, and these two
// are the whole of what an admin sees when a canary ring goes red.
//
// `session` and `resolve` are absent from the stages, and `http-status` and
// `session-unavailable` from the causes, deliberately -- a refusal the endpoint
// cannot report is not a wire value. See docs/protocol-batch-2026-08-10.md.
const FAILURE_STAGES = [
  "receipt-drain",
  "terminal-reconcile",
  "staging",
  "staged-read",
  "receipt-read",
  "admission",
  "download",
  "assessment",
  "stage-write",
  "acknowledgement",
  "rollback-authorization",
  "apply",
] as const;
const FAILURE_CAUSES = [
  "manifest-undecodable",
  "trust-root-unknown",
  "signature-mismatch",
  "package-identifier-mismatch",
  "developer-team-mismatch",
  "agent-version-out-of-range",
  "macos-version-out-of-range",
  "manifest-expired",
  "rollback-directive-mismatch",
  "manifest-rejected",
  "rollback-floor",
  "rollback-source-absent",
  "package-rejected",
  "assessment-rejected",
  "staged-package-conflict",
  "receipt-conflict",
  "invalid-manifest-identifier",
  "persistence",
  "transport-failure",
  "invalid-response",
  "invalid-request",
  "apply-attempts-exhausted",
  "installer-failed",
  "unclassified",
] as const;

function swiftCaseName(value: string): string {
  const camel = value.replaceAll(/-([a-z0-9])/gu, (_, character: string) =>
    character.toUpperCase(),
  );
  return camel === value ? camel : camel.replaceAll("macos", "macOS");
}
function swiftEnumCase(value: string): string {
  const name = swiftCaseName(value);
  return name === value ? `case ${name}` : `case ${name} = ${JSON.stringify(value)}`;
}

function requireDeliverySchema(source: Json): void {
  if (source.$id !== "urn:brewmdm:protocol:endpoint-update-delivery:v1")
    throw new Error("unsupported endpoint update delivery schema identity");
  const definitions = source.$defs;
  if (typeof definitions !== "object" || definitions === null || Array.isArray(definitions))
    throw new Error("unsupported endpoint update delivery definitions");
  requireExactKeys(
    definitions as Json,
    [
      "uuid",
      "failureStage",
      "failureCause",
      "failure",
      "assignment",
      "rollbackAssignment",
      "resolveResponse",
      "stageRequest",
      "refusalRequest",
      "terminalOutcomeRequest",
    ],
    "delivery definitions",
  );
  const resolve = (definitions as Json).resolveResponse as Json | undefined;
  const stage = (definitions as Json).stageRequest as Json | undefined;
  const refusal = (definitions as Json).refusalRequest as Json | undefined;
  const outcome = (definitions as Json).terminalOutcomeRequest as Json | undefined;
  const failureStage = (definitions as Json).failureStage as Json | undefined;
  const failureCause = (definitions as Json).failureCause as Json | undefined;
  if (
    resolve?.properties === undefined ||
    ((resolve.properties as Json).pollAfterSeconds as Json | undefined)?.type !== "integer" ||
    stage?.properties === undefined ||
    refusal?.properties === undefined ||
    outcome?.properties === undefined ||
    JSON.stringify(((outcome.properties as Json).outcome as Json | undefined)?.enum) !==
      JSON.stringify(["applied", "failed"]) ||
    JSON.stringify(failureStage?.enum) !== JSON.stringify(FAILURE_STAGES) ||
    JSON.stringify(failureCause?.enum) !== JSON.stringify(FAILURE_CAUSES)
  )
    throw new Error("unsupported endpoint update delivery vocabulary");
  // A terminal outcome that can say `applied` while carrying a failure, or
  // `failed` while carrying none, is worse than the boolean it replaces: it
  // reads as attributed when it is not.
  const outcomeVariants = outcome.oneOf;
  if (
    !Array.isArray(outcomeVariants) ||
    outcomeVariants.length !== 2 ||
    JSON.stringify(outcomeVariants) !==
      JSON.stringify([
        { properties: { outcome: { const: "applied" }, failure: { type: "null" } } },
        { properties: { outcome: { const: "failed" }, failure: { $ref: "#/$defs/failure" } } },
      ])
  )
    throw new Error("unsupported endpoint update terminal outcome failure pairing");
}

function goName(name: string): string {
  return name
    .replaceAll(/(^|[^A-Za-z0-9])([A-Za-z0-9])/g, (_, __, character: string) =>
      character.toUpperCase(),
    )
    .replaceAll("Utf8", "UTF8")
    .replaceAll("Sha256", "SHA256")
    .replaceAll("MacOs", "MacOS");
}
// A hyphenated vocabulary member spells `macos` with no separator inside it, so
// goName's "MacOs" rule cannot see it.
function goCaseName(value: string): string {
  return goName(value).replaceAll("Macos", "MacOS");
}
function swiftInteger(value: number): string {
  return value.toLocaleString("en-US").replaceAll(",", "_");
}

function requireTrustRoot(value: unknown, role: string, maximumIDBytes: number): TrustRoot {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`unsupported endpoint update ${role} trust root`);
  const root = value as Json;
  if (
    Object.keys(root).length !== 3 ||
    typeof root.id !== "string" ||
    !/^[A-Za-z0-9._-]+$/u.test(root.id) ||
    Buffer.byteLength(root.id, "ascii") > maximumIDBytes ||
    (root.eligibility !== "production" && root.eligibility !== "test-only") ||
    typeof root.publicKey !== "string" ||
    !/^[A-Za-z0-9_-]+$/u.test(root.publicKey)
  )
    throw new Error(`unsupported endpoint update ${role} trust root`);
  const decoded = Buffer.from(root.publicKey, "base64url");
  if (
    decoded.byteLength !== 65 ||
    decoded[0] !== 4 ||
    decoded.toString("base64url") !== root.publicKey
  )
    throw new Error(`unsupported endpoint update ${role} trust root public key`);
  return { id: root.id, eligibility: root.eligibility, publicKey: root.publicKey };
}

// `active` is a list carrying AT MOST ONE root per eligibility, so a test build
// and a production build each have exactly one well-defined active root and the
// two lineages never contend for a single slot. `overlap` keeps its rotation
// meaning and may hold several roots of the same eligibility.
//
// Consumers resolve a root BY ID from the flat [...active, ...overlap] list, so
// widening `active` from an object to a list changes nothing for Go, TypeScript,
// Swift or the control plane - which is why this shape was chosen over splitting
// the file into per-variant lineages.
//
// The one-per-eligibility rule is enforced here rather than merely documented:
// two active roots of the same eligibility would make "the active root for this
// variant" ambiguous, and the release workflow selects on exactly that.
function requireTrustRootRole(
  value: unknown,
  role: string,
  maximumIDBytes: number,
): { readonly active: readonly TrustRoot[]; readonly overlap: readonly TrustRoot[] } {
  if (typeof value !== "object" || value === null || Array.isArray(value))
    throw new Error(`unsupported endpoint update ${role} trust roots`);
  const source = value as Json;
  if (
    Object.keys(source).length !== 2 ||
    !Array.isArray(source.active) ||
    source.active.length === 0 ||
    !Array.isArray(source.overlap)
  )
    throw new Error(`unsupported endpoint update ${role} trust roots`);
  const active = source.active.map((root) => requireTrustRoot(root, role, maximumIDBytes));
  const eligibilities = active.map((root) => root.eligibility);
  if (new Set(eligibilities).size !== eligibilities.length)
    throw new Error(`duplicate active endpoint update ${role} trust root eligibility`);
  const overlap = source.overlap.map((root) => requireTrustRoot(root, role, maximumIDBytes));
  const roots = [...active, ...overlap];
  if (new Set(roots.map((root) => root.id)).size !== roots.length)
    throw new Error(`duplicate endpoint update ${role} trust root id`);
  if (new Set(roots.map((root) => root.publicKey)).size !== roots.length)
    throw new Error(`duplicate endpoint update ${role} trust root public key`);
  return { active, overlap };
}

function swiftTrustRoot(root: TrustRoot): string {
  return `EndpointUpdateTrustRootV1(id: ${JSON.stringify(root.id)}, eligibility: ${JSON.stringify(root.eligibility)}, publicKey: ${JSON.stringify(root.publicKey)})`;
}
function goTrustRoot(root: TrustRoot): string {
  return `{ID: ${JSON.stringify(root.id)}, Eligibility: ${JSON.stringify(root.eligibility)}, PublicKey: ${JSON.stringify(root.publicKey)}}`;
}

export function renderEndpointUpdateBindings(
  limits: Json,
  manifest: Json,
  rollback: Json,
  trustRoots: Json,
  rolloutLimits: Json,
  rollout: Json,
  delivery: Json,
): { readonly typescript: string; readonly swift: string; readonly go: string } {
  requireSchema(manifest, "urn:brewmdm:protocol:endpoint-update-manifest:v1", [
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
  ]);
  requireSchema(rollback, "urn:brewmdm:protocol:rollback-directive:v1", [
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
  ]);
  requireRolloutSchema(rollout);
  requireExactKeys(
    rolloutLimits,
    [
      "formatVersion",
      "ringCount",
      "maximumConcurrentStagingPerRing",
      "assignmentPollIntervalFloorSeconds",
      "automaticHaltFailureRatioBasisPoints",
      "failureRatioBasisPointsDenominator",
      "maximumReleasesRetained",
      "promotionHistoryEntriesMaximum",
    ],
    "rollout limits",
  );
  requireDeliverySchema(delivery);
  const official = trustRoots.official as Json | undefined;
  if (
    trustRoots.formatVersion !== 1 ||
    !Array.isArray(trustRoots.forks) ||
    official === undefined ||
    Object.keys(official).length !== 2 ||
    Object.keys(trustRoots).length !== 3
  )
    throw new Error("unsupported endpoint update trust roots");
  const maximumTrustRootIDBytes = requireNumber(limits, "trustRootIdAsciiBytes");
  const projectRelease = requireTrustRootRole(
    official.projectRelease,
    "project release",
    maximumTrustRootIDBytes,
  );
  const rollbackRoot = requireTrustRootRole(official.rollback, "rollback", maximumTrustRootIDBytes);
  const allRoots = [
    ...projectRelease.active,
    ...projectRelease.overlap,
    ...rollbackRoot.active,
    ...rollbackRoot.overlap,
  ];
  if (new Set(allRoots.map((root) => root.id)).size !== allRoots.length)
    throw new Error("endpoint update release and rollback root ids must be distinct");
  if (new Set(allRoots.map((root) => root.publicKey)).size !== allRoots.length)
    throw new Error("endpoint update release and rollback public keys must be distinct");
  const entries = Object.keys(limits).map((name) => [name, requireNumber(limits, name)] as const);
  const rolloutEntries = Object.keys(rolloutLimits).map(
    (name) => [name, requireNumber(rolloutLimits, name)] as const,
  );
  const fingerprint = createHash("sha256")
    .update(
      JSON.stringify({ limits, manifest, rollback, trustRoots, rolloutLimits, rollout, delivery }),
    )
    .digest("hex");
  const typescript = `// biome-ignore-all format: generated source
// Generated by typescript/scripts/generate-endpoint-update.mts. Do not edit.
// source-fingerprint: ${fingerprint}

const deepFreeze = <T>(value: T): T => {
  if (value !== null && typeof value === "object") {
    for (const child of Object.values(value)) deepFreeze(child);
    Object.freeze(value);
  }
  return value;
};

export const endpointUpdateLimitsV1 = deepFreeze(${JSON.stringify(limits, null, 2)} as const);
export const endpointUpdateTrustRootsV1 = deepFreeze(${JSON.stringify(trustRoots, null, 2)} as const);
export const endpointUpdateRolloutLimitsV1 = deepFreeze(${JSON.stringify(rolloutLimits, null, 2)} as const);

export type EndpointUpdateRolloutRingV1 = "canary" | "early" | "broad";
export type EndpointUpdateRolloutStateV1 = "pending" | "active" | "halted" | "complete";
export type EndpointUpdateRolloutPromotionReasonV1 = "manual-promotion" | "manual-halt" | "automatic-failure-threshold";
export type EndpointUpdateChannelV1 = "stable" | "beta";
export interface EndpointUpdateCompatibilityV1 { readonly minimumAgentVersion: string; readonly maximumAgentVersion: string; readonly minimumMacOSVersion: string; readonly maximumMacOSVersion: string; }
export interface EndpointUpdateManifestV1 { readonly schemaId: "urn:brewmdm:protocol:endpoint-update-manifest:v1"; readonly protocolVersion: 1; readonly manifestId: string; readonly projectTrustRootId: string; readonly packageIdentifier: string; readonly developerTeamIdentifier: string; readonly releaseVersion: string; readonly packageSizeBytes: number; readonly packageSha256: string; readonly compatibility: EndpointUpdateCompatibilityV1; readonly channel: EndpointUpdateChannelV1; readonly rolloutRing: EndpointUpdateRolloutRingV1; readonly rollbackFloor: number; readonly issuedAt: number; readonly expiresAt: number; readonly signature: string; }
export interface RollbackDirectiveV1 { readonly schemaId: "urn:brewmdm:protocol:rollback-directive:v1"; readonly protocolVersion: 1; readonly directiveId: string; readonly rollbackTrustRootId: string; readonly fromManifestDigest: string; readonly toManifestDigest: string; readonly rollbackFloor: number; readonly issuedAt: number; readonly expiresAt: number; readonly signature: string; }
export interface EndpointUpdateRolloutManifestV1 { readonly manifestId: string; readonly manifestDigest: string; }
export interface EndpointUpdateRolloutManifestsV1 { readonly canary: EndpointUpdateRolloutManifestV1; readonly early: EndpointUpdateRolloutManifestV1; readonly broad: EndpointUpdateRolloutManifestV1; }
export interface EndpointUpdateRolloutRingsV1 { readonly canary: EndpointUpdateRolloutStateV1; readonly early: EndpointUpdateRolloutStateV1; readonly broad: EndpointUpdateRolloutStateV1; }
export interface EndpointUpdateRolloutPromotionHistoryEntryV1 { readonly ring: EndpointUpdateRolloutRingV1; readonly fromState: EndpointUpdateRolloutStateV1; readonly toState: EndpointUpdateRolloutStateV1; readonly reason: EndpointUpdateRolloutPromotionReasonV1; readonly actorUserId: string | null; readonly occurredAt: string; }
export interface EndpointUpdateRolloutV1 { readonly schemaId: "urn:brewmdm:protocol:endpoint-update-rollout:v1"; readonly protocolVersion: 1; readonly releaseId: string; readonly releaseVersion: string; readonly manifests: EndpointUpdateRolloutManifestsV1; readonly rings: EndpointUpdateRolloutRingsV1; readonly promotionHistory: readonly EndpointUpdateRolloutPromotionHistoryEntryV1[]; }
export interface EndpointUpdateAssignmentV1 { readonly manifest: EndpointUpdateManifestV1; }
export interface EndpointUpdateRollbackAssignmentV1 { readonly directive: RollbackDirectiveV1; readonly destinationManifest: EndpointUpdateManifestV1; }
export interface EndpointUpdateResolveResponseV1 { readonly assignment: EndpointUpdateAssignmentV1 | null; readonly rollbackAssignment: EndpointUpdateRollbackAssignmentV1 | null; readonly pollAfterSeconds: ${requireNumber(rolloutLimits, "assignmentPollIntervalFloorSeconds")}; }
export interface EndpointUpdateStageRequestV1 { readonly manifestId: string; }
export type EndpointUpdateFailureStageV1 = ${FAILURE_STAGES.map((value) => JSON.stringify(value)).join(" | ")};
export type EndpointUpdateFailureCauseV1 = ${FAILURE_CAUSES.map((value) => JSON.stringify(value)).join(" | ")};
export const endpointUpdateFailureStagesV1 = deepFreeze([${FAILURE_STAGES.map((value) => JSON.stringify(value)).join(", ")}] as const);
export const endpointUpdateFailureCausesV1 = deepFreeze([${FAILURE_CAUSES.map((value) => JSON.stringify(value)).join(", ")}] as const);
export interface EndpointUpdateFailureV1 { readonly stage: EndpointUpdateFailureStageV1; readonly cause: EndpointUpdateFailureCauseV1; }
export interface EndpointUpdateRefusalRequestV1 { readonly manifestId: string; readonly stage: EndpointUpdateFailureStageV1; readonly cause: EndpointUpdateFailureCauseV1; }
export type EndpointUpdateTerminalOutcomeV1 = "applied" | "failed";
export interface EndpointUpdateTerminalOutcomeRequestV1 { readonly manifestId: string; readonly outcome: EndpointUpdateTerminalOutcomeV1; readonly failure: EndpointUpdateFailureV1 | null; }
`;
  const projectReleaseRoots = [...projectRelease.active, ...projectRelease.overlap];
  const rollbackRoots = [...rollbackRoot.active, ...rollbackRoot.overlap];
  // The active root for a given eligibility. Named per eligibility rather than
  // exposed as a bare "the active root", because there is no such thing once a
  // test and a production lineage coexist - and a constant that looks like one
  // is exactly how a build ends up signing with the wrong key.
  const activeFor = (
    role: { readonly active: readonly TrustRoot[] },
    eligibility: string,
    label: string,
  ): TrustRoot => {
    const matches = role.active.filter((root) => root.eligibility === eligibility);
    if (matches.length !== 1)
      throw new Error(`expected exactly one ${eligibility} active ${label} trust root`);
    return matches[0] as TrustRoot;
  };
  const projectReleaseTest = activeFor(projectRelease, "test-only", "project release");
  const projectReleaseProduction = activeFor(projectRelease, "production", "project release");
  const rollbackTest = activeFor(rollbackRoot, "test-only", "rollback");
  const rollbackProduction = activeFor(rollbackRoot, "production", "rollback");
  const swift = `// Generated by typescript/scripts/generate-endpoint-update.mts. Do not edit.
// source-fingerprint: ${fingerprint}

import Foundation

public enum EndpointUpdateLimitsV1 {
${entries.map(([name, value]) => `  public static let ${name} = ${swiftInteger(value)}`).join("\n")}
}
public enum EndpointUpdateRolloutLimitsV1 {
${rolloutEntries.map(([name, value]) => `  public static let ${name} = ${swiftInteger(value)}`).join("\n")}
}
public struct EndpointUpdateTrustRootV1: Equatable, Sendable { public let id: String; public let eligibility: String; public let publicKey: String }
public enum EndpointUpdateTrustRootsV1 {
  public static let projectReleaseTestID = ${JSON.stringify(projectReleaseTest.id)}
  public static let projectReleaseTestPublicKey = ${JSON.stringify(projectReleaseTest.publicKey)}
  public static let projectReleaseProductionID = ${JSON.stringify(projectReleaseProduction.id)}
  public static let projectReleaseProductionPublicKey = ${JSON.stringify(projectReleaseProduction.publicKey)}
  public static let projectReleaseRoots = [${projectReleaseRoots.map(swiftTrustRoot).join(", ")}]
  public static let rollbackTestID = ${JSON.stringify(rollbackTest.id)}
  public static let rollbackTestPublicKey = ${JSON.stringify(rollbackTest.publicKey)}
  public static let rollbackProductionID = ${JSON.stringify(rollbackProduction.id)}
  public static let rollbackProductionPublicKey = ${JSON.stringify(rollbackProduction.publicKey)}
  public static let rollbackRoots = [${rollbackRoots.map(swiftTrustRoot).join(", ")}]
}
public enum EndpointUpdateRolloutRingV1: String, Codable, Equatable, Sendable { case canary; case early; case broad }
public enum EndpointUpdateRolloutStateV1: String, Codable, Equatable, Sendable { case pending; case active; case halted; case complete }
public enum EndpointUpdateRolloutPromotionReasonV1: String, Codable, Equatable, Sendable { case manualPromotion = "manual-promotion"; case manualHalt = "manual-halt"; case automaticFailureThreshold = "automatic-failure-threshold" }
public enum EndpointUpdateChannelV1: String, Codable, Equatable, Sendable { case stable; case beta }
public struct EndpointUpdateCompatibilityV1: Codable, Equatable, Sendable { public var minimumAgentVersion: String; public var maximumAgentVersion: String; public var minimumMacOSVersion: String; public var maximumMacOSVersion: String }
public struct EndpointUpdateManifestV1: Codable, Equatable, Sendable { public var schemaId: String; public var protocolVersion: UInt64; public var manifestId: String; public var projectTrustRootId: String; public var packageIdentifier: String; public var developerTeamIdentifier: String; public var releaseVersion: String; public var packageSizeBytes: UInt64; public var packageSha256: String; public var compatibility: EndpointUpdateCompatibilityV1; public var channel: EndpointUpdateChannelV1; public var rolloutRing: EndpointUpdateRolloutRingV1; public var rollbackFloor: UInt64; public var issuedAt: UInt64; public var expiresAt: UInt64; public var signature: String }
public struct RollbackDirectiveV1: Codable, Equatable, Sendable { public var schemaId: String; public var protocolVersion: UInt64; public var directiveId: String; public var rollbackTrustRootId: String; public var fromManifestDigest: String; public var toManifestDigest: String; public var rollbackFloor: UInt64; public var issuedAt: UInt64; public var expiresAt: UInt64; public var signature: String }
public struct EndpointUpdateRolloutManifestV1: Codable, Equatable, Sendable { public var manifestId: String; public var manifestDigest: String }
public struct EndpointUpdateRolloutManifestsV1: Codable, Equatable, Sendable { public var canary: EndpointUpdateRolloutManifestV1; public var early: EndpointUpdateRolloutManifestV1; public var broad: EndpointUpdateRolloutManifestV1 }
public struct EndpointUpdateRolloutRingsV1: Codable, Equatable, Sendable { public var canary: EndpointUpdateRolloutStateV1; public var early: EndpointUpdateRolloutStateV1; public var broad: EndpointUpdateRolloutStateV1 }
public struct EndpointUpdateRolloutPromotionHistoryEntryV1: Codable, Equatable, Sendable { public var ring: EndpointUpdateRolloutRingV1; public var fromState: EndpointUpdateRolloutStateV1; public var toState: EndpointUpdateRolloutStateV1; public var reason: EndpointUpdateRolloutPromotionReasonV1; public var actorUserId: String?; public var occurredAt: String }
public struct EndpointUpdateRolloutV1: Codable, Equatable, Sendable { public var schemaId: String; public var protocolVersion: UInt64; public var releaseId: String; public var releaseVersion: String; public var manifests: EndpointUpdateRolloutManifestsV1; public var rings: EndpointUpdateRolloutRingsV1; public var promotionHistory: [EndpointUpdateRolloutPromotionHistoryEntryV1] }
public struct EndpointUpdateAssignmentV1: Codable, Equatable, Sendable { public var manifest: EndpointUpdateManifestV1 }
public struct EndpointUpdateRollbackAssignmentV1: Codable, Equatable, Sendable { public var directive: RollbackDirectiveV1; public var destinationManifest: EndpointUpdateManifestV1 }
public struct EndpointUpdateResolveResponseV1: Codable, Equatable, Sendable {
  public var assignment: EndpointUpdateAssignmentV1?
  public var rollbackAssignment: EndpointUpdateRollbackAssignmentV1?
  public var pollAfterSeconds: UInt64
  private enum CodingKeys: String, CodingKey { case assignment; case rollbackAssignment; case pollAfterSeconds }
  public init(assignment: EndpointUpdateAssignmentV1?, rollbackAssignment: EndpointUpdateRollbackAssignmentV1?, pollAfterSeconds: UInt64) { self.assignment = assignment; self.rollbackAssignment = rollbackAssignment; self.pollAfterSeconds = pollAfterSeconds }
  public init(from decoder: Decoder) throws { let container = try decoder.container(keyedBy: CodingKeys.self); assignment = try container.decodeIfPresent(EndpointUpdateAssignmentV1.self, forKey: .assignment); rollbackAssignment = try container.decodeIfPresent(EndpointUpdateRollbackAssignmentV1.self, forKey: .rollbackAssignment); pollAfterSeconds = try container.decode(UInt64.self, forKey: .pollAfterSeconds) }
  public func encode(to encoder: Encoder) throws { var container = encoder.container(keyedBy: CodingKeys.self); try container.encode(assignment, forKey: .assignment); try container.encode(rollbackAssignment, forKey: .rollbackAssignment); try container.encode(pollAfterSeconds, forKey: .pollAfterSeconds) }
}
public struct EndpointUpdateStageRequestV1: Codable, Equatable, Sendable { public var manifestId: String }
public enum EndpointUpdateFailureStageV1: String, Codable, Equatable, Sendable { ${FAILURE_STAGES.map(swiftEnumCase).join("; ")} }
public enum EndpointUpdateFailureCauseV1: String, Codable, Equatable, Sendable { ${FAILURE_CAUSES.map(swiftEnumCase).join("; ")} }
public struct EndpointUpdateFailureV1: Codable, Equatable, Sendable { public var stage: EndpointUpdateFailureStageV1; public var cause: EndpointUpdateFailureCauseV1; public init(stage: EndpointUpdateFailureStageV1, cause: EndpointUpdateFailureCauseV1) { self.stage = stage; self.cause = cause } }
public struct EndpointUpdateRefusalRequestV1: Codable, Equatable, Sendable { public var manifestId: String; public var stage: EndpointUpdateFailureStageV1; public var cause: EndpointUpdateFailureCauseV1; public init(manifestId: String, stage: EndpointUpdateFailureStageV1, cause: EndpointUpdateFailureCauseV1) { self.manifestId = manifestId; self.stage = stage; self.cause = cause } }
public enum EndpointUpdateTerminalOutcomeV1: String, Codable, Equatable, Sendable { case applied; case failed }
public struct EndpointUpdateTerminalOutcomeRequestV1: Codable, Equatable, Sendable {
  public var manifestId: String
  public var outcome: EndpointUpdateTerminalOutcomeV1
  /// Explicitly encoded as null on \`applied\`, never omitted: the schema requires
  /// the key, and \`encodeIfPresent\` would silently drop it.
  public var failure: EndpointUpdateFailureV1?
  private enum CodingKeys: String, CodingKey { case manifestId; case outcome; case failure }
  public init(manifestId: String, outcome: EndpointUpdateTerminalOutcomeV1, failure: EndpointUpdateFailureV1?) { self.manifestId = manifestId; self.outcome = outcome; self.failure = failure }
  public init(from decoder: Decoder) throws { let container = try decoder.container(keyedBy: CodingKeys.self); manifestId = try container.decode(String.self, forKey: .manifestId); outcome = try container.decode(EndpointUpdateTerminalOutcomeV1.self, forKey: .outcome); failure = try container.decodeIfPresent(EndpointUpdateFailureV1.self, forKey: .failure) }
  public func encode(to encoder: Encoder) throws { var container = encoder.container(keyedBy: CodingKeys.self); try container.encode(manifestId, forKey: .manifestId); try container.encode(outcome, forKey: .outcome); try container.encode(failure, forKey: .failure) }
}
`;
  const go = `// Code generated by typescript/scripts/generate-endpoint-update.mts. DO NOT EDIT.
// source-fingerprint: ${fingerprint}

package endpointupdate

const (
${entries.map(([name, value]) => `\tEndpointUpdateV1${goName(name)} uint64 = ${value}`).join("\n")}
)
const (
${rolloutEntries.map(([name, value]) => `\tEndpointUpdateRolloutV1${goName(name)} uint64 = ${value}`).join("\n")}
)
const (
\tProjectReleaseTestTrustRootIDV1 = ${JSON.stringify(projectReleaseTest.id)}
\tProjectReleaseTestTrustRootPublicKeyV1 = ${JSON.stringify(projectReleaseTest.publicKey)}
\tProjectReleaseProductionTrustRootIDV1 = ${JSON.stringify(projectReleaseProduction.id)}
\tProjectReleaseProductionTrustRootPublicKeyV1 = ${JSON.stringify(projectReleaseProduction.publicKey)}
\tRollbackTestTrustRootIDV1 = ${JSON.stringify(rollbackTest.id)}
\tRollbackTestTrustRootPublicKeyV1 = ${JSON.stringify(rollbackTest.publicKey)}
\tRollbackProductionTrustRootIDV1 = ${JSON.stringify(rollbackProduction.id)}
\tRollbackProductionTrustRootPublicKeyV1 = ${JSON.stringify(rollbackProduction.publicKey)}
)
type TrustRootV1 struct { ID string; Eligibility string; PublicKey string }
var projectReleaseTrustRootsV1 = []TrustRootV1{${projectReleaseRoots.map(goTrustRoot).join(", ")}}
var rollbackTrustRootsV1 = []TrustRootV1{${rollbackRoots.map(goTrustRoot).join(", ")}}
func ProjectReleaseTrustRootsV1() []TrustRootV1 { return append([]TrustRootV1(nil), projectReleaseTrustRootsV1...) }
func RollbackTrustRootsV1() []TrustRootV1 { return append([]TrustRootV1(nil), rollbackTrustRootsV1...) }
type RolloutRingV1 string
const ( RolloutRingV1Canary RolloutRingV1 = "canary"; RolloutRingV1Early RolloutRingV1 = "early"; RolloutRingV1Broad RolloutRingV1 = "broad" )
type RolloutStateV1 string
const ( RolloutStateV1Pending RolloutStateV1 = "pending"; RolloutStateV1Active RolloutStateV1 = "active"; RolloutStateV1Halted RolloutStateV1 = "halted"; RolloutStateV1Complete RolloutStateV1 = "complete" )
type RolloutPromotionReasonV1 string
const ( RolloutPromotionReasonV1ManualPromotion RolloutPromotionReasonV1 = "manual-promotion"; RolloutPromotionReasonV1ManualHalt RolloutPromotionReasonV1 = "manual-halt"; RolloutPromotionReasonV1AutomaticFailureThreshold RolloutPromotionReasonV1 = "automatic-failure-threshold" )
type ChannelV1 string
const ( ChannelV1Stable ChannelV1 = "stable"; ChannelV1Beta ChannelV1 = "beta" )
type CompatibilityV1 struct { MinimumAgentVersion string \`json:"minimumAgentVersion"\`; MaximumAgentVersion string \`json:"maximumAgentVersion"\`; MinimumMacOSVersion string \`json:"minimumMacOSVersion"\`; MaximumMacOSVersion string \`json:"maximumMacOSVersion"\` }
type ManifestV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint8 \`json:"protocolVersion"\`; ManifestID string \`json:"manifestId"\`; ProjectTrustRootID string \`json:"projectTrustRootId"\`; PackageIdentifier string \`json:"packageIdentifier"\`; DeveloperTeamIdentifier string \`json:"developerTeamIdentifier"\`; ReleaseVersion string \`json:"releaseVersion"\`; PackageSizeBytes uint64 \`json:"packageSizeBytes"\`; PackageSHA256 string \`json:"packageSha256"\`; Compatibility CompatibilityV1 \`json:"compatibility"\`; Channel ChannelV1 \`json:"channel"\`; RolloutRing RolloutRingV1 \`json:"rolloutRing"\`; RollbackFloor uint64 \`json:"rollbackFloor"\`; IssuedAt uint64 \`json:"issuedAt"\`; ExpiresAt uint64 \`json:"expiresAt"\`; Signature string \`json:"signature"\` }
type RollbackDirectiveV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint8 \`json:"protocolVersion"\`; DirectiveID string \`json:"directiveId"\`; RollbackTrustRootID string \`json:"rollbackTrustRootId"\`; FromManifestDigest string \`json:"fromManifestDigest"\`; ToManifestDigest string \`json:"toManifestDigest"\`; RollbackFloor uint64 \`json:"rollbackFloor"\`; IssuedAt uint64 \`json:"issuedAt"\`; ExpiresAt uint64 \`json:"expiresAt"\`; Signature string \`json:"signature"\` }
type RolloutManifestV1 struct { ManifestID string \`json:"manifestId"\`; ManifestDigest string \`json:"manifestDigest"\` }
type RolloutManifestsV1 struct { Canary RolloutManifestV1 \`json:"canary"\`; Early RolloutManifestV1 \`json:"early"\`; Broad RolloutManifestV1 \`json:"broad"\` }
type RolloutRingsV1 struct { Canary RolloutStateV1 \`json:"canary"\`; Early RolloutStateV1 \`json:"early"\`; Broad RolloutStateV1 \`json:"broad"\` }
type RolloutPromotionHistoryEntryV1 struct { Ring RolloutRingV1 \`json:"ring"\`; FromState RolloutStateV1 \`json:"fromState"\`; ToState RolloutStateV1 \`json:"toState"\`; Reason RolloutPromotionReasonV1 \`json:"reason"\`; ActorUserID *string \`json:"actorUserId"\`; OccurredAt string \`json:"occurredAt"\` }
type RolloutV1 struct { SchemaID string \`json:"schemaId"\`; ProtocolVersion uint8 \`json:"protocolVersion"\`; ReleaseID string \`json:"releaseId"\`; ReleaseVersion string \`json:"releaseVersion"\`; Manifests RolloutManifestsV1 \`json:"manifests"\`; Rings RolloutRingsV1 \`json:"rings"\`; PromotionHistory []RolloutPromotionHistoryEntryV1 \`json:"promotionHistory"\` }
type AssignmentV1 struct { Manifest ManifestV1 \`json:"manifest"\` }
type RollbackAssignmentV1 struct { Directive RollbackDirectiveV1 \`json:"directive"\`; DestinationManifest ManifestV1 \`json:"destinationManifest"\` }
type ResolveResponseV1 struct { Assignment *AssignmentV1 \`json:"assignment"\`; RollbackAssignment *RollbackAssignmentV1 \`json:"rollbackAssignment"\`; PollAfterSeconds uint64 \`json:"pollAfterSeconds"\` }
type StageRequestV1 struct { ManifestID string \`json:"manifestId"\` }
type FailureStageV1 string
const ( ${FAILURE_STAGES.map((value) => `FailureStageV1${goCaseName(value)} FailureStageV1 = ${JSON.stringify(value)}`).join("; ")} )
type FailureCauseV1 string
const ( ${FAILURE_CAUSES.map((value) => `FailureCauseV1${goCaseName(value)} FailureCauseV1 = ${JSON.stringify(value)}`).join("; ")} )
var failureStagesV1 = []FailureStageV1{${FAILURE_STAGES.map((value) => `FailureStageV1${goCaseName(value)}`).join(", ")}}
var failureCausesV1 = []FailureCauseV1{${FAILURE_CAUSES.map((value) => `FailureCauseV1${goCaseName(value)}`).join(", ")}}
func FailureStagesV1() []FailureStageV1 { return append([]FailureStageV1(nil), failureStagesV1...) }
func FailureCausesV1() []FailureCauseV1 { return append([]FailureCauseV1(nil), failureCausesV1...) }
type FailureV1 struct { Stage FailureStageV1 \`json:"stage"\`; Cause FailureCauseV1 \`json:"cause"\` }
type RefusalRequestV1 struct { ManifestID string \`json:"manifestId"\`; Stage FailureStageV1 \`json:"stage"\`; Cause FailureCauseV1 \`json:"cause"\` }
type TerminalOutcomeV1 string
const ( TerminalOutcomeV1Applied TerminalOutcomeV1 = "applied"; TerminalOutcomeV1Failed TerminalOutcomeV1 = "failed" )
type TerminalOutcomeRequestV1 struct { ManifestID string \`json:"manifestId"\`; Outcome TerminalOutcomeV1 \`json:"outcome"\`; Failure *FailureV1 \`json:"failure"\` }
`;
  return { typescript, swift, go };
}

export function renderEndpointUpdatePublishedTestVectorsSwift(sourceJSON: Buffer): string {
  let source: unknown;
  try {
    source = JSON.parse(sourceJSON.toString("utf8"));
  } catch {
    throw new Error("endpoint update published test vector must be valid JSON");
  }
  if (typeof source !== "object" || source === null || Array.isArray(source))
    throw new Error("endpoint update published test vector must be an object");
  requireExactKeys(
    source as Json,
    [
      "pinnedPublicKey",
      "packageBase64",
      "manifest",
      "manifestSignedBytesHex",
      "manifestDigest",
      "rollbackPackageBase64",
      "rollbackManifest",
      "rollbackManifestSignedBytesHex",
      "rollbackManifestDigest",
      "rollbackPinnedPublicKey",
      "rollbackDirective",
      "rollbackDirectiveSignedBytesHex",
      "rollbackDirectiveProjectReleaseSignature",
    ],
    "published test vector wrapper",
  );
  const sourceSHA256 = createHash("sha256").update(sourceJSON).digest("hex");
  const sourceBase64 = sourceJSON.toString("base64");
  return `// Generated by typescript/scripts/generate-endpoint-update.mts. Do not edit.
// source-sha256: ${sourceSHA256}

import BrewMDMProtocol
import Foundation

public struct EndpointUpdatePublishedTestFixtureV1: Decodable, Equatable, Sendable {
  public let pinnedPublicKey: String
  public let packageBase64: String
  public let manifest: EndpointUpdateManifestV1
  public let manifestSignedBytesHex: String
  public let manifestDigest: String
  public let rollbackPackageBase64: String
  public let rollbackManifest: EndpointUpdateManifestV1
  public let rollbackManifestSignedBytesHex: String
  public let rollbackManifestDigest: String
  public let rollbackPinnedPublicKey: String
  public let rollbackDirective: RollbackDirectiveV1
  public let rollbackDirectiveSignedBytesHex: String
  public let rollbackDirectiveProjectReleaseSignature: String
}

public enum EndpointUpdatePublishedTestVectorsV1 {
  public static let sourceSHA256: String = "${sourceSHA256}"
  public static let sourceJSON: Data = Data(base64Encoded: "${sourceBase64}")!

  public static func endpointUpdateV1() throws -> EndpointUpdatePublishedTestFixtureV1 {
    try JSONDecoder().decode(EndpointUpdatePublishedTestFixtureV1.self, from: sourceJSON)
  }
}
`;
}
