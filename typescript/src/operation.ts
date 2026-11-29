import { createHash } from "node:crypto";
import { decodeCanonicalBase64urlV1, encodeCanonicalBase64urlV1 } from "./device-authentication.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { catalogueLimitsV1, type CatalogueRequestCreatorV1 } from "./catalogue-generated.js";
import {
  commandLimitsV1,
  operationOutputLimitsV1,
  operationOutputSummaryCategoriesV1,
  operationOutputSummaryTerminationsV1,
  operationSchemaIdsV1,
  operationTransportLimitsV1,
} from "./operation-generated.js";
import type {
  HomebrewPackageReferenceV1,
  HomebrewPolicyOperationV1,
} from "./homebrew-dependency-plan-generated.js";

export {
  commandLimitsV1,
  operationOutputLimitsV1,
  operationOutputSummaryCategoriesV1,
  operationOutputSummaryTerminationsV1,
  operationSchemaIdsV1,
  operationTransportLimitsV1,
} from "./operation-generated.js";
export const operationDomainV1 = "brewmdm.operation" as const;
export type PolicyIdentityV1 = Readonly<{
  effectiveRevision: number;
  authenticatedEnvelopeDigest: string;
}>;
export type TargetBindingV1 = Readonly<{
  endpointId: string;
  deviceKeyId: string;
  deviceKeyFingerprint: string;
  authorityVersion: number;
}>;
export type OperationTargetSnapshotEntryV1 = Readonly<{
  targetBinding: TargetBindingV1;
  policyIdentity: PolicyIdentityV1;
}>;
type Base = Readonly<{ schemaId: string; protocolVersion: 1 }>;
/**
 * The operator's explicit answer to Homebrew's `--greedy` question:
 * `skip-self-updating` is `brew upgrade --cask`, `include-self-updating` adds
 * `--greedy`. Required exactly on a cask upgrade and forbidden elsewhere, so
 * the contract cannot express a silent default.
 */
export type HomebrewCaskUpgradePolicyV1 = "skip-self-updating" | "include-self-updating";
export type OperationTargetSnapshotV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-target-snapshot"];
    targets: readonly OperationTargetSnapshotEntryV1[];
  }>;
export type OperationRequestV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-request"];
    operationId: string;
    operation: HomebrewPolicyOperationV1;
    target: HomebrewPackageReferenceV1;
    caskUpgradePolicy?: HomebrewCaskUpgradePolicyV1;
    targetSnapshotDigest: string;
    creator: OperationRequestCreatorV1;
    createdAt: number;
  }>;
export type OperationRequestCreatorV1 = CatalogueRequestCreatorV1;
export type BrewCommandSubcommandV1 =
  | "config"
  | "deps"
  | "doctor"
  | "info"
  | "leaves"
  | "list"
  | "outdated"
  | "search"
  | "tap-info"
  | "uses"
  | "cleanup"
  | "link"
  | "unlink"
  | "pin"
  | "unpin"
  | "update";
export type CommandRequestV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["command-request"];
    operationId: string;
    subcommand: BrewCommandSubcommandV1;
    mutating: boolean;
    target: HomebrewPackageReferenceV1 | null;
    flags: readonly [];
    targetSnapshotDigest: string;
    creator: OperationRequestCreatorV1;
    createdAt: number;
  }>;
export type OperationOfferV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-offer"];
    operationId: string;
    deliveryAttemptId: string;
    requestDigest: string;
    targetBinding: TargetBindingV1;
    operation: HomebrewPolicyOperationV1;
    target: HomebrewPackageReferenceV1;
    caskUpgradePolicy?: HomebrewCaskUpgradePolicyV1;
    policyIdentity: PolicyIdentityV1;
    offeredAt: number;
    leaseExpiresAt: number;
    offerDigest: string;
  }>;
/** Exact digest-excluded offer fields. The builder supplies the fixed envelope and digest. */
export type OperationOfferDraftV1 = Readonly<{
  operationId: string;
  deliveryAttemptId: string;
  requestDigest: string;
  targetBinding: TargetBindingV1;
  operation: HomebrewPolicyOperationV1;
  target: HomebrewPackageReferenceV1;
  caskUpgradePolicy?: HomebrewCaskUpgradePolicyV1;
  policyIdentity: PolicyIdentityV1;
  offeredAt: number;
  leaseExpiresAt: number;
}>;
export type CommandOfferV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["command-offer"];
    operationId: string;
    deliveryAttemptId: string;
    requestDigest: string;
    targetBinding: TargetBindingV1;
    subcommand: BrewCommandSubcommandV1;
    mutating: boolean;
    target: HomebrewPackageReferenceV1 | null;
    flags: readonly [];
    policyIdentity: PolicyIdentityV1;
    offeredAt: number;
    leaseExpiresAt: number;
    offerDigest: string;
  }>;
export type CommandOfferDraftV1 = Readonly<{
  operationId: string;
  deliveryAttemptId: string;
  requestDigest: string;
  targetBinding: TargetBindingV1;
  subcommand: BrewCommandSubcommandV1;
  mutating: boolean;
  target: HomebrewPackageReferenceV1 | null;
  flags: readonly [];
  policyIdentity: PolicyIdentityV1;
  offeredAt: number;
  leaseExpiresAt: number;
}>;
export type OperationAcknowledgementRequestV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-acknowledgement-request"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    journalDigest: string;
    acknowledgedAt: number;
  }>;
export type OperationAcknowledgementReceiptV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-acknowledgement-receipt"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    journalDigest: string;
    state: "acknowledged";
    acceptedAt: number;
  }>;
export type OperationStartRequestV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-start-request"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    journalDigest: string;
    policyIdentity: PolicyIdentityV1;
    preStateDigest: string;
    requestedAt: number;
  }>;
export type OperationStartReceiptV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-start-receipt"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    state: "running";
    policyIdentity: PolicyIdentityV1;
    acceptedAt: number;
  }>;
export type OperationOutputChunkV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-output-chunk"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    ordinal: number;
    payloadDigest: string;
    payload: string;
  }>;
export type OperationOutputChunkReceiptV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-output-chunk-receipt"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    ordinal: number;
    payloadDigest: string;
    acceptedAt: number;
  }>;
export type OperationOutputManifestV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-output-manifest"];
    disposition: "not-captured" | "captured" | "truncated";
    chunkDigests: readonly string[];
    aggregateDigest: string;
    redactedBytes: number;
    truncated: boolean;
  }>;
export type OperationOutputCategoryV1 = (typeof operationOutputSummaryCategoriesV1)[number];
export type OperationOutputTerminationV1 = (typeof operationOutputSummaryTerminationsV1)[number];
export type OperationOutputSummaryV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-output-summary"];
    stdoutCategories: readonly OperationOutputCategoryV1[];
    stderrCategories: readonly OperationOutputCategoryV1[];
    termination: OperationOutputTerminationV1;
  }>;
export type CommandResultV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["command-result"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    journalDigest: string;
    exitStatus: number;
    outputManifest: OperationOutputManifestV1;
    completedAt: number;
  }>;
export type CommandResultReceiptV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["command-result-receipt"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    outputManifestDigest: string;
    targetState: "succeeded" | "failed";
    acceptedAt: number;
  }>;
export type OperationResultV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-result"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    journalDigest: string;
    postStateDigest: string | null;
    containmentReportDigest: string;
    outputManifest: OperationOutputManifestV1;
    completedAt: number;
  }>;
export type OperationResultReceiptV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-result-receipt"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    containmentReportDigest: string;
    outputManifestDigest: string;
    targetState: "succeeded" | "failed";
    acceptedAt: number;
  }>;
export type OperationFailureStageV1 = "prelaunch" | "post-start";
export type OperationFailureReasonV1 =
  | "target-authority-changed"
  | "policy-refresh-unavailable"
  | "policy-changed"
  | "authoritative-state-unavailable"
  | "report-construction-or-reservation-unavailable"
  | "mirror-admission-refused"
  | "mirror-admission-unavailable";
export type OperationFailureRequestV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-failure-request"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    journalDigest: string;
    stage: OperationFailureStageV1;
    failureReason: OperationFailureReasonV1;
    failedAt: number;
  }>;
export type OperationFailureReceiptV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-failure-receipt"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    journalDigest: string;
    stage: OperationFailureStageV1;
    failureReason: OperationFailureReasonV1;
    targetState: "failed";
    acceptedAt: number;
  }>;
export type OperationJournalRecordV1 = Base &
  Readonly<{
    schemaId: (typeof operationSchemaIdsV1)["operation-journal-record"];
    operationId: string;
    deliveryAttemptId: string;
    offerDigest: string;
    targetBinding: TargetBindingV1;
    phase: "received" | "preflight-accepted" | "start-accepted" | "terminal";
    policyIdentity: PolicyIdentityV1;
    preStateDigest: string | null;
    startReceiptDigest: string | null;
    containmentReportDigest: string | null;
    resultDigest: string | null;
    terminalDisposition:
      | "prelaunch-failed"
      | "post-start-failed"
      | "report-pending"
      | "result-pending"
      | "completed"
      | null;
    failureReason:
      | "target-authority-changed"
      | "policy-refresh-unavailable"
      | "policy-changed"
      | "authoritative-state-unavailable"
      | "report-construction-or-reservation-unavailable"
      | "mirror-admission-refused"
      | "mirror-admission-unavailable"
      | null;
    nextOutputOrdinal: number;
    outputCaptureStarted: boolean;
    updatedAt: number;
  }>;
export type OperationMessageV1 =
  | OperationTargetSnapshotV1
  | OperationRequestV1
  | CommandRequestV1
  | OperationOfferV1
  | CommandOfferV1
  | OperationAcknowledgementRequestV1
  | OperationAcknowledgementReceiptV1
  | OperationStartRequestV1
  | OperationStartReceiptV1
  | OperationOutputChunkV1
  | OperationOutputChunkReceiptV1
  | OperationOutputManifestV1
  | OperationOutputSummaryV1
  | CommandResultV1
  | CommandResultReceiptV1
  | OperationResultV1
  | OperationResultReceiptV1
  | OperationFailureRequestV1
  | OperationFailureReceiptV1
  | OperationJournalRecordV1;

export class OperationProtocolError extends Error {
  constructor() {
    super("invalid-operation");
    this.name = "OperationProtocolError";
  }
}
const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const identity = /^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9][a-z0-9-]{0,98}\/[a-z0-9][a-z0-9+@._-]{0,127}$/;
const operations = new Set(["install", "upgrade", "uninstall"]);
// The operator's explicit answer to Homebrew's --greedy question. There is
// deliberately no default: nothing in the contract distinguishes a cask with
// real versioning from an application that updates itself, so the choice is
// carried rather than guessed.
const caskUpgradePolicies = new Set(["skip-self-updating", "include-self-updating"]);
function isCaskUpgrade(object: Record<string, unknown>): boolean {
  return (
    object.operation === "upgrade" &&
    typeof object.target === "object" &&
    object.target !== null &&
    (object.target as Record<string, unknown>).kind === "cask"
  );
}
const commandSubcommands = new Map<BrewCommandSubcommandV1, boolean>([
  ["config", false],
  ["deps", false],
  ["doctor", false],
  ["info", false],
  ["leaves", false],
  ["list", false],
  ["outdated", false],
  ["search", false],
  ["tap-info", false],
  ["uses", false],
  ["cleanup", true],
  ["link", true],
  ["unlink", true],
  ["pin", true],
  ["unpin", true],
  ["update", true],
]);
const failureStages = new Set<OperationFailureStageV1>(["prelaunch", "post-start"]);
const outputCategories = new Set<string>(operationOutputSummaryCategoriesV1);
const outputTerminations = new Set<string>(operationOutputSummaryTerminationsV1);
const schemaIDs = new Set<string>(Object.values(operationSchemaIdsV1));
const encoder = new TextEncoder();

export function decodeOperationV1(bytes: Uint8Array): OperationMessageV1 {
  const preliminary = decodeStrictProtocolJSONObject(
    bytes,
    operationTransportLimitsV1.messageIngressBytes,
    commandLimitsV1.nestingDepth,
    commandLimitsV1.aggregateJsonNodes,
  );
  const preliminarySchema = string(preliminary.schemaId);
  const output = operationOutputSchemaV1(preliminarySchema);
  const offer = preliminarySchema === operationSchemaIdsV1["operation-offer"];
  const value = decodeStrictProtocolJSONObject(
    bytes,
    output
      ? operationOutputLimitsV1.ingressBytes
      : offer
        ? operationTransportLimitsV1.offerIngressBytes
        : commandLimitsV1.ingressBytes,
    output ? operationOutputLimitsV1.nestingDepth : commandLimitsV1.nestingDepth,
    output ? operationOutputLimitsV1.aggregateJsonNodes : commandLimitsV1.aggregateJsonNodes,
  );
  validateOperationV1(value);
  if (preliminarySchema === operationSchemaIdsV1["operation-output-summary"])
    assertCanonicalSummaryPayload(bytes, value);
  return value as OperationMessageV1;
}
export function decodeOperationOutputSummaryV1(bytes: Uint8Array): OperationOutputSummaryV1 {
  const value = decodeStrictProtocolJSONObject(
    bytes,
    operationOutputLimitsV1.ingressBytes,
    operationOutputLimitsV1.nestingDepth,
    operationOutputLimitsV1.aggregateJsonNodes,
  );
  validateOperationV1(value);
  if (value.schemaId !== operationSchemaIdsV1["operation-output-summary"]) fail();
  assertCanonicalSummaryPayload(bytes, value);
  return value as OperationOutputSummaryV1;
}
export function buildOperationBytesV1(value: OperationMessageV1): Uint8Array {
  validateOperationV1(value);
  return frame(
    [
      encoder.encode(operationDomainV1),
      encoder.encode(value.schemaId),
      encoder.encode(canonical(value)),
    ],
    operationFrameLengthBytesV1(value.schemaId),
  );
}
export function hashOperationV1(value: OperationMessageV1): Uint8Array {
  return new Uint8Array(createHash("sha256").update(buildOperationBytesV1(value)).digest());
}
export function encodeOperationDigestV1(bytes: Uint8Array): string {
  return encodeCanonicalBase64urlV1(bytes);
}
export function hashOperationDigestV1(value: OperationMessageV1): string {
  return encodeOperationDigestV1(hashOperationV1(value));
}
export function buildOperationOfferBytesV1(value: OperationOfferDraftV1): Uint8Array {
  validateOperationOfferDraftV1(value);
  return frame(
    [
      encoder.encode(operationDomainV1),
      encoder.encode(operationSchemaIdsV1["operation-offer"]),
      encoder.encode(
        canonical({
          schemaId: operationSchemaIdsV1["operation-offer"],
          protocolVersion: commandLimitsV1.protocolVersion,
          ...value,
        }),
      ),
    ],
    commandLimitsV1.frameLengthBytes,
  );
}
export function hashOperationOfferV1(value: OperationOfferDraftV1): Uint8Array {
  return new Uint8Array(createHash("sha256").update(buildOperationOfferBytesV1(value)).digest());
}
export function buildOperationOfferV1(value: OperationOfferDraftV1): OperationOfferV1 {
  validateOperationOfferDraftV1(value);
  const offer = {
    schemaId: operationSchemaIdsV1["operation-offer"],
    protocolVersion: commandLimitsV1.protocolVersion,
    ...value,
    offerDigest: encodeOperationDigestV1(hashOperationOfferV1(value)),
  } as OperationOfferV1;
  validateOperationV1(offer);
  return offer;
}
export function verifyOperationOfferDigestV1(value: OperationOfferV1): boolean {
  try {
    validateOperationV1(value, false);
    const { schemaId: _schemaId, protocolVersion: _protocolVersion, offerDigest, ...draft } = value;
    return encodeOperationDigestV1(hashOperationOfferV1(draft)) === offerDigest;
  } catch {
    return false;
  }
}
export function buildCommandOfferBytesV1(value: CommandOfferDraftV1): Uint8Array {
  const offer = {
    schemaId: operationSchemaIdsV1["command-offer"],
    protocolVersion: commandLimitsV1.protocolVersion,
    ...value,
    offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
  } as CommandOfferV1;
  validateOperationV1(offer, false);
  return frame(
    [
      encoder.encode(operationDomainV1),
      encoder.encode(operationSchemaIdsV1["command-offer"]),
      encoder.encode(
        canonical({
          schemaId: operationSchemaIdsV1["command-offer"],
          protocolVersion: commandLimitsV1.protocolVersion,
          ...value,
        }),
      ),
    ],
    commandLimitsV1.frameLengthBytes,
  );
}
export function hashCommandOfferV1(value: CommandOfferDraftV1): Uint8Array {
  return new Uint8Array(createHash("sha256").update(buildCommandOfferBytesV1(value)).digest());
}
export function buildCommandOfferV1(value: CommandOfferDraftV1): CommandOfferV1 {
  const offer = {
    schemaId: operationSchemaIdsV1["command-offer"],
    protocolVersion: commandLimitsV1.protocolVersion,
    ...value,
    offerDigest: encodeOperationDigestV1(hashCommandOfferV1(value)),
  } as CommandOfferV1;
  validateOperationV1(offer);
  return offer;
}
export function verifyCommandOfferDigestV1(value: CommandOfferV1): boolean {
  try {
    validateOperationV1(value, false);
    const { schemaId: _schemaId, protocolVersion: _protocolVersion, offerDigest, ...draft } = value;
    return encodeOperationDigestV1(hashCommandOfferV1(draft)) === offerDigest;
  } catch {
    return false;
  }
}
export function verifyOperationOutputManifestV1(
  manifest: OperationOutputManifestV1,
  chunks: readonly OperationOutputChunkV1[],
  operationId: string,
  deliveryAttemptId: string,
  offerDigest: string,
): boolean {
  try {
    validateManifest(manifest);
    uuidValue(operationId);
    uuidValue(deliveryAttemptId);
    digest(offerDigest);
    if (chunks.length !== manifest.chunkDigests.length) return false;
    if (manifest.disposition === "not-captured") return chunks.length === 0;
    if (chunks.length !== 1) return false;
    const chunk = chunks[0]!;
    validateOperationV1(chunk);
    if (
      chunk.operationId !== operationId ||
      chunk.deliveryAttemptId !== deliveryAttemptId ||
      chunk.offerDigest !== offerDigest ||
      chunk.ordinal !== 0 ||
      chunk.payloadDigest !== manifest.chunkDigests[0]
    )
      fail();
    const payload = payloadBytes(chunk.payload);
    decodeOperationOutputSummaryV1(payload);
    return (
      payload.byteLength === manifest.redactedBytes &&
      encodeOperationDigestV1(new Uint8Array(createHash("sha256").update(payload).digest())) ===
        manifest.aggregateDigest
    );
  } catch {
    return false;
  }
}
function validateOperationOfferDraftV1(value: unknown): asserts value is OperationOfferDraftV1 {
  const object = record(value);
  const draftFields = [
    "operationId",
    "deliveryAttemptId",
    "requestDigest",
    "targetBinding",
    "operation",
    "target",
    "policyIdentity",
    "offeredAt",
    "leaseExpiresAt",
  ];
  exact(object, isCaskUpgrade(object) ? [...draftFields, "caskUpgradePolicy"] : draftFields);
  uuidValue(object.operationId);
  uuidValue(object.deliveryAttemptId);
  digest(object.requestDigest);
  binding(object.targetBinding);
  if (!operations.has(string(object.operation))) fail();
  packageReference(object.target);
  if (
    record(object.target).kind === "cask" &&
    object.operation !== "upgrade" &&
    object.operation !== "uninstall"
  )
    fail();
  if (isCaskUpgrade(object)) {
    if (!caskUpgradePolicies.has(string(object.caskUpgradePolicy))) fail();
  } else if ("caskUpgradePolicy" in object) fail();
  policy(object.policyIdentity);
  const offeredAt = integer(object.offeredAt);
  const leaseExpiresAt = integer(object.leaseExpiresAt);
  if (
    leaseExpiresAt <= offeredAt ||
    leaseExpiresAt - offeredAt > operationTransportLimitsV1.offerLeaseSeconds
  )
    fail();
}

function validateOperationV1(
  value: unknown,
  verifyOfferDigest = true,
): asserts value is Record<string, unknown> {
  const object = record(value);
  const schemaId = string(object.schemaId);
  if (!schemaIDs.has(schemaId) || object.protocolVersion !== commandLimitsV1.protocolVersion)
    fail();
  const common = ["schemaId", "protocolVersion"];
  const fields: Record<string, readonly string[]> = {
    [operationSchemaIdsV1["operation-target-snapshot"]]: [...common, "targets"],
    [operationSchemaIdsV1["operation-request"]]: [
      ...common,
      "operationId",
      "operation",
      "target",
      "targetSnapshotDigest",
      "creator",
      "createdAt",
    ],
    [operationSchemaIdsV1["command-request"]]: [
      ...common,
      "operationId",
      "subcommand",
      "mutating",
      "target",
      "flags",
      "targetSnapshotDigest",
      "creator",
      "createdAt",
    ],
    [operationSchemaIdsV1["operation-offer"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "requestDigest",
      "targetBinding",
      "operation",
      "target",
      "policyIdentity",
      "offeredAt",
      "leaseExpiresAt",
      "offerDigest",
    ],
    [operationSchemaIdsV1["command-offer"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "requestDigest",
      "targetBinding",
      "subcommand",
      "mutating",
      "target",
      "flags",
      "policyIdentity",
      "offeredAt",
      "leaseExpiresAt",
      "offerDigest",
    ],
    [operationSchemaIdsV1["operation-acknowledgement-request"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "journalDigest",
      "acknowledgedAt",
    ],
    [operationSchemaIdsV1["operation-acknowledgement-receipt"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "journalDigest",
      "state",
      "acceptedAt",
    ],
    [operationSchemaIdsV1["operation-start-request"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "journalDigest",
      "policyIdentity",
      "preStateDigest",
      "requestedAt",
    ],
    [operationSchemaIdsV1["operation-start-receipt"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "state",
      "policyIdentity",
      "acceptedAt",
    ],
    [operationSchemaIdsV1["operation-output-chunk"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "ordinal",
      "payloadDigest",
      "payload",
    ],
    [operationSchemaIdsV1["operation-output-chunk-receipt"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "ordinal",
      "payloadDigest",
      "acceptedAt",
    ],
    [operationSchemaIdsV1["operation-output-manifest"]]: [
      ...common,
      "disposition",
      "chunkDigests",
      "aggregateDigest",
      "redactedBytes",
      "truncated",
    ],
    [operationSchemaIdsV1["operation-output-summary"]]: [
      ...common,
      "stdoutCategories",
      "stderrCategories",
      "termination",
    ],
    [operationSchemaIdsV1["command-result"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "journalDigest",
      "exitStatus",
      "outputManifest",
      "completedAt",
    ],
    [operationSchemaIdsV1["command-result-receipt"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "outputManifestDigest",
      "targetState",
      "acceptedAt",
    ],
    [operationSchemaIdsV1["operation-result"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "journalDigest",
      "postStateDigest",
      "containmentReportDigest",
      "outputManifest",
      "completedAt",
    ],
    [operationSchemaIdsV1["operation-result-receipt"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "containmentReportDigest",
      "outputManifestDigest",
      "targetState",
      "acceptedAt",
    ],
    [operationSchemaIdsV1["operation-failure-request"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "journalDigest",
      "stage",
      "failureReason",
      "failedAt",
    ],
    [operationSchemaIdsV1["operation-failure-receipt"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "journalDigest",
      "stage",
      "failureReason",
      "targetState",
      "acceptedAt",
    ],
    [operationSchemaIdsV1["operation-journal-record"]]: [
      ...common,
      "operationId",
      "deliveryAttemptId",
      "offerDigest",
      "targetBinding",
      "phase",
      "policyIdentity",
      "preStateDigest",
      "startReceiptDigest",
      "containmentReportDigest",
      "resultDigest",
      "terminalDisposition",
      "failureReason",
      "nextOutputOrdinal",
      "outputCaptureStarted",
      "updatedAt",
    ],
  };
  const expected =
    (schemaId === operationSchemaIdsV1["operation-request"] ||
      schemaId === operationSchemaIdsV1["operation-offer"]) &&
    isCaskUpgrade(object)
      ? [...fields[schemaId]!, "caskUpgradePolicy"]
      : fields[schemaId]!;
  exact(object, expected);
  for (const key of ["operationId", "deliveryAttemptId", "endpointId", "deviceKeyId"])
    if (key in object) uuidValue(object[key]);
  for (const key of [
    "targetSnapshotDigest",
    "requestDigest",
    "offerDigest",
    "journalDigest",
    "preStateDigest",
    "postStateDigest",
    "containmentReportDigest",
    "resultDigest",
    "startReceiptDigest",
    "outputManifestDigest",
    "payloadDigest",
    "aggregateDigest",
    "deviceKeyFingerprint",
    "authenticatedEnvelopeDigest",
  ])
    if (key in object && object[key] !== null) digest(object[key]);
  if ("operation" in object && !operations.has(string(object.operation))) fail();
  if ("subcommand" in object) {
    const mutating = commandSubcommands.get(string(object.subcommand) as BrewCommandSubcommandV1);
    if (
      mutating === undefined ||
      object.mutating !== mutating ||
      !Array.isArray(object.flags) ||
      object.flags.length
    )
      fail();
    if (["info", "deps", "uses"].includes(string(object.subcommand)) && object.target === null)
      fail();
    if (object.target !== null) packageReference(object.target);
  }
  if ("creator" in object) operationRequestCreator(object.creator);
  if ("target" in object && object.target !== null) packageReference(object.target);
  if ("targetBinding" in object) binding(object.targetBinding);
  if ("policyIdentity" in object) policy(object.policyIdentity);
  if (
    "operation" in object &&
    "target" in object &&
    object.target !== null &&
    record(object.target).kind === "cask" &&
    object.operation !== "upgrade" &&
    object.operation !== "uninstall"
  )
    fail();
  if ("caskUpgradePolicy" in object && !caskUpgradePolicies.has(string(object.caskUpgradePolicy)))
    fail();
  if (schemaId === operationSchemaIdsV1["operation-target-snapshot"]) {
    const targets = array(object.targets);
    if (!targets.length || targets.length > commandLimitsV1.operationTargets) fail();
    let prior = "";
    for (const target of targets) {
      const entry = record(target);
      exact(entry, ["targetBinding", "policyIdentity"]);
      binding(entry.targetBinding);
      policy(entry.policyIdentity);
      const endpointId = record(entry.targetBinding).endpointId as string;
      if (endpointId <= prior) fail();
      prior = endpointId;
    }
  }
  if (
    (schemaId === operationSchemaIdsV1["operation-offer"] ||
      schemaId === operationSchemaIdsV1["command-offer"]) &&
    (integer(object.leaseExpiresAt) <= integer(object.offeredAt) ||
      integer(object.leaseExpiresAt) - integer(object.offeredAt) >
        operationTransportLimitsV1.offerLeaseSeconds ||
      (schemaId === operationSchemaIdsV1["operation-offer"] &&
        verifyOfferDigest &&
        !verifyOperationOfferDigestV1(object as OperationOfferV1)) ||
      (schemaId === operationSchemaIdsV1["command-offer"] &&
        verifyOfferDigest &&
        !verifyCommandOfferDigestV1(object as CommandOfferV1)))
  )
    fail();
  if (
    schemaId === operationSchemaIdsV1["operation-acknowledgement-receipt"] &&
    object.state !== "acknowledged"
  )
    fail();
  if (schemaId === operationSchemaIdsV1["operation-start-receipt"] && object.state !== "running")
    fail();
  if (schemaId === operationSchemaIdsV1["operation-output-chunk"]) {
    const payload = payloadBytes(string(object.payload));
    if (
      integer(object.ordinal) >= operationOutputLimitsV1.chunkCount ||
      integer(object.ordinal) !== 0 ||
      payload.byteLength > operationOutputLimitsV1.chunkBytes ||
      encodeOperationDigestV1(new Uint8Array(createHash("sha256").update(payload).digest())) !==
        object.payloadDigest
    )
      fail();
    decodeOperationOutputSummaryV1(payload);
  }
  if (
    schemaId === operationSchemaIdsV1["operation-output-chunk-receipt"] &&
    (integer(object.ordinal) >= operationOutputLimitsV1.chunkCount || integer(object.ordinal) !== 0)
  )
    fail();
  if (schemaId === operationSchemaIdsV1["operation-output-manifest"]) validateManifest(object);
  if (schemaId === operationSchemaIdsV1["operation-output-summary"]) validateOutputSummary(object);
  if (schemaId === operationSchemaIdsV1["command-result"]) {
    if (integer(object.exitStatus) > commandLimitsV1.exitStatusMaximum) fail();
    validateManifest(record(object.outputManifest));
  }
  if (
    schemaId === operationSchemaIdsV1["command-result-receipt"] &&
    object.targetState !== "succeeded" &&
    object.targetState !== "failed"
  )
    fail();
  if (schemaId === operationSchemaIdsV1["operation-result"]) {
    if (object.postStateDigest !== null) digest(object.postStateDigest);
    validateManifest(record(object.outputManifest));
  }
  if (
    schemaId === operationSchemaIdsV1["operation-result-receipt"] &&
    object.targetState !== "succeeded" &&
    object.targetState !== "failed"
  )
    fail();
  if (
    (schemaId === operationSchemaIdsV1["operation-failure-request"] ||
      schemaId === operationSchemaIdsV1["operation-failure-receipt"]) &&
    !validOperationFailureV1(string(object.stage), string(object.failureReason))
  )
    fail();
  if (
    schemaId === operationSchemaIdsV1["operation-failure-receipt"] &&
    object.targetState !== "failed"
  )
    fail();
  if (schemaId === operationSchemaIdsV1["operation-journal-record"]) journal(object);
  for (const key of [
    "createdAt",
    "offeredAt",
    "leaseExpiresAt",
    "acknowledgedAt",
    "requestedAt",
    "acceptedAt",
    "ordinal",
    "redactedBytes",
    "completedAt",
    "exitStatus",
    "failedAt",
    "nextOutputOrdinal",
    "updatedAt",
  ])
    if (key in object) integer(object[key]);
}
function validateOutputSummary(value: Record<string, unknown>): void {
  const categories = (items: unknown): void => {
    const values = array(items);
    let prior = "";
    for (const item of values) {
      const category = string(item);
      if (!outputCategories.has(category as OperationOutputCategoryV1) || category <= prior) fail();
      prior = category;
    }
  };
  categories(value.stdoutCategories);
  categories(value.stderrCategories);
  if (!outputTerminations.has(string(value.termination) as OperationOutputTerminationV1)) fail();
}
function assertCanonicalSummaryPayload(bytes: Uint8Array, value: Record<string, unknown>): void {
  if (Buffer.from(bytes).toString("utf8") !== canonical(value)) fail();
}
function validateManifest(value: Record<string, unknown>): void {
  exact(value, [
    "schemaId",
    "protocolVersion",
    "disposition",
    "chunkDigests",
    "aggregateDigest",
    "redactedBytes",
    "truncated",
  ]);
  if (
    value.schemaId !== operationSchemaIdsV1["operation-output-manifest"] ||
    value.protocolVersion !== 1
  )
    fail();
  const chunks = array(value.chunkDigests);
  if (chunks.length > operationOutputLimitsV1.chunkCount) fail();
  for (const item of chunks) digest(item);
  digest(value.aggregateDigest);
  const bytes = integer(value.redactedBytes);
  if (
    bytes > operationOutputLimitsV1.totalBytes ||
    typeof value.truncated !== "boolean" ||
    !["not-captured", "captured", "truncated"].includes(string(value.disposition))
  )
    fail();
  if (
    value.disposition === "not-captured" &&
    (chunks.length ||
      bytes ||
      value.truncated ||
      value.aggregateDigest !==
        encodeOperationDigestV1(
          new Uint8Array(createHash("sha256").update(Buffer.alloc(0)).digest()),
        ))
  )
    fail();
  if (value.disposition !== "not-captured" && chunks.length !== 1) fail();
  if (value.disposition === "captured" && value.truncated) fail();
  if (value.disposition === "truncated" && !value.truncated) fail();
}
function journal(value: Record<string, unknown>): void {
  const phase = string(value.phase);
  const next = integer(value.nextOutputOrdinal);
  if (typeof value.outputCaptureStarted !== "boolean") fail();
  if (
    (!value.outputCaptureStarted && next !== 0) ||
    (value.outputCaptureStarted && value.startReceiptDigest === null)
  )
    fail();
  if (
    !["received", "preflight-accepted", "start-accepted", "terminal"].includes(phase) ||
    next > operationOutputLimitsV1.chunkCount ||
    ((phase === "received" || phase === "preflight-accepted") && next !== 0)
  )
    fail();
  const nullable = (key: string) => value[key] === null || (digest(value[key]), true);
  if (
    !["preStateDigest", "startReceiptDigest", "containmentReportDigest", "resultDigest"].every(
      nullable,
    )
  )
    fail();
  // Output is evidence of an accepted launch. A report can classify a
  // prelaunch denial, but it cannot make pre-start output progress durable.
  if (value.startReceiptDigest === null && next !== 0) fail();
  const requirement: Record<string, readonly boolean[]> = {
    received: [false, false, false, false],
    "preflight-accepted": [true, false, false, false],
    "start-accepted": [true, true, false, false],
  };
  const present = [
    "preStateDigest",
    "startReceiptDigest",
    "containmentReportDigest",
    "resultDigest",
  ].map((key) => value[key] !== null);
  const disposition = value.terminalDisposition;
  const failureReason = value.failureReason;
  const dispositions = new Set([
    "prelaunch-failed",
    "post-start-failed",
    "report-pending",
    "result-pending",
    "completed",
  ]);
  const reasons = new Set([
    "target-authority-changed",
    "policy-refresh-unavailable",
    "policy-changed",
    "authoritative-state-unavailable",
    "report-construction-or-reservation-unavailable",
    "mirror-admission-refused",
    "mirror-admission-unavailable",
  ]);
  if (phase !== "terminal") {
    if (
      present.some((item, index) => item !== requirement[phase]![index]) ||
      disposition !== null ||
      failureReason !== null ||
      ((phase === "received" || phase === "preflight-accepted") && value.outputCaptureStarted)
    )
      fail();
    return;
  }
  if (!dispositions.has(string(disposition))) fail();
  if (failureReason !== null && !reasons.has(string(failureReason))) fail();
  switch (disposition) {
    case "prelaunch-failed":
      if (
        failureReason === null ||
        value.outputCaptureStarted ||
        value.startReceiptDigest !== null ||
        value.containmentReportDigest !== null ||
        value.resultDigest !== null ||
        next !== 0
      )
        fail();
      return;
    case "post-start-failed":
      // Mirror admission reasons happen before start (protocol batch 2026-11-29).
      if (
        failureReason === null ||
        failureReason === "mirror-admission-refused" ||
        failureReason === "mirror-admission-unavailable" ||
        value.preStateDigest === null ||
        value.startReceiptDigest === null ||
        value.resultDigest !== null
      )
        fail();
      return;
    case "report-pending":
      if (
        failureReason !== null ||
        value.containmentReportDigest === null ||
        value.resultDigest !== null
      )
        fail();
      return;
    case "result-pending":
    case "completed":
      if (
        failureReason !== null ||
        value.preStateDigest === null ||
        value.containmentReportDigest === null ||
        value.resultDigest === null
      )
        fail();
  }
}
function validOperationFailureV1(stage: string, reason: string): boolean {
  if (!failureStages.has(stage as OperationFailureStageV1)) return false;
  if (stage === "prelaunch")
    return [
      "target-authority-changed",
      "policy-refresh-unavailable",
      "policy-changed",
      "authoritative-state-unavailable",
      "mirror-admission-refused",
      "mirror-admission-unavailable",
    ].includes(reason);
  return [
    "target-authority-changed",
    "policy-changed",
    "authoritative-state-unavailable",
    "report-construction-or-reservation-unavailable",
  ].includes(reason);
}
function policy(value: unknown): void {
  const object = record(value);
  exact(object, ["effectiveRevision", "authenticatedEnvelopeDigest"]);
  integer(object.effectiveRevision);
  digest(object.authenticatedEnvelopeDigest);
}
function binding(value: unknown): void {
  const object = record(value);
  exact(object, ["endpointId", "deviceKeyId", "deviceKeyFingerprint", "authorityVersion"]);
  uuidValue(object.endpointId);
  uuidValue(object.deviceKeyId);
  digest(object.deviceKeyFingerprint);
  integer(object.authorityVersion);
}
function packageReference(value: unknown): void {
  const object = record(value);
  exact(object, ["kind", "identity"]);
  if (
    (object.kind !== "formula" && object.kind !== "cask") ||
    !identity.test(string(object.identity)) ||
    encoder.encode(string(object.identity)).byteLength > commandLimitsV1.packageIdentityUtf8Bytes
  )
    fail();
}
function operationRequestCreator(value: unknown): void {
  const creator = record(value);
  if (creator.kind === "console-user") {
    exact(creator, ["kind", "userId"]);
    uuidValue(creator.userId);
    return;
  }
  if (creator.kind !== "device-self-service") fail();
  exact(creator, ["kind", "deviceId", "localUser"]);
  uuidValue(creator.deviceId);
  const localUser = record(creator.localUser);
  exact(localUser, ["kind", "uid", "auditSessionId"]);
  if (localUser.kind !== "local-macos-user") fail();
  const uid = integer(localUser.uid);
  const auditSessionId = integer(localUser.auditSessionId);
  if (
    uid < catalogueLimitsV1.localUserUIDMinimum ||
    uid > catalogueLimitsV1.localUserUIDMaximum ||
    auditSessionId < catalogueLimitsV1.localUserAuditSessionIDMinimum ||
    auditSessionId > catalogueLimitsV1.localUserAuditSessionIDMaximum
  )
    fail();
}
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (value !== null && typeof value === "object") {
    const object = record(value);
    return `{${Object.keys(object)
      .sort()
      .map((key) => `${JSON.stringify(key)}:${canonical(object[key])}`)
      .join(",")}}`;
  }
  return JSON.stringify(value);
}
function operationOutputSchemaV1(schemaId: string): boolean {
  return (
    schemaId === operationSchemaIdsV1["operation-output-chunk"] ||
    schemaId === operationSchemaIdsV1["operation-output-chunk-receipt"] ||
    schemaId === operationSchemaIdsV1["operation-output-manifest"] ||
    schemaId === operationSchemaIdsV1["operation-output-summary"]
  );
}
function operationFrameLengthBytesV1(schemaId: string): number {
  return operationOutputSchemaV1(schemaId)
    ? operationOutputLimitsV1.frameLengthBytes
    : commandLimitsV1.frameLengthBytes;
}
function frame(values: readonly Uint8Array[], frameLengthBytes: number): Uint8Array {
  if (!Number.isSafeInteger(frameLengthBytes) || frameLengthBytes < 1 || frameLengthBytes > 4)
    fail();
  const maximum = 2 ** (frameLengthBytes * 8) - 1;
  const size = values.reduce((total, value) => total + frameLengthBytes + value.byteLength, 0);
  const result = new Uint8Array(size);
  let offset = 0;
  for (const value of values) {
    if (value.byteLength > maximum) fail();
    let remaining = value.byteLength;
    for (let index = frameLengthBytes - 1; index >= 0; index -= 1) {
      result[offset + index] = remaining & 255;
      remaining = Math.floor(remaining / 256);
    }
    result.set(value, offset + frameLengthBytes);
    offset += frameLengthBytes + value.byteLength;
  }
  return result;
}
function record(value: unknown): Record<string, unknown> {
  if (value === null || typeof value !== "object" || Array.isArray(value)) fail();
  return value as Record<string, unknown>;
}
function array(value: unknown): unknown[] {
  if (!Array.isArray(value)) fail();
  return value;
}
function string(value: unknown): string {
  if (typeof value !== "string") fail();
  return value;
}
function integer(value: unknown): number {
  if (
    !Number.isSafeInteger(value) ||
    typeof value !== "number" ||
    value < 0 ||
    value > commandLimitsV1.maximumSafeInteger
  )
    fail();
  return value;
}
function uuidValue(value: unknown): void {
  if (!uuid.test(string(value))) fail();
}
function digest(value: unknown): void {
  try {
    decodeCanonicalBase64urlV1(string(value), commandLimitsV1.digestBytes);
  } catch {
    fail();
  }
}
function payloadBytes(value: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(value)) fail();
  const bytes = new Uint8Array(Buffer.from(value, "base64url"));
  if (Buffer.from(bytes).toString("base64url") !== value) fail();
  return bytes;
}
function exact(value: Record<string, unknown>, keys: readonly string[]): void {
  const actual = Object.keys(value);
  if (actual.length !== keys.length || actual.some((key) => !keys.includes(key))) fail();
}
function fail(): never {
  throw new OperationProtocolError();
}
