import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));
const commitmentLimits = read("schema/device-enrollment-commitment-limits.v1.json");
const commitment = read("schema/device-enrollment-commitment.v1.schema.json");
const containmentLimits = read("schema/homebrew-containment-report-limits.v1.json");
const containment = read("schema/homebrew-containment-report.v1.schema.json");
const containmentVector = read("vectors/valid/homebrew-containment-report-v1.json");
const tapOperation = read("schema/tap-operation.v1.schema.json");
const operationSchema = read("schema/operation.v1.schema.json");
const endpointUpdateLimits = read("schema/endpoint-update-limits.v1.json");
const endpointUpdateManifest = read("schema/endpoint-update-manifest.v1.schema.json");
const rollbackDirective = read("schema/rollback-directive.v1.schema.json");
const endpointUpdateVector = read("vectors/valid/endpoint-update-v1.json");
const endpointUpdateRolloutLimits = read("schema/endpoint-update-rollout-limits.v1.json");
const endpointUpdateRollout = read("schema/endpoint-update-rollout.v1.schema.json");
const endpointUpdateDeliveryPath = resolve(root, "schema/endpoint-update-delivery.v1.schema.json");
const endpointUpdateDelivery = read("schema/endpoint-update-delivery.v1.schema.json");
const endpointUpdateDeliveryVector = read("vectors/valid/endpoint-update-delivery-v1.json");
const agentDiagnosticsConfigurationPath = resolve(
  root,
  "schema/agent-diagnostics-configuration.v1.schema.json",
);
const agentDiagnosticsConfiguration = read("schema/agent-diagnostics-configuration.v1.schema.json");
const agentDiagnosticsLimits = read("schema/agent-diagnostics-limits.v1.json");

const canonicalBase64URLPattern = (bytes) => `^[A-Za-z0-9_-]{${Math.ceil((bytes * 8) / 6)}}$`;

test("Wave 2 protocol schema constraints come from their dedicated limits", () => {
  assert.equal(
    commitment.$defs.safePositiveInteger.minimum,
    commitmentLimits.minimumPositiveInteger,
  );
  assert.equal(commitment.$defs.safePositiveInteger.maximum, commitmentLimits.maximumSafeInteger);
  assert.equal(commitment.$defs.unixSeconds.minimum, commitmentLimits.minimumUnixSeconds);
  assert.equal(commitment.$defs.unixSeconds.maximum, commitmentLimits.maximumUnixSeconds);
  assert.equal(
    commitment.$defs.base64url32.pattern,
    canonicalBase64URLPattern(commitmentLimits.digestBytes),
  );
  assert.equal(
    commitment.$defs.base64url64.pattern,
    canonicalBase64URLPattern(commitmentLimits.signatureBytes),
  );

  assert.equal(containment.properties.protocolVersion.const, containmentLimits.protocolVersion);
  assert.equal(containment.$defs.safeInteger.minimum, containmentLimits.minimumEffectiveRevision);
  assert.equal(containment.$defs.safeInteger.maximum, containmentLimits.maximumSafeInteger);
  assert.equal(
    containment.properties.unexpectedChanges.maxItems,
    containmentLimits.unexpectedChanges,
  );
  assert.equal(
    containment.$defs.reference.properties.identity.maxLength,
    containmentLimits.packageIdentityUtf8Bytes,
  );
  assert.equal(
    containment.$defs.base64url32.pattern,
    canonicalBase64URLPattern(containmentLimits.digestBytes),
  );
});

test("the shared containment vector conforms to the closed schema", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true })
    .addFormat("uri", { type: "string", validate: (value) => URL.canParse(value) })
    .addSchema(operationSchema)
    .addSchema(tapOperation)
    .compile(containment);
  assert.equal(validate(containmentVector.report), true, JSON.stringify(validate.errors));
  assert.equal(validate({ ...containmentVector.report, unknown: true }), false);
  assert.equal(
    validate({
      ...containmentVector.report,
      operation: "tap-add",
      target: { kind: "tap", identity: "brewmdm/tools" },
    }),
    true,
    JSON.stringify(validate.errors),
  );
});

test("endpoint update schemas derive numeric constraints from their dedicated limits", () => {
  for (const name of ["nestingDepth", "aggregateJsonNodes"]) {
    assert.equal(typeof endpointUpdateLimits[name], "number");
    assert.equal(Number.isSafeInteger(endpointUpdateLimits[name]), true);
  }
  assert.equal(
    endpointUpdateManifest.properties.protocolVersion.const,
    endpointUpdateLimits.protocolVersion,
  );
  assert.equal(
    endpointUpdateManifest.$defs.safeInteger.maximum,
    endpointUpdateLimits.maximumSafeInteger,
  );
  assert.equal(
    rollbackDirective.$defs.safeInteger.maximum,
    endpointUpdateLimits.maximumSafeInteger,
  );
  assert.equal(
    endpointUpdateManifest.$defs.packageIdentifier.maxLength,
    endpointUpdateLimits.packageIdentifierUtf8Bytes,
  );
  assert.equal(
    endpointUpdateManifest.$defs.version.maxLength,
    endpointUpdateLimits.releaseVersionUtf8Bytes,
  );
  assert.equal(
    endpointUpdateManifest.$defs.compatibilityVersion.maxLength,
    endpointUpdateLimits.compatibilityVersionUtf8Bytes,
  );
  assert.equal(
    endpointUpdateManifest.$defs.positiveSafeInteger.minimum,
    endpointUpdateLimits.minimumPackageSizeBytes,
  );
  assert.equal(
    endpointUpdateManifest.$defs.positiveSafeInteger.maximum,
    endpointUpdateLimits.maximumPackageSizeBytes,
  );
  assert.equal(
    endpointUpdateManifest.$defs.digest.pattern,
    canonicalBase64URLPattern(endpointUpdateLimits.digestBytes),
  );
  assert.equal(
    rollbackDirective.$defs.digest.pattern,
    canonicalBase64URLPattern(endpointUpdateLimits.digestBytes),
  );
  assert.equal(
    endpointUpdateManifest.$defs.signature.pattern,
    canonicalBase64URLPattern(endpointUpdateLimits.signatureBytes),
  );
  assert.equal(
    rollbackDirective.$defs.signature.pattern,
    canonicalBase64URLPattern(endpointUpdateLimits.signatureBytes),
  );
});

test("endpoint update vectors conform to both closed schemas", () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  const manifest = ajv.compile(endpointUpdateManifest);
  const directive = ajv.compile(rollbackDirective);
  assert.equal(manifest(endpointUpdateVector.manifest), true, JSON.stringify(manifest.errors));
  assert.equal(
    directive(endpointUpdateVector.rollbackDirective),
    true,
    JSON.stringify(directive.errors),
  );
  assert.equal(manifest({ ...endpointUpdateVector.manifest, unknown: true }), false);
  assert.equal(
    manifest({
      ...endpointUpdateVector.manifest,
      packageSizeBytes: endpointUpdateLimits.maximumPackageSizeBytes + 1,
    }),
    false,
  );
  assert.equal(directive({ ...endpointUpdateVector.rollbackDirective, unknown: true }), false);
});

test("endpoint update rollout source fixes the three-ring closed contract", () => {
  assert.deepEqual(endpointUpdateRolloutLimits, {
    formatVersion: 1,
    ringCount: 3,
    maximumConcurrentStagingPerRing: 1,
    assignmentPollIntervalFloorSeconds: 300,
    automaticHaltFailureRatioBasisPoints: 1000,
    failureRatioBasisPointsDenominator: 10000,
    maximumReleasesRetained: 25,
    promotionHistoryEntriesMaximum: 100,
  });
  assert.deepEqual(endpointUpdateManifest.properties.rolloutRing.enum, [
    "canary",
    "early",
    "broad",
  ]);
  const validate = new Ajv2020({ allErrors: true, strict: true })
    .addFormat("date-time", true)
    .compile(endpointUpdateRollout);
  const rollout = {
    schemaId: "urn:brewmdm:protocol:endpoint-update-rollout:v1",
    protocolVersion: 1,
    releaseId: "11111111-1111-4111-8111-111111111111",
    releaseVersion: "0.2.0",
    manifests: Object.fromEntries(
      ["canary", "early", "broad"].map((ring, index) => [
        ring,
        {
          manifestId: `00000000-0000-4000-8000-00000000000${index + 1}`,
          manifestDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        },
      ]),
    ),
    rings: { canary: "active", early: "pending", broad: "pending" },
    promotionHistory: [
      {
        ring: "canary",
        fromState: "pending",
        toState: "active",
        reason: "manual-promotion",
        actorUserId: "22222222-2222-4222-8222-222222222222",
        occurredAt: "2026-08-07T12:00:00Z",
      },
    ],
  };
  assert.equal(validate(rollout), true, JSON.stringify(validate.errors));
  assert.equal(validate({ ...rollout, unknown: true }), false);
  assert.equal(
    validate({
      ...rollout,
      manifests: { ...rollout.manifests, general: rollout.manifests.canary },
    }),
    false,
  );
  assert.equal(
    validate({ ...rollout, rings: { canary: "general", early: "pending", broad: "pending" } }),
    false,
  );
  assert.equal(
    validate({
      ...rollout,
      promotionHistory: [{ ...rollout.promotionHistory[0], reason: "automatic" }],
    }),
    false,
  );
  assert.equal(
    validate({
      ...rollout,
      promotionHistory: [{ ...rollout.promotionHistory[0], actorUserId: "not-a-uuid" }],
    }),
    false,
  );
});

test("endpoint update delivery schema fixes closed response and request envelopes", () => {
  assert.equal(existsSync(endpointUpdateDeliveryPath), true);
  assert.equal(
    endpointUpdateDelivery.$defs.resolveResponse.properties.pollAfterSeconds.type,
    "integer",
  );
  assert.match(
    endpointUpdateDelivery.$defs.resolveResponse.properties.pollAfterSeconds.$comment,
    /canonical unsigned decimal integer/u,
  );
  assert.equal(
    Object.hasOwn(
      endpointUpdateDelivery.$defs.resolveResponse.properties.pollAfterSeconds,
      "const",
    ),
    false,
  );
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  ajv.addSchema(endpointUpdateManifest);
  ajv.addSchema(rollbackDirective);
  const validate = ajv.compile(endpointUpdateDelivery);
  const idle = endpointUpdateDeliveryVector.resolve.idle;
  const assignment = structuredClone(endpointUpdateDeliveryVector.resolve.assignment);
  assignment.assignment.manifest = endpointUpdateVector.manifest;
  const rollback = structuredClone(endpointUpdateDeliveryVector.resolve.rollback);
  rollback.rollbackAssignment.directive = endpointUpdateVector.rollbackDirective;
  rollback.rollbackAssignment.destinationManifest = endpointUpdateVector.rollbackManifest;
  for (const value of [
    idle,
    assignment,
    rollback,
    endpointUpdateDeliveryVector.stage,
    ...endpointUpdateDeliveryVector.refusals,
    ...endpointUpdateDeliveryVector.terminalOutcomes,
  ]) {
    assert.equal(validate(value), true, JSON.stringify(validate.errors));
  }
  assert.equal(validate({ ...idle, unknown: true }), false);
  assert.equal(validate({ ...assignment, rollbackAssignment: rollback.rollbackAssignment }), false);
  assert.equal(validate({ ...idle, pollAfterSeconds: idle.pollAfterSeconds + 1 }), true);
  assert.equal(validate({ manifestId: "not-a-uuid" }), false);
  assert.equal(
    validate({ ...endpointUpdateDeliveryVector.terminalOutcomes[0], outcome: "pending" }),
    false,
  );
  assert.equal(
    validate({
      ...endpointUpdateDeliveryVector.terminalOutcomes[0],
      releaseId: "11111111-1111-4111-8111-111111111111",
    }),
    false,
  );
});

test("endpoint update failure vocabularies are closed, and pair with the outcome", () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  ajv.addSchema(endpointUpdateManifest);
  ajv.addSchema(rollbackDirective);
  const validate = ajv.compile(endpointUpdateDelivery);
  const [applied, failed] = endpointUpdateDeliveryVector.terminalOutcomes;
  const [refusal] = endpointUpdateDeliveryVector.refusals;

  // Eleven stages are BrewMDMEndpointLogStage verbatim and `apply` is the
  // twelfth. `session` and `resolve` are absent on purpose: a refusal at either
  // is one the endpoint cannot report, having no session or no manifest to
  // attribute it to.
  assert.deepEqual(endpointUpdateDelivery.$defs.failureStage.enum, [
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
  ]);
  assert.equal(endpointUpdateDelivery.$defs.failureCause.enum.length, 24);
  assert.equal(
    new Set(endpointUpdateDelivery.$defs.failureCause.enum).size,
    endpointUpdateDelivery.$defs.failureCause.enum.length,
  );
  // A 500-value HTTP status space is not a closed vocabulary, and every status
  // the update path sees comes from the server the report is sent to.
  assert.equal(
    endpointUpdateDelivery.$defs.failureCause.enum.some((value) => value.startsWith("http")),
    false,
  );
  for (const absent of ["session", "resolve"])
    assert.equal(endpointUpdateDelivery.$defs.failureStage.enum.includes(absent), false);
  for (const absent of ["session-unavailable", "cancelled"])
    assert.equal(endpointUpdateDelivery.$defs.failureCause.enum.includes(absent), false);

  assert.equal(validate({ ...refusal, stage: "session" }), false);
  assert.equal(validate({ ...refusal, cause: "http-401" }), false);
  assert.equal(validate({ ...refusal, cause: "invented-cause" }), false);

  // An `applied` carrying a failure, or a `failed` carrying none, reads as
  // attributed when it is not -- worse than the boolean it replaces.
  assert.equal(validate({ ...applied, failure: failed.failure }), false);
  assert.equal(validate({ ...failed, failure: null }), false);
  // `failure` is required and explicitly null, never omitted.
  assert.equal(validate({ manifestId: applied.manifestId, outcome: "applied" }), false);
  assert.equal(
    validate({ ...failed, failure: { stage: "apply", cause: "installer-failed", extra: 1 } }),
    false,
  );
  assert.equal(validate({ ...failed, failure: { stage: "apply" } }), false);
});

test("agent diagnostics configuration is a closed three-level document that always expires", () => {
  assert.equal(existsSync(agentDiagnosticsConfigurationPath), true);
  // Exactly BrewMDMEndpointLogLevel. There is no `warn`: a level no record can
  // be emitted at would be a vocabulary value that lies about the system.
  assert.deepEqual(agentDiagnosticsConfiguration.$defs.level.enum, ["error", "info", "debug"]);
  assert.equal(agentDiagnosticsConfiguration.$defs.level.default, "info");
  assert.deepEqual(agentDiagnosticsConfiguration.$defs.levels.required, [
    "daemon",
    "containment",
    "rootHelper",
  ]);
  assert.equal(agentDiagnosticsConfiguration.$defs.levels.additionalProperties, false);
  assert.equal(agentDiagnosticsConfiguration.additionalProperties, false);
  assert.equal(agentDiagnosticsConfiguration.required.includes("expiresAt"), true);
  assert.equal(agentDiagnosticsLimits.maximumRaisedLevelSeconds, 86400);

  const ajv = new Ajv2020({ allErrors: true, strict: true });
  const validate = ajv.compile(agentDiagnosticsConfiguration);
  const configuration = {
    schemaId: "urn:brewmdm:protocol:agent-diagnostics-configuration:v1",
    protocolVersion: 1,
    levels: { daemon: "debug", containment: "info", rootHelper: "error" },
    issuedAt: 1786365086,
    expiresAt: 1786365086 + agentDiagnosticsLimits.maximumRaisedLevelSeconds,
  };
  assert.equal(validate(configuration), true, JSON.stringify(validate.errors));
  assert.equal(
    validate({ ...configuration, levels: { ...configuration.levels, daemon: "warn" } }),
    false,
  );
  assert.equal(
    validate({ ...configuration, levels: { daemon: "info", containment: "info" } }),
    false,
  );
  assert.equal(validate({ ...configuration, administratorContact: "it@example.test" }), false);
  const { expiresAt: _omitted, ...withoutExpiry } = configuration;
  assert.equal(validate(withoutExpiry), false);
});
