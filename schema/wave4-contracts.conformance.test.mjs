import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));

test("OIDC adapter contract closes discovery provenance and secret custody", () => {
  const contract = read("schema/oidc-adapter-contract.v1.json");
  assert.deepEqual(contract, {
    contract: "urn:brewmdm:protocol:oidc-adapter-contract:v1",
    discoveryProvenance: "issuer-derived-rfc8414",
    discoveryRedirectPolicy: "reject",
    endpointRedirectPolicy: "reject",
    transport: "https-only",
    discoveryIssuerMatch: "exact-normalized-issuer",
    secretReference: "immutable-versioned-server-custody",
    secretReferenceSyntax: "secret://oidc/{unreserved-id}",
    secretVersionLocatorSyntax: "version/{canonical-positive-decimal}",
    secretVersionAliases: "rejected",
    authorizationAttemptKey: "opaque-server-custody",
    authorizationAttemptKeySyntax:
      "attempt-key://oidc/{unreserved-id}/version/{canonical-positive-decimal}",
    authorizationAttemptKeyExposure: "never-persist-or-browser-present",
    sessionAdapter: "general-session-v1",
    mutableAliases: "rejected",
    plaintextSecretReferences: "rejected",
  });
});

test("magic-link, invitation, and maintenance contracts close their authority seams", () => {
  assert.equal(read("schema/email-magic-link-v2-contract.v1.json").executableAuthority, "none");
  const invitation = read("schema/invitation-admission-contract.v1.json");
  assert.equal(invitation.cooldownSemantics, "set-and-enforce-on-exhaustion");
  assert.equal(invitation.pruningOwner, "maintenance.invitation");
  const maintenance = read("schema/retention-maintenance-contract.v1.json");
  assert.equal(maintenance.compactedHistoryRetention, "configurable-default-indefinite");
  assert.equal(maintenance.compaction, "lossless-for-trend-reporting");
  assert.deepEqual(maintenance.domains, ["retention", "invitation", "quota", "transient"]);
  const limits = read("schema/retention-maintenance-limits.v1.json");
  assert.equal(typeof limits.transientStateRetentionSeconds, "number");
  assert.ok(Number.isSafeInteger(limits.transientStateRetentionSeconds));
  assert.ok(limits.transientStateRetentionSeconds > 0);
  const cadences = [
    limits.retentionCompactionCadenceSeconds,
    limits.retentionDeletionCadenceSeconds,
    limits.invitationMaintenanceCadenceSeconds,
    limits.quotaMaintenanceCadenceSeconds,
    limits.transientMaintenanceCadenceSeconds,
  ];
  const batchSizes = [
    limits.retentionCompactionBatchSize,
    limits.retentionDeletionBatchSize,
    limits.invitationMaintenanceBatchSize,
    limits.quotaMaintenanceBatchSize,
    limits.transientMaintenanceBatchSize,
  ];
  for (const cadence of cadences) {
    assert.ok(cadence >= limits.maintenanceCadenceMinimumSeconds);
    assert.ok(cadence <= limits.maintenanceCadenceMaximumSeconds);
  }
  for (const batchSize of batchSizes) {
    assert.ok(batchSize >= limits.maintenanceBatchSizeMinimum);
    assert.ok(batchSize <= limits.maintenanceBatchSizeMaximum);
  }
});
