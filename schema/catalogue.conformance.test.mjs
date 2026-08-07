import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));
const entrySchema = read("schema/catalogue-entry.v1.schema.json");
const requestSchema = read("schema/catalogue-request.v1.schema.json");
const limits = read("schema/catalogue-limits.v1.json");
const reportLimits = read("schema/report-limits.v1.json");

const userID = "11111111-1111-4111-8111-111111111111";
const requestID = "22222222-2222-4222-8222-222222222222";
const policyRevisionID = "33333333-3333-4333-8333-333333333333";

const entry = {
  schemaId: entrySchema.$id,
  protocolVersion: 1,
  identity: "homebrew/core/ripgrep",
  kind: "formula",
  displayName: "ripgrep",
  description: null,
  homepage: null,
  availableVersion: null,
  required: false,
  selfInstallable: true,
  selfInstallUnavailableReason: null,
};

const request = {
  schemaId: requestSchema.$id,
  protocolVersion: 1,
  requestId: requestID,
  kind: "formula",
  identity: entry.identity,
  creator: { kind: "console-user", userId: userID },
  justification: "Needed for repository searches.",
  state: "pending",
  createdAt: 1_700_000_000,
  stateChangedAt: 1_700_000_000,
  stateChangedByUserId: null,
  rejectionReason: null,
  proposedPolicyRevisionId: null,
};

test("catalogue schemas are closed and enforce cask and request-state invariants", () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  const validateEntry = ajv.compile(entrySchema);
  const validateRequest = ajv.compile(requestSchema);

  assert.equal(validateEntry(entry), true, JSON.stringify(validateEntry.errors));
  assert.equal(
    validateEntry({
      ...entry,
      kind: "cask",
      selfInstallUnavailableReason: null,
    }),
    false,
  );
  assert.equal(validateEntry({ ...entry, unknown: true }), false);

  assert.equal(validateRequest(request), true, JSON.stringify(validateRequest.errors));
  assert.equal(
    validateRequest({
      ...request,
      state: "approved",
      stateChangedByUserId: userID,
      proposedPolicyRevisionId: policyRevisionID,
    }),
    true,
    JSON.stringify(validateRequest.errors),
  );
  assert.equal(validateRequest({ ...request, state: "approved" }), false);
  assert.equal(
    validateRequest({
      ...request,
      state: "rejected",
      stateChangedByUserId: userID,
      rejectionReason: null,
    }),
    false,
  );
  assert.equal(validateRequest({ ...request, unknown: true }), false);
});

test("catalogue and report defaults retain their source-of-truth relationships", () => {
  assert.equal(limits.formatVersion, 1);
  assert.equal(reportLimits.formatVersion, 1);
  assert.ok(reportLimits.maximumWindowSeconds > 0);
  assert.ok(reportLimits.maximumWindowSeconds >= reportLimits.defaultWindowSeconds);
  assert.ok(
    reportLimits.defaultScheduleCadenceSeconds >= reportLimits.scheduleCadenceMinimumSeconds,
  );
});
