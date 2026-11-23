import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const command = read("command-limits.v1.json");
const output = read("operation-output-limits.v1.json");
const schema = read("operation.v1.schema.json");
const vector = JSON.parse(
  readFileSync(new URL("../vectors/valid/operation-offer-v1.json", import.meta.url), "utf8"),
);
const canonical = JSON.parse(
  readFileSync(new URL("../vectors/valid/operation-canonical-v1.json", import.meta.url), "utf8"),
);
const invalid = JSON.parse(
  readFileSync(new URL("../vectors/invalid/operation-v1.json", import.meta.url), "utf8"),
);
const commandResult = JSON.parse(
  readFileSync(new URL("../vectors/valid/command-result-v1.json", import.meta.url), "utf8"),
);
const invalidCommandResult = JSON.parse(
  readFileSync(new URL("../vectors/invalid/command-result-v1.json", import.meta.url), "utf8"),
);

test("operation schema constraints derive from its authoritative limit sources", () => {
  assert.equal(schema.$defs.safeInteger.maximum, command.maximumSafeInteger);
  assert.equal(
    schema.$defs.reference.properties.identity.maxLength,
    command.packageIdentityUtf8Bytes,
  );
  assert.equal(
    schema.$defs.operationTargetSnapshot.properties.targets.maxItems,
    command.operationTargets,
  );
  assert.equal(schema.$defs.outputManifest.properties.chunkDigests.maxItems, output.chunkCount);
  assert.equal(schema.$defs.operationOutputChunk.properties.ordinal.allOf[1].const, 0);
  assert.equal(schema.$defs.operationOutputChunkReceipt.properties.ordinal.allOf[1].const, 0);
  assert.equal(
    schema.$defs.operationOutputChunk.properties.payload.maxLength,
    Math.ceil((output.chunkBytes * 4) / 3),
  );
  assert.equal(
    schema.$defs.outputManifest.properties.redactedBytes.allOf[1].maximum,
    output.totalBytes,
  );
  assert.equal(
    schema.$defs.operationJournalRecord.properties.nextOutputOrdinal.allOf[1].maximum,
    output.chunkCount,
  );
  assert.equal(schema.$defs.digest.pattern, "^[A-Za-z0-9_-]{43}$");
  assert.equal(
    schema.$defs.commandResult.properties.exitStatus.allOf[1].maximum,
    command.exitStatusMaximum,
  );
});

test("command result records are closed and keep exit status separate from target state", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  assert.equal(validate(commandResult.result), true, JSON.stringify(validate.errors));
  assert.equal(validate(commandResult.receipt), true, JSON.stringify(validate.errors));
  assert.equal(commandResult.result.exitStatus, command.exitStatusMaximum);
  assert.equal(commandResult.receipt.targetState, "succeeded");
  assert.equal(invalidCommandResult.cases.length, 3);
  for (const item of invalidCommandResult.cases) {
    assert.equal(validate(item.value), false, `${item.reason}: ${JSON.stringify(validate.errors)}`);
  }
});

test("operation offer and standalone manifest vectors are closed schema members", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  assert.equal(validate(vector.offer), true, JSON.stringify(validate.errors));
  assert.equal(validate({ ...vector.offer, unknown: true }), false);
  assert.equal(validate(vector.manifest), true, JSON.stringify(validate.errors));
  assert.equal(validate(vector.capturedManifest), true, JSON.stringify(validate.errors));
  assert.equal(validate(vector.truncatedManifest), true, JSON.stringify(validate.errors));
  assert.equal(validate({ ...vector.manifest, unknown: true }), false);
  assert.equal(
    validate({ ...vector.capturedManifest, chunkDigests: [] }),
    false,
    "captured output has exactly one summary chunk",
  );
  assert.equal(
    validate({ ...vector.truncatedManifest, chunkDigests: [] }),
    false,
    "truncated output has exactly one summary chunk",
  );
  const invalidManifests = invalid.cases.filter((item) => item.type === "manifest");
  assert.equal(invalidManifests.length, 6);
  for (const item of invalidManifests) {
    assert.equal(validate(item.value), false, "invalid operation manifest was accepted by schema");
  }
  assert.equal(validate(vector.outputChunk), true, JSON.stringify(validate.errors));
  assert.equal(validate({ ...vector.outputChunk, ordinal: 1 }), false);
  assert.equal(
    validate({
      schemaId: "urn:brewmdm:protocol:operation-output-chunk-receipt:v1",
      protocolVersion: 1,
      operationId: vector.outputChunk.operationId,
      deliveryAttemptId: vector.outputChunk.deliveryAttemptId,
      offerDigest: vector.outputChunk.offerDigest,
      ordinal: 1,
      payloadDigest: vector.outputChunk.payloadDigest,
      acceptedAt: 1,
    }),
    false,
    "the summary chunk receipt ordinal is always zero",
  );
  assert.equal(validate(vector.caskUninstallRequest), true, JSON.stringify(validate.errors));
});

test("a cask upgrade carries an explicit self-updating policy and nothing else may", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  assert.equal(validate(vector.caskUpgradeRequest), true, JSON.stringify(validate.errors));
  assert.equal(
    validate({ ...vector.caskUpgradeRequest, caskUpgradePolicy: undefined }),
    false,
    "a cask upgrade without a policy has no default to fall back on",
  );
  assert.equal(
    validate({ ...vector.caskUpgradeRequest, caskUpgradePolicy: "greedy" }),
    false,
    "the policy vocabulary is closed",
  );
  assert.equal(
    validate({ ...vector.caskUpgradeRequest, operation: "install" }),
    false,
    "cask install stays refused",
  );
  assert.equal(
    validate({ ...vector.caskUpgradeRequest, operation: "uninstall" }),
    false,
    "a cask uninstall may not carry a policy",
  );
  assert.equal(
    validate({
      ...vector.caskUpgradeRequest,
      target: { kind: "formula", identity: "homebrew/core/curl" },
    }),
    false,
    "a formula upgrade may not carry a policy",
  );
  assert.equal(
    validate({
      ...vector.caskUpgradeRequest,
      caskUpgradePolicy: undefined,
      operation: "uninstall",
    }),
    true,
    "the cask uninstall path is unchanged",
  );
});

test("operation request creator is the closed authority union", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  const deviceRequest = canonical.cases.find((item) => item.type === "request").value;
  assert.equal(validate(deviceRequest), true, JSON.stringify(validate.errors));
  assert.equal(
    validate({
      ...deviceRequest,
      creator: undefined,
      creatorUserId: vector.caskUninstallRequest.creator.userId,
    }),
    false,
  );
  assert.equal(
    validate({
      ...vector.caskUninstallRequest,
      creator: {
        ...vector.caskUninstallRequest.creator,
        deviceId: "33333333-3333-4333-8333-333333333333",
      },
    }),
    false,
  );
  assert.equal(schema.$defs.operationRequest.properties.creator.$ref, "#/$defs/creator");
});

test("operation journal terminal matrix is schema-enforced", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  for (const item of canonical.cases.filter((item) => item.type === "journal")) {
    assert.equal(validate(item.value), true, JSON.stringify(validate.errors));
    if (
      item.value.phase === "received" ||
      item.value.phase === "preflight-accepted" ||
      item.value.terminalDisposition === "prelaunch-failed"
    ) {
      assert.equal(item.value.outputCaptureStarted, false);
    }
  }
  const invalidJournals = invalid.cases.filter((item) => item.type === "journal");
  assert.equal(invalidJournals.length, 10);
  for (const item of invalidJournals) {
    assert.equal(validate(item.value), false, "invalid operation journal was accepted by schema");
  }
  const received = canonical.cases.find(
    (item) => item.type === "journal" && item.phase === "received",
  );
  const prelaunchFailure = canonical.cases.find(
    (item) => item.type === "journal" && item.value.terminalDisposition === "prelaunch-failed",
  );
  assert.notEqual(received, undefined);
  assert.notEqual(prelaunchFailure, undefined);
  assert.equal(
    validate({ ...received.value, outputCaptureStarted: true }),
    false,
    "received journals cannot claim output capture",
  );
  assert.equal(
    validate({ ...prelaunchFailure.value, outputCaptureStarted: true }),
    false,
    "prelaunch failures cannot claim output capture",
  );
  const started = canonical.cases.find(
    (item) => item.type === "journal" && item.phase === "start-accepted",
  );
  assert.notEqual(started, undefined);
  assert.equal(
    validate({ ...started.value, outputCaptureStarted: false, nextOutputOrdinal: 1 }),
    false,
    "a journal cannot record output before capture starts",
  );
});

test("operation failure request and receipt contracts are schema-enforced", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  for (const item of canonical.cases.filter(
    (item) => item.type === "failureRequest" || item.type === "failureReceipt",
  )) {
    assert.equal(validate(item.value), true, JSON.stringify(validate.errors));
  }
  const invalidFailures = invalid.cases.filter(
    (item) => item.type === "failureRequest" || item.type === "failureReceipt",
  );
  assert.equal(invalidFailures.length, 6);
  for (const item of invalidFailures) {
    assert.equal(
      validate(item.value),
      false,
      "invalid operation failure message was accepted by schema",
    );
  }
});
