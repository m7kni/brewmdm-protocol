import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("homebrew-mirror-artefact-admission-limits.v1.json");
const offerRequestSchema = read("homebrew-mirror-artefact-offer-request.v1.schema.json");
const admissionSchema = read("homebrew-mirror-artefact-admission.v1.schema.json");
const operationSchema = read("operation.v1.schema.json");
const configurationSchema = read("homebrew-mirror-configuration.v1.schema.json");
const protocolLimits = read("protocol-limits.v1.json");
const valid = read("../vectors/valid/homebrew-mirror-artefact-admission-v1.json");
const invalid = read("../vectors/invalid/homebrew-mirror-artefact-admission-v1.json");

function withMutation(record, mutation) {
  return { ...structuredClone(record), ...mutation };
}

test("homebrew mirror artefact admission v1 fixes the closed records and their bounds", () => {
  const ajv = new Ajv2020({ strict: true });
  const offerRequest = ajv.compile(offerRequestSchema);
  const admission = ajv.compile(admissionSchema);
  assert.equal(offerRequest(valid.offerRequest), true, JSON.stringify(offerRequest.errors));
  assert.equal(admission(valid.admission), true, JSON.stringify(admission.errors));
  assert.equal(admission(valid.boundaryAdmission), true, JSON.stringify(admission.errors));
  assert.deepEqual(JSON.parse(valid.offerRequestBodyUTF8), valid.offerRequest);
  assert.deepEqual(JSON.parse(valid.admissionBodyUTF8), valid.admission);
  assert.deepEqual(limits, {
    formatVersion: 1,
    protocolVersion: 1,
    ingressBytes: 8192,
    nestingDepth: 1,
    offerRequestAggregateJsonNodes: 7,
    admissionAggregateJsonNodes: 17,
    maximumSafeInteger: Number.MAX_SAFE_INTEGER,
    uuidUTF8Bytes: 36,
    sha256Base64URLUTF8Bytes: 43,
    formulaNameUTF8Bytes: 229,
    bottleTagUTF8Bytes: 64,
    artefactSHA256HexUTF8Bytes: 64,
    mirrorURLUTF8Bytes: 2048,
  });
  // The schema bounds are the limits file's values, and the shared grammars are the
  // grammars of the records they repeat.
  const defs = admissionSchema.$defs;
  assert.equal(defs.uuid.maxLength, limits.uuidUTF8Bytes);
  assert.equal(defs.sha256Base64URL.maxLength, limits.sha256Base64URLUTF8Bytes);
  assert.equal(defs.assignmentRevision.maximum, limits.maximumSafeInteger);
  assert.equal(defs.formulaName.maxLength, limits.formulaNameUTF8Bytes);
  assert.equal(defs.bottleTag.maxLength, limits.bottleTagUTF8Bytes);
  assert.equal(defs.artefactSha256.maxLength, limits.artefactSHA256HexUTF8Bytes);
  assert.equal(defs.mirrorUrl.maxLength, limits.mirrorURLUTF8Bytes);
  assert.deepEqual(offerRequestSchema.$defs.bottleTag, defs.bottleTag);
  assert.equal(limits.bottleTagUTF8Bytes, protocolLimits.bottleTagAsciiBytes);
  assert.equal(
    defs.formulaName.pattern,
    operationSchema.$defs.reference.properties.identity.pattern,
  );
  assert.equal(
    defs.formulaName.maxLength,
    operationSchema.$defs.reference.properties.identity.maxLength,
  );
  assert.equal(limits.mirrorURLUTF8Bytes, configurationSchema.properties.artifactBaseURL.maxLength);
  assert.equal(
    defs.mirrorUrl.pattern,
    configurationSchema.properties.artifactBaseURL.pattern.replace(/\)\*\$$/u, ")+$"),
  );
  assert.equal(offerRequestSchema.required.length + 1, limits.offerRequestAggregateJsonNodes);
  assert.equal(admissionSchema.required.length + 1, limits.admissionAggregateJsonNodes);
  assert.ok(Buffer.byteLength(JSON.stringify(valid.boundaryAdmission)) <= limits.ingressBytes);
});

test("homebrew mirror artefact admission v1 publishes schema and strict-decoder failures", () => {
  const ajv = new Ajv2020({ strict: true });
  const validators = {
    offerRequest: ajv.compile(offerRequestSchema),
    admission: ajv.compile(admissionSchema),
  };
  for (const [record, members] of [
    ["offerRequest", invalid.offerRequestRequiredMembers],
    ["admission", invalid.admissionRequiredMembers],
  ]) {
    assert.deepEqual(
      members,
      (record === "offerRequest" ? offerRequestSchema : admissionSchema).required,
    );
    for (const member of members) {
      const value = structuredClone(valid[record]);
      delete value[member];
      assert.equal(validators[record](value), false, `missing ${record}.${member}`);
    }
  }
  assert.equal(invalid.cases.length, 36);
  for (const item of invalid.cases) {
    const value = withMutation(valid[item.record], item.mutation);
    if (item.id === "noncanonical-assignment-digest-pad-bits") {
      // The schema grammar cannot see pad bits; every strict decoder must.
      assert.equal(validators[item.record](value), true, item.id);
      continue;
    }
    assert.equal(validators[item.record](value), false, item.id);
  }
  for (const name of [
    "homebrew-mirror-artefact-admission-duplicate-key.raw",
    "homebrew-mirror-artefact-admission-fractional-revision.raw",
    "homebrew-mirror-artefact-admission-nested-member.raw",
    "homebrew-mirror-artefact-offer-request-leading-zero-version.raw",
  ]) {
    assert.notEqual(
      readFileSync(new URL(`../vectors/invalid/${name}`, import.meta.url), "utf8"),
      "",
    );
  }
});

test("operation v1 adds the two prelaunch mirror admission failure reasons only", () => {
  const reasons = ["mirror-admission-refused", "mirror-admission-unavailable"];
  const failure = operationSchema.$defs.operationFailureRequest;
  const receipt = operationSchema.$defs.operationFailureReceipt;
  for (const record of [failure, receipt]) {
    for (const reason of reasons) assert.ok(record.properties.failureReason.enum.includes(reason));
    const [prelaunch, postStart] = record.allOf;
    for (const reason of reasons) {
      assert.ok(prelaunch.then.properties.failureReason.enum.includes(reason));
      assert.equal(postStart.then.properties.failureReason.enum.includes(reason), false);
    }
  }
  for (const reason of reasons) {
    assert.ok(
      operationSchema.$defs.operationJournalRecord.properties.failureReason.enum.includes(reason),
    );
  }
});
