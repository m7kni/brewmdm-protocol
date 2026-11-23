import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("homebrew-mirror-assignment-limits.v1.json");
const configurationSchema = read("homebrew-mirror-configuration.v1.schema.json");
const assignmentSchema = read("homebrew-mirror-assignment.v1.schema.json");
const receiptSchema = read("homebrew-mirror-assignment-receipt.v1.schema.json");
const reportSchema = read("homebrew-mirror-effective-report.v1.schema.json");
const valid = read("../vectors/valid/homebrew-mirror-assignment-lifecycle-v1.json");
const invalid = read("../vectors/invalid/homebrew-mirror-assignment-lifecycle-v1.json");
const rfc3339 =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-](\d{2}):(\d{2}))$/u;

function validDateTime(value) {
  const match = rfc3339.exec(value);
  if (match === null) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const offsetHour = Number(match[7] ?? "0");
  const offsetMinute = Number(match[8] ?? "0");
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return (
    month >= 1 &&
    month <= 12 &&
    day >= 1 &&
    day <= days[month - 1] &&
    hour <= 23 &&
    minute <= 59 &&
    second <= 59 &&
    offsetHour <= 23 &&
    offsetMinute <= 59
  );
}

function withMutation(record, mutation) {
  const result = structuredClone(record);
  for (const [key, value] of Object.entries(mutation)) {
    const [outer, inner] = key.split(".");
    if (inner === undefined) result[outer] = value;
    else result[outer][inner] = value;
  }
  return result;
}

test("homebrew mirror assignment lifecycle v1 fixes the closed records and exact raw digest", () => {
  const ajv = new Ajv2020({ strict: true }).addFormat("date-time", validDateTime);
  ajv.addSchema(configurationSchema);
  const assignment = ajv.compile(assignmentSchema);
  const receipt = ajv.compile(receiptSchema);
  const report = ajv.compile(reportSchema);
  assert.equal(assignment(valid.assignment), true, JSON.stringify(assignment.errors));
  assert.equal(receipt(valid.receipt), true, JSON.stringify(receipt.errors));
  assert.equal(report(valid.selectedReport), true, JSON.stringify(report.errors));
  assert.equal(report(valid.clearedReport), true, JSON.stringify(report.errors));
  assert.equal(assignment(valid.rollbackAssignment), true, JSON.stringify(assignment.errors));
  const assignmentBody = JSON.parse(valid.assignmentBodyUTF8);
  assert.equal(assignment(assignmentBody), true, JSON.stringify(assignment.errors));
  assert.deepEqual(assignmentBody, valid.assignment);
  assert.equal(
    createHash("sha256").update(valid.assignmentBodyUTF8, "utf8").digest("base64url"),
    valid.assignmentDigest,
  );
  const rollbackAssignmentBody = JSON.parse(valid.rollbackAssignmentBodyUTF8);
  assert.equal(assignment(rollbackAssignmentBody), true, JSON.stringify(assignment.errors));
  assert.deepEqual(rollbackAssignmentBody, valid.rollbackAssignment);
  assert.equal(
    createHash("sha256").update(valid.rollbackAssignmentBodyUTF8, "utf8").digest("base64url"),
    valid.rollbackAssignmentDigest,
  );
  assert.notEqual(valid.rollbackAssignment.assignmentId, valid.assignment.assignmentId);
  assert.equal(
    valid.rollbackAssignment.assignmentRevision,
    valid.assignment.assignmentRevision + 1,
  );
  assert.equal(
    valid.rollbackAssignment.materialisationPlanId,
    valid.assignment.materialisationPlanId,
  );
  assert.deepEqual(valid.rollbackAssignment.configuration, valid.assignment.configuration);
  assert.deepEqual(limits, {
    formatVersion: 1,
    protocolVersion: 1,
    assignmentIngressBytes: 65536,
    reportIngressBytes: 4096,
    nestingDepth: 13,
    assignmentAggregateJsonNodes: 8202,
    reportAggregateJsonNodes: 16,
    maximumSafeInteger: Number.MAX_SAFE_INTEGER,
    uuidUTF8Bytes: 36,
    sha256Base64URLUTF8Bytes: 43,
  });
  for (const order of valid.legalEventOrders) {
    assert.equal(order.length, 3);
    assert.deepEqual(new Set(order), new Set(["receipt", "selected", "cleared"]));
  }
});

test("homebrew mirror assignment lifecycle v1 publishes schema and strict-decoder failures", () => {
  const ajv = new Ajv2020({ strict: true }).addFormat("date-time", validDateTime);
  ajv.addSchema(configurationSchema);
  const validators = {
    assignment: ajv.compile(assignmentSchema),
    receipt: ajv.compile(receiptSchema),
    report: ajv.compile(reportSchema),
  };
  const base = {
    assignment: valid.assignment,
    receipt: valid.receipt,
    report: valid.selectedReport,
  };
  for (const [record, members] of [
    ["assignment", invalid.assignmentRequiredMembers],
    ["receipt", invalid.receiptRequiredMembers],
    ["report", invalid.reportRequiredMembers],
  ]) {
    for (const member of members) {
      const value = structuredClone(base[record]);
      delete value[member];
      assert.equal(validators[record](value), false, `missing ${record}.${member}`);
    }
  }
  assert.equal(invalid.cases.length, 35);
  for (const item of invalid.cases) {
    const value = withMutation(base[item.record], item.mutation);
    const identityMismatch = item.id.includes("-mismatch");
    if (identityMismatch) {
      assert.notDeepEqual(value, base[item.record], item.id);
      continue;
    }
    if (item.id === "noncanonical-assignment-digest-pad-bits") {
      assert.equal(validators[item.record](value), true, item.id);
      const candidate = value.assignmentDigest;
      assert.equal(typeof candidate, "string", item.id);
      assert.notEqual(
        Buffer.from(candidate, "base64url").toString("base64url"),
        candidate,
        item.id,
      );
      continue;
    }
    assert.equal(validators[item.record](value), false, item.id);
  }
  for (const name of [
    "homebrew-mirror-assignment-duplicate-key.raw",
    "homebrew-mirror-assignment-nested-duplicate-key.raw",
    "homebrew-mirror-assignment-fractional-revision.raw",
    "homebrew-mirror-assignment-exponent-revision.raw",
    "homebrew-mirror-assignment-signed-revision.raw",
  ]) {
    assert.notEqual(
      readFileSync(new URL(`../vectors/invalid/${name}`, import.meta.url), "utf8"),
      "",
    );
  }
});
