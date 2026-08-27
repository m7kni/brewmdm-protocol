import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { test } from "node:test";
import Ajv2020 from "ajv/dist/2020.js";
const root = new URL("../", import.meta.url);
const schema = JSON.parse(
  await readFile(new URL("schema/upgrade-safety-deferral.v1.schema.json", root)),
);
const vector = JSON.parse(await readFile(new URL("vectors/valid/upgrade-safety-v1.json", root)));
const validate = new Ajv2020({ strict: true }).compile(schema);
test("upgrade-safety status and receipt match the closed schema", () => {
  assert.equal(validate(vector.status), true, JSON.stringify(validate.errors));
  assert.equal(validate(vector.receipt), true, JSON.stringify(validate.errors));
});
test("upgrade-safety schema refuses impossible sequence-zero and result states", () => {
  assert.equal(validate({ ...vector.status, state: "started" }), false);
  assert.equal(validate({ ...vector.status, state: "applied" }), false);
  assert.equal(validate({ ...vector.status, unexpected: true }), false);
});
test("upgrade-safety schema requires a notification-grace anchor", () => {
  const notificationGrace = {
    ...vector.status,
    sequence: 1,
    previousStatusDigest: vector.status.statusDigest,
    state: "notification-grace",
    observedBlockingProcesses: [{ kind: "bundle-identifier", value: "com.example.app" }],
    observedBlockingProcessCount: 1,
    nextEvaluationAt: vector.status.observedAt + 900,
    notificationGraceStartedAt: null,
  };
  assert.equal(validate(notificationGrace), false);
});
