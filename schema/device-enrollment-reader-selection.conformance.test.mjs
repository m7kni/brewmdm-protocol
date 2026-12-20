import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

test("confirmed interactive reader selection is closed and separate from claim transports", () => {
  const path = "./device-enrollment-reader-selection.v1.schema.json";
  assert.ok(existsSync(new URL(path, import.meta.url)), "missing reader selection v1 schema");
  const vector = read("../vectors/valid/device-enrollment-reader-selection-v1.json");
  const selection = JSON.parse(vector.raw);
  const ajv = new Ajv2020({ strict: true });
  const proposal = ajv.compile(read("./device-enrollment-reader-pair-proposal.v1.schema.json"));
  const commitment = ajv.compile(read("./device-enrollment-commitment.v1.schema.json"));
  const validate = ajv.compile(read(path));
  assert.equal(validate(selection), true, JSON.stringify(validate.errors));
  assert.equal(proposal(selection), false);
  assert.equal(commitment(selection), false);
  assert.equal(validate({}), false);
  const claim = ajv.compile(read("./device-enrollment.v1.schema.json"));
  const status = {
    messageType: "interactive-claim-status",
    protocolVersion: 1,
    claimId: selection.claimId,
    status: "approved",
    expiresAt: selection.expiresAt,
  };
  const challenge = {
    ...read("../vectors/valid/device-enrollment-commitment-v1.json").cases[0].envelope,
    messageType: "enrollment-commitment-challenge",
  };
  for (const [reader, value] of [
    [claim, status],
    [commitment, challenge],
  ]) {
    assert.equal(reader(value), true);
    assert.equal(reader({ ...value, occurrenceId: selection.occurrenceId }), false);
    assert.equal(validate(value), false);
  }
  for (const key of Object.keys(selection)) {
    const missing = { ...selection };
    delete missing[key];
    assert.equal(validate(missing), false, key);
  }
  for (const { from, to, rawOnly } of vector.refusals) {
    assert.equal(vector.raw.split(from).length, 2, from);
    if (!rawOnly) assert.equal(validate(JSON.parse(vector.raw.replace(from, to))), false, to);
  }
});
