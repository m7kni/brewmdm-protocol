import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const schema = read("./device-enrollment-reader-pair-proposal.v1.schema.json");
const vector = read("../vectors/valid/device-enrollment-reader-pair-proposal-v1.json");

test("paired proposal shape is closed and disjoint from legacy proposals", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  const paired = JSON.parse(vector.paired.raw);
  assert.equal(paired.schemaId, schema.$id);
  assert.equal(validate(paired), true, JSON.stringify(validate.errors));
  for (const raw of [vector.ordinary.raw, vector.custodyV2Raw]) {
    assert.equal(validate(JSON.parse(raw)), false);
  }
  for (const { name, from, to, invalidShape } of vector.refusals) {
    if (!invalidShape) continue; // Raw byte constraints belong to the language codecs.
    assert.equal(vector.paired.raw.split(from).length, 2, name);
    assert.notEqual(from, to, name);
    const shape = JSON.parse(vector.paired.raw.replace(from, () => to));
    assert.equal(validate(shape), false, name);
  }
});
