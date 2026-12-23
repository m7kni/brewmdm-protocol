import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

test("the v2 patcher receipt schema refuses each vector that is not a decoder rule", () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  ajv.addSchema(read("catalogue-request.v1.schema.json"));
  const validateV1 = ajv.compile(read("app-observation-receipts.v1.schema.json"));
  const validate = ajv.compile(read("app-observation-receipts.v2.schema.json"));
  const { valid, validMembers, invalidMembers } = read(
    "../vectors/app-observation-receipts-v2.json",
  );
  const changed = ({ path, value }) => {
    const receipt = structuredClone(valid);
    const parent = path.slice(0, -1).reduce((node, key) => node[key], receipt);
    if (value === undefined) delete parent[path.at(-1)];
    else parent[path.at(-1)] = value;
    return receipt;
  };

  for (const receipt of [valid, ...validMembers.map(changed)]) {
    assert.equal(validate(receipt), true, JSON.stringify(validate.errors));
    assert.equal(validateV1(receipt), false);
  }
  for (const entry of invalidMembers) {
    assert.equal(validate(changed(entry)), entry.refusedBy === "decoder", entry.id);
  }
  const v1 = read("../vectors/app-observation-receipts-v1.json").valid.patcherProgressReceipt;
  assert.equal(validateV1(v1), true, JSON.stringify(validateV1.errors));
  assert.equal(validate(v1), false);
});
