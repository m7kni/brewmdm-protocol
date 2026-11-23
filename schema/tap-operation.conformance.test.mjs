import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("tap-operation-limits.v1.json");
const operation = read("operation.v1.schema.json");
const schema = read("tap-operation.v1.schema.json");
const valid = [
  read("../vectors/valid/tap-operation-request-v1.json"),
  read("../vectors/valid/tap-operation-offer-v1.json"),
];
const invalid = read("../vectors/invalid/tap-operation-v1.json");

test("tap operation v1 is closed, public-only, and bound by its limits file", () => {
  const validate = new Ajv2020({ strict: true })
    .addFormat("uri", { type: "string", validate: (value) => URL.canParse(value) })
    .addSchema(operation)
    .compile(schema);
  for (const value of valid) assert.equal(validate(value), true, JSON.stringify(validate.errors));
  assert.equal(invalid.cases.length, 3);
  for (const item of invalid.cases) assert.equal(validate(item.value), false, item.name);
  assert.equal(schema.$defs.tap.properties.name.maxLength, limits.tapNameUTF8Bytes);
  assert.equal(schema.$defs.tap.properties.gitRemoteURL.maxLength, limits.gitRemoteURLUTF8Bytes);
  assert.equal(schema.$defs.tap.properties.credentialHandoff.const, "none");
  assert.equal(Object.hasOwn(schema.$defs.tap.properties, "credential"), false);
});
