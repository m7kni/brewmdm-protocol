import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";
const read = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));
for (const [schema, vector] of [
  ["device-facts", "device-facts-v1"],
  ["device-facts", "device-facts-extended-v1"],
  ["custom-attributes", "custom-attribute-definitions-v1"],
  ["custom-attributes", "custom-attribute-values-v1"],
  ["homebrew-dependency-edges", "homebrew-dependency-edges-v1"],
])
  test(`${vector} conforms to its closed schema`, () => {
    const ajv = new Ajv2020({ strict: true }).addFormat("date-time", true).addFormat("uuid", true);
    const validate = ajv.compile(read(`${schema}.v1.schema.json`));
    assert.equal(
      validate(read(`../vectors/valid/${vector}.json`)),
      true,
      JSON.stringify(validate.errors),
    );
  });
