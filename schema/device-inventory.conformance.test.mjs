import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (p) => JSON.parse(readFileSync(new URL(p, import.meta.url), "utf8"));
test("parallel facts V2 has a distinct closed schema and revision", () => {
  const ajv = new Ajv2020({ strict: true }).addFormat("date-time", true);
  const v1 = ajv.compile(read("device-facts.v1.schema.json"));
  const value = read("../vectors/valid/device-facts-prefix-observations-v2.json");
  assert.equal(v1(value), false);
  const v2 = ajv.compile(read("device-facts.v2.schema.json"));
  assert.equal(v2(value), true, JSON.stringify(v2.errors));
  delete value.homebrewPrefixObservations;
  assert.equal(v2(value), true);
  value.hashRevision = "brewmdm.device-facts/v1";
  assert.equal(v2(value), false);
  value.hashRevision = "brewmdm.device-facts/v2";
  for (const pair of [
    null,
    {},
    { optHomebrew: "present" },
    { optHomebrew: null, usrLocal: "absent" },
    { optHomebrew: "maybe", usrLocal: "absent" },
    { optHomebrew: "present", usrLocal: "absent", extra: true },
    [],
    "present",
  ]) {
    value.homebrewPrefixObservations = pair;
    assert.equal(v2(value), false);
  }
});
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
