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
const applyCase = ({ base, changes }) => {
  const value = read(`../vectors/valid/device-facts-${base}-v3.json`);
  for (const { path, value: next, remove } of changes) {
    const parents = [...path];
    const key = parents.pop();
    const target = parents.reduce((object, name) => object[name], value);
    if (remove) delete target[key];
    else target[key] = next;
  }
  return value;
};
test("facts V3 is a closed union of one branch for each platform", () => {
  const ajv = new Ajv2020({ strict: true }).addFormat("date-time", true);
  const validate = ajv.compile(read("device-facts.v3.schema.json"));
  const valid = read("../vectors/valid/device-facts-cases-v3.json");
  for (const { id, file } of valid.records)
    assert.equal(
      validate(read(`../vectors/valid/${file}`)),
      true,
      `${id}: ${JSON.stringify(validate.errors)}`,
    );
  for (const testCase of valid.cases)
    assert.equal(
      validate(applyCase(testCase)),
      true,
      `${testCase.id}: ${JSON.stringify(validate.errors)}`,
    );
  for (const testCase of read("../vectors/invalid/device-facts-v3.json").cases)
    assert.equal(validate(applyCase(testCase)), testCase.schemaAccepts, testCase.id);
  for (const vector of [
    "device-facts-v1",
    "device-facts-extended-v1",
    "device-facts-prefix-observations-v2",
  ])
    assert.equal(validate(read(`../vectors/valid/${vector}.json`)), false, vector);
});
test("facts V3 vectors cover every Linux security state and keep unknown explicit", () => {
  const { $defs } = read("device-facts.v3.schema.json");
  const valid = new Set(
    read("../vectors/valid/device-facts-cases-v3.json").cases.map(({ id }) => id),
  );
  const invalid = new Set(
    read("../vectors/invalid/device-facts-v3.json").cases.map(({ id }) => id),
  );
  const members = Object.entries($defs.linuxSecurity.properties);
  assert.deepEqual(
    $defs.linuxSecurity.required,
    members.map(([member]) => member),
  );
  for (const [member, { $ref }] of members) {
    const states = $defs[$ref.slice("#/$defs/".length)].enum;
    assert.ok(states.includes("unknown"), member);
    for (const state of states) assert.ok(valid.has(`linux-${member}-${state}`), member + state);
    for (const refusal of ["missing", "null", "out-of-set"])
      assert.ok(invalid.has(`linux-${member}-${refusal}`), member + refusal);
    assert.ok(invalid.has(`macos-linux-only-${member}`), member);
  }
  for (const member of Object.keys($defs.macOSSecurity.properties))
    assert.ok(invalid.has(`linux-macos-only-${member}`), member);
});
test("facts V4 is a closed Mac observation without changing the V3 schema", () => {
  const ajv = new Ajv2020({ strict: true }).addFormat("date-time", true);
  const previous = ajv.compile(read("device-facts.v3.schema.json"));
  const validate = ajv.compile(read("device-facts.v4.schema.json"));
  const load = () => read("../vectors/valid/device-facts-macos-v4.json");
  const corpus = read("../vectors/device-facts-v4-cases.json");
  assert.ok(corpus.cases.length > 0);
  const raw = load();
  assert.equal(previous(raw), false);
  assert.equal(previous({ ...raw, hashRevision: "brewmdm.device-facts/v3" }), false);
  for (const target of ["macos", "linux"]) {
    const legacy = read(`../vectors/valid/device-facts-${target}-v3.json`);
    assert.equal(previous(legacy), true, target);
    assert.equal(validate(legacy), false, target);
  }
  // JSON Schema sees parsed values. The public byte readers separately exercise
  // raw duplicates and the authoritative UTF-8 size ceiling.
  for (const { id, accept, changes } of corpus.cases) {
    const value = load();
    for (const { path, value: next, remove } of changes) {
      const target = path.slice(0, -1).reduce((object, key) => object[key], value);
      const key = path.at(-1);
      if (remove) {
        assert.ok(Object.hasOwn(target, key), id);
        delete target[key];
      } else target[key] = next;
    }
    assert.equal(validate(value), accept, `${id}: ${JSON.stringify(validate.errors)}`);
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

test("Ubuntu v5 separates complete, unavailable and missing assessments", () => {
  const ajv = new Ajv2020({ strict: true }).addFormat("date-time", true);
  const schema = read("device-facts.v5.schema.json");
  const limits = read("device-facts-v5-limits.v1.json");
  const validate = ajv.compile(schema);
  const facts = read("../vectors/valid/device-facts-linux-v5.json");
  assert.equal(validate(facts), true, JSON.stringify(validate.errors));
  const assessment = facts.ubuntuSecurityUpdates;
  for (const state of ["unavailable", "stale"]) {
    assert.equal(validate({ ...facts, ubuntuSecurityUpdates: { state } }), true);
    assert.equal(validate({ ...facts, ubuntuSecurityUpdates: { state, updates: [] } }), false);
  }
  assert.equal(validate({ ...facts, ubuntuSecurityUpdates: { ...assessment, updates: [] } }), true);
  assert.equal(validate({ ...facts, ubuntuSecurityUpdates: null }), false);
  assert.equal(validate({ ...facts, platform: "macos" }), false);
  assert.equal(
    schema.$defs.ubuntuSecurityUpdates.oneOf[1].properties.updates.maxItems,
    limits.maximumUpdates,
  );
  assert.equal(schema.$defs.version.maxLength, limits.packageVersionUtf8Bytes);
  assert.equal(
    schema.$defs.ubuntuPackageUpdate.properties.name.maxLength,
    limits.packageNameUtf8Bytes,
  );
  assert.equal(
    schema.$defs.ubuntuPackageUpdate.properties.architecture.maxLength,
    limits.packageArchitectureUtf8Bytes,
  );
});
