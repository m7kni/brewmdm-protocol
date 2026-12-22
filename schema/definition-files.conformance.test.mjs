import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("definition-files-limits.v1.json");
const schema = read("definition-files.v1.schema.json");
const vectors = read("../vectors/definition-files-v1.json");
const ajv = new Ajv2020({ strict: true });
ajv.addSchema(read("catalogue-request.v1.schema.json"));
ajv.addSchema(schema);
const validators = Object.fromEntries(
  Object.keys(vectors.valid).map((record) => [
    record,
    ajv.compile({ $ref: `${schema.$id}#/$defs/${record}` }),
  ]),
);

function mutate({ record, path, ...change }) {
  const mutated = structuredClone(vectors.valid[record]);
  const target = path.slice(0, -1).reduce((value, step) => value[step], mutated);
  const key = path.at(-1);
  if (Object.hasOwn(change, "value")) target[key] = change.value;
  else delete target[key];
  return mutated;
}

test("definition file records validate only as themselves", () => {
  const union = ajv.compile({ $ref: schema.$id });
  for (const [record, sample] of Object.entries(vectors.valid)) {
    assert.equal(sample.protocolVersion, limits.formatVersion, record);
    assert.equal(union(sample), true, JSON.stringify(union.errors));
    for (const [name, validate] of Object.entries(validators)) {
      assert.equal(validate(sample), name === record, `${record} as ${name}`);
    }
  }
});

test("definition file structure accepts and refuses the shared members", () => {
  for (const entry of vectors.validMembers) {
    assert.equal(validators[entry.record](mutate(entry)), true, entry.id);
  }
  for (const entry of vectors.invalidMembers) {
    assert.equal(validators[entry.record](mutate(entry)), false, entry.id);
  }
});

test("order, cursor and numeric rules stay with the raw decoders", () => {
  // The schema accepts these values. Each language suite proves its decoder refuses them.
  for (const entry of vectors.invalidSemantics) {
    assert.equal(validators[entry.record](mutate(entry)), true, entry.id);
  }
});
