import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("companion-notices-limits.v1.json");
const schema = read("companion-notices.v1.schema.json");
const catalogue = read("catalogue-request.v1.schema.json");
const vectors = read("../vectors/companion-notices-v1.json");
const ajv = new Ajv2020({ strict: true });
ajv.addSchema(catalogue);
ajv.addSchema(schema);

function validatePacket(packet) {
  return ajv.compile({ $ref: `${schema.$id}#/$defs/${packet}` });
}

function mutateMember({ packet, path, ...change }) {
  const mutated = structuredClone(vectors.valid[packet]);
  const target = path.slice(0, -1).reduce((value, part) => value[part], mutated);
  const key = path.at(-1);
  if (Object.hasOwn(change, "value")) target[key] = change.value;
  else delete target[key];
  return mutated;
}

test("companion notices packets validate only in their route and direction", () => {
  const union = ajv.compile(schema);
  for (const [packet, sample] of Object.entries(vectors.valid)) {
    assert.equal(sample.schemaVersion, limits.formatVersion, packet);
    assert.equal(union(sample), true, JSON.stringify(union.errors));
    for (const direction of Object.keys(vectors.valid)) {
      assert.equal(
        validatePacket(direction)(sample),
        direction === packet,
        `${packet} ${direction}`,
      );
    }
  }
});

test("companion notices packet shape distinguishes absent fields, nulls and display vocabulary", () => {
  for (const entry of vectors.invalidMembers) {
    assert.equal(validatePacket(entry.packet)(mutateMember(entry)), false, entry.id);
  }
  const displayed = structuredClone(vectors.valid.receiptResponse);
  displayed.receipt.acknowledgedAt = null;
  assert.equal(validatePacket("receiptResponse")(displayed), true);
  const noChanges = structuredClone(vectors.valid.queryResponse);
  noChanges.messages = [];
  noChanges.pendingChanges = {
    osUpdateState: "not-enrolled",
    osUpdates: [],
    operations: [],
    operationsTruncated: false,
  };
  assert.equal(validatePacket("queryResponse")(noChanges), true);
});

// invalidSemantics and invalidRaw belong to the raw language decoder suites.
// In particular, a schema test on parsed values cannot witness token spelling,
// malformed encoding, duplicate fields, or cross-field time relationships.
