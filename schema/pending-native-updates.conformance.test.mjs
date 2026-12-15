import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const ajv = new Ajv2020({ strict: true });
ajv.addSchema(read("catalogue-request.v1.schema.json"));
ajv.addSchema(read("managed-catalogue.v1.schema.json"));
const notices = ajv.compile(read("companion-notices.v1.schema.json"));
const pending = ajv.compile(read("pending-native-updates.v1.schema.json"));
const vectors = read("../vectors/pending-native-updates-v1.json");

test("pending native updates is a closed schema, separate from notices and receipts", () => {
  for (const [name, raw] of Object.entries(vectors.valid)) {
    const value = JSON.parse(raw);
    assert.equal(pending(value), true, `${name}: ${JSON.stringify(pending.errors)}`);
    assert.equal(notices(value), false, name);
  }
  for (const [name, value] of Object.entries(read("../vectors/companion-notices-v1.json").valid)) {
    assert.equal(notices(value), true, name);
    assert.equal(pending(value), false, name);
  }
  // Byte-level and semantic refusals are covered by the raw language decoders.
  for (const { id, anchor, replacement, structural } of vectors.invalid) {
    if (!structural) continue;
    const raw = vectors.valid.known.replace(anchor, replacement);
    assert.notEqual(raw, vectors.valid.known, id);
    assert.equal(pending(JSON.parse(raw)), false, id);
  }
});
