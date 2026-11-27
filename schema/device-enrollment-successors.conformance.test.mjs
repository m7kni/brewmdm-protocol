import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const vectors = read("../vectors/valid/device-enrollment-successors.json");
const schemas = {
  initiation: ["device-enrollment.v2.schema.json", "device-enrollment.v3.schema.json"],
  record: ["device-enrollment-record.v1.schema.json", "device-enrollment-record.v2.schema.json"],
  proposal: [
    "device-enrollment-platform-prefix-proposal.v1.schema.json",
    "device-enrollment-platform-prefix-proposal.v2.schema.json",
  ],
};

for (const [kind, [predecessorFile, successorFile]] of Object.entries(schemas)) {
  test(`${kind}: closed custody successor, not a predecessor alias`, () => {
    const ajv = new Ajv2020({ strict: true });
    const legacy = ajv.compile(read(`./${predecessorFile}`));
    const successor = ajv.compile(read(`./${successorFile}`));
    // Record v2 is a typed value with no byte form, so its vectors carry values, not raw bytes.
    const parse = (entry) => entry.value ?? JSON.parse(entry.raw);
    for (const item of vectors.valid) {
      const entry = item[kind];
      const value = parse(entry);
      assert.equal(successor(value), true, JSON.stringify(successor.errors));
      assert.equal(legacy(value), false, item.name);
      if (entry.bodyDigest) {
        assert.equal(createHash("sha256").update(entry.raw).digest("base64url"), entry.bodyDigest);
        assert.notEqual(
          createHash("sha256").update(JSON.stringify(value)).digest("base64url"),
          entry.bodyDigest,
        );
      }
    }
    for (const entry of vectors.invalid.filter((entry) => entry.kind === kind)) {
      // Duplicate object keys and number spelling are transport checks, not JSON Schema checks.
      if (!entry.transportOnly) assert.equal(successor(parse(entry)), false, entry.name);
      if (entry.name.endsWith("-predecessor")) assert.equal(legacy(parse(entry)), true, entry.name);
    }
  });
}
