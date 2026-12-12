import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));

test("only a tagged v3 candidate admits the managed tap trust reader", () => {
  const auth = read("schema/device-authentication.v2.schema.json");
  const v2 = read("schema/reader-capability-candidate.v2.schema.json");
  const v3 = read("schema/reader-capability-candidate.v3.schema.json");
  const limits = read("schema/device-authentication-limits.v2.json");
  const ajv = new Ajv2020({ strict: true, allErrors: true }).addSchema(auth);
  const validators = [
    ajv.compile({ $ref: `${auth.$id}#/$defs/readerCapabilityCandidate` }),
    ajv.compile(v2),
    ajv.compile(v3),
  ];
  const { cases } = read("vectors/reader-capability-candidate-v3.json");
  assert.ok(cases.length > 0, "empty candidate corpus");
  for (const vector of cases) {
    const candidate = JSON.parse(vector.rawJson);
    const version = vector.strictOnlyRefusal ? 3 : vector.readerVersion;
    for (const [i, validate] of validators.entries()) {
      assert.equal(validate(candidate), version === i + 1, `${vector.id} in v${i + 1}`);
    }
  }
  const vocabulary = v3.properties.readerCapabilities;
  assert.equal(vocabulary.maxItems, limits.maximumReaderCapabilities);
  assert.deepEqual(
    vocabulary.items.enum,
    [...v2.properties.readerCapabilities.items.enum, "managed-tap-trust-reader/v1"].sort(),
  );
});
