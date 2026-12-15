import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));

test("only tagged v5 admits a version-lock reader, and the claim is required", () => {
  const auth = read("schema/device-authentication.v2.schema.json");
  const limits = read("schema/device-authentication-limits.v2.json");
  const ajv = new Ajv2020({ strict: true, allErrors: true }).addSchema(auth);
  const earlier = [
    ajv.compile({ $ref: `${auth.$id}#/$defs/readerCapabilityCandidate` }),
    ...[2, 3, 4].map((n) =>
      ajv.compile(read(`schema/reader-capability-candidate.v${n}.schema.json`)),
    ),
  ];
  const current = read("schema/reader-capability-candidate.v5.schema.json");
  const validate = ajv.compile(current);
  assert.equal(current.properties.readerCapabilities.maxItems, limits.maximumReaderCapabilities);
  const { cases } = read("vectors/reader-capability-candidate-v5.json");
  assert.ok(cases.some(({ readerVersion }) => readerVersion === 5));
  for (const vector of cases) {
    const candidate = JSON.parse(vector.rawJson);
    for (const [i, old] of earlier.entries()) {
      assert.equal(old(candidate), vector.readerVersion === i + 1, `${vector.id} in v${i + 1}`);
    }
    // Object schemas cannot see original member spellings or array ordering.
    assert.equal(
      validate(candidate),
      vector.readerVersion === 5 || !!vector.strictOnlyRefusal,
      vector.id,
    );
  }
});
