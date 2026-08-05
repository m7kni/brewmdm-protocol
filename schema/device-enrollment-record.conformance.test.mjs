import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));

const schema = read("schema/device-enrollment-record.v1.schema.json");
const vector = read("vectors/valid/device-enrollment-record-v1.json");
const deviceIdentityCustody = "system-keychain-root-helper/v1";

function containsNumber(value) {
  if (typeof value === "number") return true;
  if (Array.isArray(value)) return value.some(containsNumber);
  if (value !== null && typeof value === "object") return Object.values(value).some(containsNumber);
  return false;
}

test("device enrollment record v1 is a closed custody-only record", () => {
  assert.deepEqual(schema, {
    $schema: "https://json-schema.org/draft/2020-12/schema",
    $id: "urn:brewmdm:protocol:device-enrollment-record:v1",
    title: "BrewMDM device enrollment record v1",
    type: "object",
    additionalProperties: false,
    required: ["deviceIdentityCustody"],
    properties: {
      deviceIdentityCustody: { const: deviceIdentityCustody },
    },
  });
  assert.equal(containsNumber(schema), false, "the custody declaration has no numeric bounds");
});

test("the device enrollment record v1 vector conforms and admits no attestation surface", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  assert.equal(vector.schemaId, schema.$id);
  assert.deepEqual(vector.record, { deviceIdentityCustody });
  assert.equal(validate(vector.record), true, JSON.stringify(validate.errors));
  assert.equal(validate({}), false);
  assert.equal(validate({ deviceIdentityCustody: "secure-enclave/v1" }), false);
  assert.equal(
    validate({ deviceIdentityCustody, assuranceAttestation: "not-a-protocol-field" }),
    false,
  );
});
