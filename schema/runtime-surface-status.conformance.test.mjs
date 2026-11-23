import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("runtime-surface-status-limits.v1.json");
const schema = read("runtime-surface-status.v1.schema.json");
const valid = read("../vectors/valid/runtime-surface-status-v1.json");
const invalid = read("../vectors/invalid/runtime-surface-status-v1.json");

test("runtime-surface status v1 is closed and bound by its limits", () => {
  const validate = new Ajv2020({ strict: true }).compile(schema);
  assert.equal(validate(valid), true, JSON.stringify(validate.errors));
  assert.equal(schema.$id, "urn:brewmdm:protocol:runtime-surface-status:v1");
  assert.equal(schema.properties.protocolVersion.const, limits.protocolVersion);
  assert.equal(
    schema.properties.reportedAtUnixMilliseconds.maximum,
    limits.maximumUnixMilliseconds,
  );
  assert.deepEqual(schema.properties.state.enum, ["startup-retrying", "surfaces-ready"]);
  assert.equal(schema.additionalProperties, false);
  assert.equal(validate({ ...valid, extra: true }), false);
  assert.equal(
    validate({ ...valid, reportedAtUnixMilliseconds: limits.maximumUnixMilliseconds + 1 }),
    false,
  );
});

test("runtime-surface status invalid vectors are refused by the schema where applicable", () => {
  const validate = new Ajv2020({ strict: true }).compile(schema);
  // JSON Schema validates the parsed value, so it cannot observe duplicate
  // names or distinguish canonical integer spellings from equivalent JSON
  // numbers. Those strict transport cases are exercised by each decoder.
  const strictDecoderOnly = [
    "duplicate-member",
    "fractional-protocol-version",
    "exponent-timestamp",
  ];
  // Deliberately not JSON text or not a text member: each decoder refuses them.
  const notJSON = ["leading-zero-timestamp", "trailing-content"];
  const notRaw = ["invalid-utf8", "oversized-document"];
  assert.equal(invalid.cases.length, 15);
  let refused = 0;
  for (const item of invalid.cases) {
    if (strictDecoderOnly.includes(item.id)) continue;
    if (notRaw.includes(item.id)) {
      assert.notEqual(typeof item.raw, "string", item.id);
      continue;
    }
    assert.equal(typeof item.raw, "string", item.id);
    if (notJSON.includes(item.id)) {
      assert.throws(() => JSON.parse(item.raw), SyntaxError, item.id);
      continue;
    }
    assert.equal(validate(JSON.parse(item.raw)), false, item.id);
    refused += 1;
  }
  assert.equal(refused, 15 - strictDecoderOnly.length - notRaw.length - notJSON.length);
});
