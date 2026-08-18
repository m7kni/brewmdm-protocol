import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));
const schema = read("schema/device-enrollment-platform-prefix-proposal.v1.schema.json");
const limits = read("schema/device-enrollment-commitment-limits.v1.json");
const vectors = read("vectors/valid/device-enrollment-platform-prefix-proposal-v1.json");
const commitmentSchema = read("schema/device-enrollment-commitment.v1.schema.json");
const commitmentVectors = read("vectors/valid/device-enrollment-commitment-v1.json");

test("platform-prefix proposal is closed and vocabulary constrained", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  assert.equal(schema.$id, vectors.schemaId);
  assert.equal(schema.properties.homebrewPrefix.maxLength, limits.homebrewPrefixUtf8Bytes);
  for (const value of vectors.valid)
    assert.equal(validate(value), true, JSON.stringify(validate.errors));
  for (const value of vectors.invalid) assert.equal(validate(value), false, JSON.stringify(value));
});

test("commitment vectors carry the closed pair in challenge and submission shapes", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(commitmentSchema);
  for (const item of commitmentVectors.cases) {
    const challenge = { messageType: "enrollment-commitment-challenge", ...item.envelope };
    assert.equal(validate(challenge), true, JSON.stringify(validate.errors));
    const {
      instanceId: _instanceId,
      proofKind: _proofKind,
      method: _method,
      registeredRoute: _route,
      issuedAt: _issuedAt,
      expiresAt: _expiresAt,
      ...submissionFields
    } = item.envelope;
    const submission = {
      messageType: "enrollment-commitment-submission",
      ...submissionFields,
      signature: item.signature,
    };
    assert.equal(validate(submission), true, JSON.stringify(validate.errors));
    assert.equal(validate({ ...submission, platform: "other" }), false);
    assert.equal(validate({ ...submission, homebrewPrefix: "relative/homebrew" }), false);
    for (const homebrewPrefix of ["/.", "/..", "/./homebrew"]) {
      assert.equal(validate({ ...challenge, homebrewPrefix }), false);
      assert.equal(validate({ ...submission, homebrewPrefix }), false);
    }
    assert.equal(
      validate({ ...challenge, platform: "macos", homebrewPrefix: "/home/linuxbrew/.linuxbrew" }),
      false,
    );
    assert.equal(
      validate({ ...submission, platform: "linux", homebrewPrefix: "/opt/homebrew" }),
      false,
    );
  }
});

test("runtime byte bound is stricter than schema character bound for multibyte prefixes", () => {
  const value = `/home/${"é".repeat(510)}`;
  assert.equal([...value].length <= limits.homebrewPrefixUtf8Bytes, true);
  assert.equal(Buffer.byteLength(value, "utf8") > limits.homebrewPrefixUtf8Bytes, true);
});
