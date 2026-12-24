import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (file) => JSON.parse(readFileSync(new URL(file, import.meta.url), "utf8"));
const schema = (name) => read(`${name}.schema.json`);
const uuid = new RegExp(schema("effective-policy.v4").$defs.uuid.pattern, "u");
const ajv = new Ajv2020({ strict: true, allErrors: true })
  .addFormat("date-time", (value) => Number.isFinite(Date.parse(value)))
  .addFormat("uri", { type: "string", validate: (value) => URL.canParse(value) })
  .addFormat("uuid", uuid)
  .addSchema([
    ...[4, 5, 6, 8, 9, 10, 11, 12].map((v) => schema(`effective-policy.v${v}`)),
    ...[7, 8, 9, 10, 11].map((v) => schema(`reader-capability-candidate.v${v}`)),
    ...[1, 2, 3].map((v) => schema(`managed-script.v${v}`)),
    schema("device-authentication.v2"),
    schema("custom-attributes.v1"),
    schema("operation.v1"),
    schema("tap-operation.v1"),
    read("managed-script-limits.v1.json"),
    read("managed-script-authority-limits.v1.json"),
    read("tap-trust-limits.v1.json"),
  ]);
const validate = (topic) => ajv.getSchema(`urn:brewmdm:protocol:${topic}`);
const sha = (bytes) => createHash("sha256").update(bytes).digest();

test("candidate v10 accepts only its exact ordered set", () => {
  const accept = validate("reader-capability-candidate:v10");
  const { cases } = read("../vectors/reader-capability-candidate-v10.json");
  assert.equal(cases.filter(({ result }) => result === "accept").length, 2);
  for (const { id, rawJson, result, bodyDigest } of cases) {
    const candidate = JSON.parse(rawJson);
    assert.equal(accept(candidate), result === "accept", id);
    if (result !== "accept") continue;
    assert.equal(sha(rawJson).toString("base64url"), bodyDigest, id);
    assert.equal(accept({ ...candidate, extra: true }), false);
    for (const other of [7, 8, 9]) {
      const schemaId = `urn:brewmdm:protocol:reader-capability-candidate:v${other}`;
      assert.equal(ajv.getSchema(schemaId)({ ...candidate, schemaId }), false);
    }
  }
});

test("candidate v11 accepts only its exact ordered set", () => {
  const accept = validate("reader-capability-candidate:v11");
  const { cases } = read("../vectors/reader-capability-candidate-v11.json");
  assert.equal(cases.filter(({ result }) => result === "accept").length, 2);
  for (const { id, rawJson, result, bodyDigest } of cases) {
    const candidate = JSON.parse(rawJson);
    assert.equal(accept(candidate), result === "accept", id);
    if (result !== "accept") continue;
    assert.equal(sha(rawJson).toString("base64url"), bodyDigest, id);
    assert.equal(accept({ ...candidate, extra: true }), false);
    assert.deepEqual(candidate.readerCapabilities, [
      "linux-formula-operations-reader/v1",
      "upgrade-safety-reader/v1",
      "version-ceilings-enforcement/v1",
      "version-locking-visibility/v1",
    ]);
    for (const other of [7, 8, 9, 10]) {
      const schemaId = `urn:brewmdm:protocol:reader-capability-candidate:v${other}`;
      assert.equal(ajv.getSchema(schemaId)({ ...candidate, schemaId }), false);
    }
  }
});

test("policy v12 always states tap trust and the evaluated lock", () => {
  const accept = validate("effective-policy:v12");
  const { signatures } = read("../vectors/valid/effective-policy-v5.json").bundle;
  const { cases, invalid, readerCapabilities } = read("../vectors/effective-policy-v12.json");
  assert.deepEqual(
    readerCapabilities,
    schema("reader-capability-candidate.v10").properties.readerCapabilities.const,
  );
  const complete = (unsigned) => ({
    ...unsigned,
    signatures: [{ ...signatures[0], epoch: unsigned.signingKeyEpoch }],
  });
  for (const { id, unsigned, canonicalPayload } of cases) {
    const bundle = complete(unsigned);
    assert.equal(accept(bundle), true, `${id}: ${JSON.stringify(accept.errors)}`);
    assert.equal(accept(unsigned), false, "an unsigned policy is not a transport");
    assert.deepEqual(JSON.parse(canonicalPayload), unsigned.payload, id);
    assert.equal(Buffer.byteLength(canonicalPayload), unsigned.canonicalPayloadLength, id);
    assert.equal(sha(canonicalPayload).toString("base64url"), unsigned.canonicalPayloadSha256, id);
    for (const other of [8, 10, 11])
      assert.equal(validate(`effective-policy:v${other}`)(bundle), false);
  }
  assert.ok(invalid.some(({ schemaRefuses }) => !schemaRefuses));
  for (const { id, schemaRefuses, set, remove } of invalid) {
    const bundle = structuredClone(complete(cases[0].unsigned));
    Object.assign(bundle.payload, set);
    for (const member of remove) delete bundle.payload[member];
    // Rows that the schema cannot express are refused by the three strict decoders.
    assert.equal(accept(bundle), !schemaRefuses, `${id}: ${JSON.stringify(accept.errors)}`);
  }
});
