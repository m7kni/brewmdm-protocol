import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const command = read("command-limits.v1.json");
const output = read("operation-output-limits.v1.json");
const schema = read("operation.v1.schema.json");
const vector = JSON.parse(
  readFileSync(new URL("../vectors/valid/operation-offer-v1.json", import.meta.url), "utf8"),
);
const canonical = JSON.parse(
  readFileSync(new URL("../vectors/valid/operation-canonical-v1.json", import.meta.url), "utf8"),
);
const invalid = JSON.parse(
  readFileSync(new URL("../vectors/invalid/operation-v1.json", import.meta.url), "utf8"),
);

test("operation schema constraints derive from its authoritative limit sources", () => {
  assert.equal(schema.$defs.safeInteger.maximum, command.maximumSafeInteger);
  assert.equal(
    schema.$defs.reference.properties.identity.maxLength,
    command.packageIdentityUtf8Bytes,
  );
  assert.equal(
    schema.$defs.operationTargetSnapshot.properties.targets.maxItems,
    command.operationTargets,
  );
  assert.equal(schema.$defs.outputManifest.properties.chunkDigests.maxItems, output.chunkCount);
  assert.equal(
    schema.$defs.operationOutputChunk.properties.ordinal.allOf[1].maximum,
    output.chunkCount - 1,
  );
  assert.equal(
    schema.$defs.operationOutputChunkReceipt.properties.ordinal.allOf[1].maximum,
    output.chunkCount - 1,
  );
  assert.equal(
    schema.$defs.operationOutputChunk.properties.payload.maxLength,
    Math.ceil((output.chunkBytes * 4) / 3),
  );
  assert.equal(
    schema.$defs.outputManifest.properties.redactedBytes.allOf[1].maximum,
    output.totalBytes,
  );
  assert.equal(
    schema.$defs.operationJournalRecord.properties.nextOutputOrdinal.allOf[1].maximum,
    output.chunkCount,
  );
  assert.equal(schema.$defs.digest.pattern, "^[A-Za-z0-9_-]{43}$");
});

test("operation offer and standalone manifest vectors are closed schema members", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  assert.equal(validate(vector.offer), true, JSON.stringify(validate.errors));
  assert.equal(validate({ ...vector.offer, unknown: true }), false);
  assert.equal(validate(vector.manifest), true, JSON.stringify(validate.errors));
  assert.equal(validate({ ...vector.manifest, unknown: true }), false);
  assert.equal(validate(vector.outputChunk), true, JSON.stringify(validate.errors));
  assert.equal(validate(vector.caskUninstallRequest), true, JSON.stringify(validate.errors));
});

test("operation journal terminal matrix is schema-enforced", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  for (const item of canonical.cases.filter((item) => item.type === "journal")) {
    assert.equal(validate(item.value), true, JSON.stringify(validate.errors));
  }
  for (const item of invalid.cases.filter((item) => item.type === "journal")) {
    assert.equal(validate(item.value), false, "invalid operation journal was accepted by schema");
  }
});

test("operation failure request and receipt contracts are schema-enforced", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  for (const item of canonical.cases.filter(
    (item) => item.type === "failureRequest" || item.type === "failureReceipt",
  )) {
    assert.equal(validate(item.value), true, JSON.stringify(validate.errors));
  }
  for (const item of invalid.cases.filter(
    (item) => item.type === "failureRequest" || item.type === "failureReceipt",
  )) {
    assert.equal(
      validate(item.value),
      false,
      "invalid operation failure message was accepted by schema",
    );
  }
});
