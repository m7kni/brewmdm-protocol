import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";
const root = resolve(import.meta.dirname, "..");
const read = (p) => JSON.parse(readFileSync(resolve(root, p), "utf8"));
test("version-lock schemas and portable limits are closed", () => {
  const ajv = new Ajv2020({ strict: true, allErrors: true, formats: { "date-time": true } });
  const manifestSchema = read("schema/version-lock-visibility-manifest.v1.schema.json");
  const receiptSchema = read("schema/version-lock-application-receipt.v1.schema.json");
  const policySchema = read("schema/effective-policy.v3.schema.json");
  const vector = read("vectors/valid/version-lock-visibility-v1.json");
  assert.equal(ajv.compile(manifestSchema)(vector.manifest), true);
  assert.equal(ajv.compile(receiptSchema)(vector.receipt), true);
  const check = ajv.compile(manifestSchema);
  assert.equal(check(vector.linuxManifest), true);
  const incomplete = structuredClone(vector.linuxManifest);
  delete incomplete.formulae[0].platformDetails;
  assert.equal(check(incomplete), false);
  const invalid = structuredClone(vector.linuxManifest);
  invalid.formulae[1].platformDetails[1].unavailableReason = "";
  assert.equal(check(invalid), false);
  assert.equal(policySchema.title, "BrewMDM immutable effective policy v3");
  const invalidManifest = { ...vector.manifest, artifactClosure: "forbidden" };
  assert.equal(ajv.compile(manifestSchema)(invalidManifest), false);
  assert.equal(policySchema.$id, "urn:brewmdm:protocol:effective-policy:v3");
  const limits = read("schema/version-lock-visibility-limits.v1.json");
  assert.equal(
    manifestSchema.$defs.formula.properties.platformDetails.maxItems,
    limits.platformEntries,
  );
  assert.equal(
    manifestSchema.$defs.platformDetail.properties.dependencies.maxItems,
    limits.dependencyEntriesPerFormula,
  );
  assert.equal(
    manifestSchema.$defs.platformDetail.properties.unavailableReason.maxLength,
    limits.reasonUtf8Bytes,
  );
  assert.equal(manifestSchema.properties.schemaVersion.const, limits.formatVersion);
  assert.equal(receiptSchema.properties.protocolVersion.const, limits.protocolVersion);
  assert.equal(manifestSchema.properties.formulae.maxItems, limits.formulaEntries);
  assert.equal(manifestSchema.properties.platforms.maxItems, limits.platformEntries);
  assert.equal(manifestSchema.$defs.formula.properties.revision.maximum, limits.maximumSafeInteger);
  assert.equal(
    manifestSchema.$defs.formula.properties.dependencies.maxItems,
    limits.dependencyEntriesPerFormula,
  );
  assert.equal(
    manifestSchema.$defs.formula.properties.bottles.maxItems,
    limits.bottleEntriesPerFormula,
  );
  assert.equal(manifestSchema.$defs.identity.maxLength, limits.packageIdentityUtf8Bytes);
  assert.equal(manifestSchema.$defs.text.maxLength, limits.textUtf8Bytes);
  assert.equal(
    manifestSchema.$defs.snapshot.properties.tapCommit.pattern,
    `^[0-9a-f]{${limits.tapCommitHexCharacters}}$`,
  );
  assert.equal(receiptSchema.properties.reason.maxLength, limits.reasonUtf8Bytes);
  assert.equal(receiptSchema.$defs.nonzeroSafeInteger.maximum, limits.maximumSafeInteger);
  assert.equal(policySchema.$defs.nonzeroSafeInteger.minimum, 1);
  assert.equal(policySchema.$defs.nonzeroSafeInteger.maximum, limits.maximumSafeInteger);
  assert.equal(policySchema.$defs.timestamp.pattern, manifestSchema.$defs.timestamp.pattern);
  assert.equal(receiptSchema.$defs.timestamp.pattern, manifestSchema.$defs.timestamp.pattern);
  for (const [schema, field] of [
    [manifestSchema, "createdAt"],
    [receiptSchema, "occurredAt"],
  ]) {
    const invalid =
      field === "createdAt"
        ? { ...vector.manifest, createdAt: "2026-8-29T21:00:00Z" }
        : { ...vector.receipt, occurredAt: "2026-8-29T21:00:00Z" };
    assert.equal(ajv.compile(schema)(invalid), false);
  }
  assert.equal(
    ajv.compile(receiptSchema)({
      ...vector.receipt,
      deviceKeyFingerprint: `${vector.receipt.deviceKeyFingerprint.slice(0, -1)}5`,
    }),
    false,
  );
});
