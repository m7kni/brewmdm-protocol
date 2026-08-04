import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));
const commitmentLimits = read("schema/device-enrollment-commitment-limits.v1.json");
const commitment = read("schema/device-enrollment-commitment.v1.schema.json");
const containmentLimits = read("schema/homebrew-containment-report-limits.v1.json");
const containment = read("schema/homebrew-containment-report.v1.schema.json");
const containmentVector = read("vectors/valid/homebrew-containment-report-v1.json");

const canonicalBase64URLPattern = (bytes) => `^[A-Za-z0-9_-]{${Math.ceil((bytes * 8) / 6)}}$`;

test("Wave 2 protocol schema constraints come from their dedicated limits", () => {
  assert.equal(
    commitment.$defs.safePositiveInteger.minimum,
    commitmentLimits.minimumPositiveInteger,
  );
  assert.equal(commitment.$defs.safePositiveInteger.maximum, commitmentLimits.maximumSafeInteger);
  assert.equal(commitment.$defs.unixSeconds.minimum, commitmentLimits.minimumUnixSeconds);
  assert.equal(commitment.$defs.unixSeconds.maximum, commitmentLimits.maximumUnixSeconds);
  assert.equal(
    commitment.$defs.base64url32.pattern,
    canonicalBase64URLPattern(commitmentLimits.digestBytes),
  );
  assert.equal(
    commitment.$defs.base64url64.pattern,
    canonicalBase64URLPattern(commitmentLimits.signatureBytes),
  );

  assert.equal(containment.properties.protocolVersion.const, containmentLimits.protocolVersion);
  assert.equal(containment.$defs.safeInteger.minimum, containmentLimits.minimumEffectiveRevision);
  assert.equal(containment.$defs.safeInteger.maximum, containmentLimits.maximumSafeInteger);
  assert.equal(
    containment.properties.unexpectedChanges.maxItems,
    containmentLimits.unexpectedChanges,
  );
  assert.equal(
    containment.$defs.reference.properties.identity.maxLength,
    containmentLimits.packageIdentityUtf8Bytes,
  );
  assert.equal(
    containment.$defs.base64url32.pattern,
    canonicalBase64URLPattern(containmentLimits.digestBytes),
  );
});

test("the shared containment vector conforms to the closed schema", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(containment);
  assert.equal(validate(containmentVector.report), true, JSON.stringify(validate.errors));
  assert.equal(validate({ ...containmentVector.report, unknown: true }), false);
});
