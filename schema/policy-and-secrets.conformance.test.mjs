import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));
const ajv = new Ajv2020({ strict: false, allErrors: true });
const endpointSchema = read("schema/endpoint-secret-delivery.v1.schema.json");
const endpointLimits = read("schema/endpoint-secret-limits.v1.json");
const licenceSchema = read("schema/install-candidate-licence-evidence.v1.schema.json");
const licenceLimits = read("schema/install-candidate-licence-limits.v1.json");
const policySchema = read("schema/effective-policy.v2.schema.json");
const policyLimits = read("schema/effective-policy-limits.v1.json");
const diagnosticsSchema = read("schema/agent-diagnostics-configuration.v1.schema.json");
const diagnosticsLimits = read("schema/agent-diagnostics-limits.v1.json");

test("Wave 19 vectors satisfy their closed schemas", () => {
  const cases = [
    [endpointSchema, read("vectors/valid/endpoint-secret-delivery-v1.json")],
    [licenceSchema, read("vectors/valid/install-candidate-licence-evidence-v1.json")],
    [
      { $schema: policySchema.$schema, $defs: policySchema.$defs, $ref: "#/$defs/payload" },
      read("vectors/valid/effective-policy-policy-terms-v2.json"),
    ],
    [diagnosticsSchema, read("vectors/valid/agent-diagnostics-level-v1.json")],
  ];
  for (const [schema, vector] of cases) {
    const validate = ajv.compile(schema);
    assert.equal(validate(vector), true, JSON.stringify(validate.errors));
  }
});

test("Wave 19 schema cardinalities come only from their limits keys", () => {
  assert.equal(
    endpointSchema.$defs.endpointSecretDelivery.properties.bindings.maxItems,
    endpointLimits.deliverySecretsMaximum,
  );
  assert.equal(
    endpointSchema.$defs.endpointSecretReceipt.properties.bindings.maxItems,
    endpointLimits.deliverySecretsMaximum,
  );
  assert.equal(
    endpointSchema.$defs.environmentVariableName.maxLength,
    endpointLimits.environmentVariableNameAsciiBytesMaximum,
  );
  assert.equal(
    endpointSchema.$defs.environmentBinding.properties.wrappedValue.maxLength,
    endpointLimits.wrappedValueUtf8BytesMaximum,
  );
  assert.equal(
    licenceSchema.$defs.installCandidateLicenceEvidence.properties.packages.maxItems,
    licenceLimits.packageEvidenceEntries,
  );
  assert.equal(
    licenceSchema.$defs.packageReference.properties.identity.maxLength,
    licenceLimits.packageIdentityUTF8Bytes,
  );
  assert.equal(
    licenceSchema.$defs.packageEvidence.properties.licenceExpression.oneOf[0].maxLength,
    licenceLimits.licenceExpressionUTF8Bytes,
  );
  assert.equal(
    licenceSchema.$defs.packageEvidence.properties.closureDepth.maximum,
    licenceLimits.maximumReportedClosureDepth,
  );
  assert.equal(
    policySchema.$defs.payload.properties.forbiddenLicences.maxItems,
    policyLimits.forbiddenLicenceEntries,
  );
  assert.equal(
    policySchema.$defs.spdxLicenceIdentifier.maxLength,
    policyLimits.forbiddenLicenceIdentifierUTF8Bytes,
  );
  assert.equal(
    policySchema.$defs.payload.properties.forbiddenPackages.maxItems,
    policyLimits.forbiddenPackageEntries,
  );
  assert.equal(
    policySchema.$defs.payload.properties.allowedTaps.maxItems,
    policyLimits.allowedTapsEntries,
  );
  assert.equal(policySchema.$defs.tapIdentity.maxLength, policyLimits.allowedTapUTF8Bytes);
  assert.equal(
    diagnosticsSchema.$defs.level.enum.length,
    diagnosticsLimits.maximumDiagnosticsLevelVocabularyEntries,
  );
});

test("Wave 19 endpoint records cannot express files or command arguments", () => {
  const acceptedFields = JSON.stringify({
    delivery: endpointSchema.$defs.endpointSecretDelivery,
    receipt: endpointSchema.$defs.endpointSecretReceipt,
  });
  for (const prohibited of [
    "path",
    "filename",
    "directory",
    "fileDescriptor",
    "argv",
    "command",
    "arguments",
    "stdin",
  ]) {
    assert.equal(acceptedFields.includes(`"${prohibited}"`), false, prohibited);
  }
});
