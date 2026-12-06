import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (relative) => JSON.parse(readFileSync(new URL(relative, import.meta.url), "utf8"));

test("script result schema accepts inert values, not executable fields or failed attributes", () => {
  const ajv = new Ajv2020({ strict: true });
  const schema = read("./admin-script-result.v1.schema.json");
  const validate = ajv.compile(schema);
  const { result, bundle, capabilities } = read("../vectors/valid/admin-script-v1.json");
  assert.equal(validate(result), true, JSON.stringify(validate.errors));
  for (const { id, overrides, wireInvalid } of read("../vectors/invalid/admin-script-v1.json")
    .results) {
    if (wireInvalid) assert.equal(validate({ ...result, ...overrides }), false, id);
  }
  const policy = read("./effective-policy.v4.schema.json");
  const validatePolicy = ajv.compile(policy);
  assert.equal(validatePolicy(bundle), true, JSON.stringify(validatePolicy.errors));
  for (const c of read("../vectors/invalid/admin-script-v1.json").policies) {
    if (c.id !== "duplicate-script") assert.equal(validatePolicy(c.bundle), false, c.id);
  }
  const auth = read("./device-authentication.v2.schema.json");
  ajv.addSchema(auth);
  const validateCandidate = ajv.compile(read("./reader-capability-candidate.v2.schema.json"));
  assert.equal(
    validateCandidate({
      schemaId: "urn:brewmdm:protocol:reader-capability-candidate:v2",
      deviceId: bundle.deviceId,
      keyId: bundle.instanceId,
      readerCapabilities: capabilities,
    }),
    true,
    JSON.stringify(validateCandidate.errors),
  );
});

test("descriptors take script and result bounds from the limits manifest", () => {
  const limits = read("./admin-script-limits.v1.json");
  const policy = read("./effective-policy.v4.schema.json").$defs;
  const script = policy.adminScript.properties;
  const result = read("./admin-script-result.v1.schema.json").properties;
  assert.equal(policy.payload.properties.adminScripts.maxItems, limits.maximumScripts);
  assert.equal(script.source.maxLength, limits.sourceUtf8Bytes);
  assert.equal(script.redactOutputKeys.maxItems, limits.maximumRedactionKeys);
  assert.equal(script.redactOutputKeys.items.maxLength, limits.redactionKeyAsciiBytes);
  const { intervalSeconds } = script.schedule.oneOf.find(
    (choice) => choice.properties.kind.const === "recurring",
  ).properties;
  assert.equal(intervalSeconds.minimum, limits.minimumIntervalSeconds);
  assert.equal(intervalSeconds.maximum, limits.maximumIntervalSeconds);
  assert.equal(script.limits.properties.timeoutMillis.minimum, limits.minimumTimeoutMillis);
  assert.equal(script.limits.properties.timeoutMillis.maximum, limits.maximumTimeoutMillis);
  assert.equal(script.limits.properties.outputBytes.maximum, limits.maximumOutputUtf8Bytes);
  assert.equal(result.stdout.maxLength, limits.maximumOutputUtf8Bytes);
  assert.equal(result.stderr.maxLength, limits.maximumOutputUtf8Bytes);
  assert.equal(result.exitCode.maximum, limits.maximumExitCode);
  assert.equal(result.durationMillis.maximum, limits.maximumTimeoutMillis);
  assert.equal(result.attribute.properties.value.maxLength, limits.maximumAttributeUtf8Bytes);
});
