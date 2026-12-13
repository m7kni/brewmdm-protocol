import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("homebrew-mirror-artefact-admission-grant-limits.v1.json");
const grantSchema = read("homebrew-mirror-artefact-admission-grant.v1.schema.json");
const admissionSchema = read("homebrew-mirror-artefact-admission.v1.schema.json");
const operationSchema = read("operation.v1.schema.json");
const configurationSchema = read("homebrew-mirror-configuration.v1.schema.json");
const protocolLimits = read("protocol-limits.v1.json");
const valid = read("../vectors/valid/homebrew-mirror-artefact-admission-grant-v1.json");
const invalid = read("../vectors/invalid/homebrew-mirror-artefact-admission-grant-v1.json");

function withMutation(record, mutation) {
  return { ...structuredClone(record), ...mutation };
}

test("homebrew mirror artefact admission grant v1 fixes the closed record, limits and framed vectors", () => {
  const ajv = new Ajv2020({ strict: true });
  const validate = ajv.compile(grantSchema);

  assert.deepEqual(limits, {
    formatVersion: 1,
    protocolVersion: 1,
    ingressBytes: 8192,
    nestingDepth: 1,
    grantAggregateJsonNodes: 25,
    signedFrames: 23,
    frameLengthBytes: 2,
    maximumSafeInteger: Number.MAX_SAFE_INTEGER,
    maximumTimestampSeconds: 253402300799,
    maximumLifetimeSeconds: 900,
    maximumClockSkewSeconds: 60,
    uuidBytes: 16,
    uuidUTF8Bytes: 36,
    sha256Bytes: 32,
    sha256Base64URLUTF8Bytes: 43,
    artefactSHA256HexUTF8Bytes: 64,
    operationUTF8Bytes: 7,
    formulaNameUTF8Bytes: 229,
    bottleTagUTF8Bytes: 64,
    mirrorURLUTF8Bytes: 2048,
    signatureBytes: 64,
    p1363SignatureTextBytes: 86,
    unsignedIntegerFrameBytes: 8,
  });

  const defs = grantSchema.$defs;
  assert.equal(defs.uuid.maxLength, limits.uuidUTF8Bytes);
  assert.equal(defs.sha256Base64URL.maxLength, limits.sha256Base64URLUTF8Bytes);
  assert.equal(defs.operation.maxLength, limits.operationUTF8Bytes);
  assert.deepEqual(defs.operation.enum, ["install", "upgrade"]);
  assert.equal(defs.positiveSafeInteger.maximum, limits.maximumSafeInteger);
  assert.equal(defs.issuedAt.minimum, 0);
  assert.equal(defs.issuedAt.maximum, limits.maximumTimestampSeconds);
  assert.equal(defs.expiresAt.minimum, 1);
  assert.equal(defs.expiresAt.maximum, limits.maximumTimestampSeconds);
  assert.equal(defs.formulaName.maxLength, limits.formulaNameUTF8Bytes);
  assert.equal(defs.bottleTag.maxLength, limits.bottleTagUTF8Bytes);
  assert.equal(defs.artefactSha256.maxLength, limits.artefactSHA256HexUTF8Bytes);
  assert.equal(defs.mirrorUrl.maxLength, limits.mirrorURLUTF8Bytes);
  assert.equal(defs.p1363Signature.maxLength, limits.p1363SignatureTextBytes);
  assert.equal(limits.bottleTagUTF8Bytes, protocolLimits.bottleTagAsciiBytes);
  assert.equal(
    defs.formulaName.pattern,
    operationSchema.$defs.reference.properties.identity.pattern,
  );
  assert.equal(
    defs.formulaName.maxLength,
    operationSchema.$defs.reference.properties.identity.maxLength,
  );
  assert.equal(defs.mirrorUrl.pattern, admissionSchema.$defs.mirrorUrl.pattern);
  assert.equal(limits.mirrorURLUTF8Bytes, configurationSchema.properties.artifactBaseURL.maxLength);
  assert.equal(grantSchema.required.length + 1, limits.grantAggregateJsonNodes);
  assert.equal(grantSchema.required.length - 1, limits.signedFrames);

  for (const name of ["install", "upgrade", "boundary"]) {
    const entry = valid[name];
    assert.equal(validate(entry.grant), true, `${name}: ${JSON.stringify(validate.errors)}`);
    assert.deepEqual(JSON.parse(entry.grantBodyUTF8), entry.grant, name);
    assert.ok(Buffer.byteLength(entry.grantBodyUTF8) <= limits.ingressBytes, name);
    assert.equal(entry.signedFramesHex.length, limits.signedFrames, name);
    const signedBytes = Buffer.from(entry.signedBytesHex, "hex");
    assert.equal(
      createHash("sha256").update(signedBytes).digest("base64url"),
      entry.signedBytesSha256,
      name,
    );
    assert.ok(entry.grant.expiresAt > entry.grant.issuedAt, name);
    assert.ok(entry.grant.expiresAt - entry.grant.issuedAt <= limits.maximumLifetimeSeconds, name);
  }
  assert.equal(
    valid.upgrade.grant.expiresAt - valid.upgrade.grant.issuedAt,
    limits.maximumLifetimeSeconds,
  );
  assert.equal(
    valid.boundary.grant.expiresAt - valid.boundary.grant.issuedAt,
    limits.maximumLifetimeSeconds,
  );
});

test("homebrew mirror artefact admission grant v1 publishes schema, strict-decoder and 23-frame tamper vectors", () => {
  const ajv = new Ajv2020({ strict: true });
  const validate = ajv.compile(grantSchema);

  assert.deepEqual(invalid.requiredMembers, grantSchema.required);
  for (const member of invalid.requiredMembers) {
    const value = structuredClone(valid.install.grant);
    delete value[member];
    assert.equal(validate(value), false, `missing ${member}`);
  }

  assert.equal(invalid.decodeInvalidCases.length, 56);
  for (const item of invalid.decodeInvalidCases) {
    const value = withMutation(valid.install.grant, item.mutation);
    if (item.schemaAccepts === true) {
      // Semantic/cryptographic rules (pad bits, lifetime ceiling, low-S P1363)
      // cannot be expressed in JSON Schema; every strict decoder must refuse them.
      assert.equal(validate(value), true, item.id);
    } else {
      assert.equal(validate(value), false, item.id);
    }
  }

  // All 23 single-frame tampering cases must be schema-valid so they test the
  // signature verification layer rather than failing schema validation early.
  assert.equal(invalid.tamperSignatureCases.length, limits.signedFrames);
  assert.deepEqual(
    invalid.tamperSignatureCases.map((item) => item.frame),
    Array.from({ length: limits.signedFrames }, (_, index) => index + 1),
  );
  for (const item of invalid.tamperSignatureCases) {
    const value = withMutation(valid.install.grant, item.mutation);
    assert.equal(validate(value), true, item.id);
  }
  assert.equal(
    validate(
      withMutation(valid.install.grant, {
        signature: invalid.crossDomainEffectivePolicySignature,
      }),
    ),
    true,
    "cross-domain signature candidate must be schema-valid",
  );

  for (const name of [
    "homebrew-mirror-artefact-admission-grant-duplicate-key.raw",
    "homebrew-mirror-artefact-admission-grant-fractional-timestamp.raw",
    "homebrew-mirror-artefact-admission-grant-exponent-revision.raw",
    "homebrew-mirror-artefact-admission-grant-escaped-member.raw",
    "homebrew-mirror-artefact-admission-grant-nested-member.raw",
    "homebrew-mirror-artefact-admission-grant-leading-zero-version.raw",
  ]) {
    assert.notEqual(
      readFileSync(new URL(`../vectors/invalid/${name}`, import.meta.url), "utf8"),
      "",
    );
  }
});
