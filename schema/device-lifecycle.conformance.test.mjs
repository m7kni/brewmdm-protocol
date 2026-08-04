import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const paths = {
  schema: resolve(root, "schema/device-lifecycle.v1.schema.json"),
  limits: resolve(root, "schema/device-lifecycle-limits.v1.json"),
  valid: resolve(root, "vectors/valid/device-lifecycle-v1.json"),
  invalid: resolve(root, "vectors/invalid/device-lifecycle-v1.json"),
  duplicateKey: resolve(root, "vectors/invalid/device-lifecycle-duplicate-key.raw"),
  unpairedSurrogate: resolve(root, "vectors/invalid/device-lifecycle-unpaired-surrogate.raw"),
};

function readJson(path) {
  assert.equal(existsSync(path), true, `required lifecycle protocol source is missing: ${path}`);
  return JSON.parse(readFileSync(path, "utf8"));
}

test("the complete language-neutral lifecycle source exists", () => {
  for (const path of Object.values(paths)) {
    assert.equal(existsSync(path), true, `required lifecycle protocol source is missing: ${path}`);
  }
});

test("the lifecycle schema is strict and the limits freeze every wire boundary", () => {
  const schema = readJson(paths.schema);
  const limits = readJson(paths.limits);
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);

  assert.equal(schema.$id, "urn:brewmdm:protocol:device-lifecycle:v1");
  assert.deepEqual(limits, {
    formatVersion: 1,
    signedEnvelopeFrames: 17,
    frameLengthBytes: 2,
    protocolVersionBytes: 1,
    uuidBytes: 16,
    publicKeyBytes: 65,
    signatureBytes: 64,
    challengeBytes: 32,
    credentialBytes: 32,
    digestBytes: 32,
    registeredRouteUtf8Bytes: 128,
    methodAsciiBytes: 16,
    rotationIngressBytes: 8192,
    reEnrollmentIngressBytes: 16384,
    nestingDepth: 8,
    aggregateJsonNodes: 4096,
    maximumSafeInteger: 9007199254740991,
    challengeLifetimeSeconds: 300,
    terminalReplayRetentionSeconds: 86400,
    reEnrollmentClaimLifetimeSeconds: 600,
  });

  const vectors = readJson(paths.valid);
  for (const [id, message] of Object.entries(vectors.messages)) {
    assert.equal(validate(message), true, `${id}: ${JSON.stringify(validate.errors)}`);
  }

  const issued = vectors.messages.rotationIssued;
  assert.equal(validate({ ...issued, unexpected: true }), false);
  assert.equal(validate({ ...issued, credentialState: "not-reissued" }), false);
  const replay = vectors.messages.rotationReplay;
  assert.equal(validate({ ...replay, session: issued.session }), false);

  const claim = vectors.messages.reEnrollmentClaimCreated;
  assert.equal(claim.expiresAt - claim.possessionProof.issuedAt, 600);
  for (const verificationUri of ["https:// ", "https://\u0085"]) {
    assert.equal(validate({ ...claim, verificationUri }), false, verificationUri);
  }
});

test("the lifecycle vectors freeze all proof kinds, stages, and malformed boundaries", () => {
  const valid = readJson(paths.valid);
  assert.equal(valid.domain, "brewmdm.device-lifecycle");
  assert.deepEqual(
    valid.envelopes.map(({ id, envelope }) => [id, envelope.proofKind]),
    [
      ["rotation-authorize", "device-key-rotation-authorize"],
      ["rotation-possession", "device-key-rotation-possession"],
      ["re-enrollment-possession", "device-re-enrollment-possession"],
      ["re-enrollment-completion", "device-re-enrollment-completion"],
    ],
  );
  for (const vector of valid.envelopes) {
    assert.equal(vector.frames.length, 17, vector.id);
    assert.equal(
      vector.frames.reduce((total, frame) => total + 2 + frame.length, 0),
      vector.signedBytesHex.length / 2,
      vector.id,
    );
  }

  const invalid = readJson(paths.invalid);
  const ids = new Set(invalid.cases.map(({ id }) => id));
  for (const id of [
    "padded-base64url",
    "compressed-sec1-key",
    "off-curve-sec1-key",
    "der-signature",
    "high-s-signature",
    "truncated-frame",
    "trailing-frame-byte",
    "proof-kind-substitution",
    "wrong-key-signature",
    "stage-substitution",
    "route-substitution",
    "body-digest-substitution",
    "version-substitution",
    "generation-substitution",
    "fingerprint-substitution",
    "expiry-equality",
    "raw-duplicate-key",
    "raw-unpaired-surrogate",
    "raw-invalid-utf8",
    "raw-bom",
    "verification-uri-ascii-space",
    "verification-uri-c1-control",
    "raw-rotation-over-limit",
    "raw-re-enrollment-over-limit",
    "raw-depth-over-limit",
    "raw-nodes-over-limit",
  ]) {
    assert.equal(ids.has(id), true, `missing lifecycle invalid vector ${id}`);
  }
});
