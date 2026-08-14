import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));
const limits = read("schema/diagnostics-persistence-directive-limits.v1.json");
const schema = read("schema/diagnostics-persistence-directive.v1.schema.json");
const unsignedDiagnostics = read("schema/agent-diagnostics-configuration.v1.schema.json");
const valid = read("vectors/valid/diagnostics-persistence-directive-v1.json");
const structuralInvalid = read("vectors/invalid/diagnostics-persistence-directive-v1.json");
const refusals = read("vectors/invalid/diagnostics-persistence-directive-refusals-v1.json");
const p256HalfOrder = BigInt("0x7fffffff800000007fffffffffffffffe6737d56d38bcf4279dce5617e3192a8");

const canonicalDirective = ({ expiresAt, levels }) =>
  `{"expiresAt":${expiresAt},"levels":{"containment":"${levels.containment}","daemon":"${levels.daemon}","rootHelper":"${levels.rootHelper}"}}`;

const uuidBytes = (value) => Buffer.from(value.replaceAll("-", ""), "hex");

function unsignedInteger(value) {
  const bytes = Buffer.alloc(limits.unsignedIntegerFrameBytes);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}

function framed(values) {
  return Buffer.concat(
    values.map((value) => {
      assert.ok(value.length <= 2 ** (limits.frameLengthBytes * 8) - 1);
      const length = Buffer.alloc(limits.frameLengthBytes);
      length.writeUInt16BE(value.length);
      return Buffer.concat([length, value]);
    }),
  );
}

function signedBytes(directive) {
  return framed([
    Buffer.from(valid.domain, "utf8"),
    Buffer.from([limits.protocolVersion]),
    uuidBytes(directive.instanceId),
    uuidBytes(directive.deviceId),
    unsignedInteger(directive.baselineRevision),
    unsignedInteger(directive.effectiveRevision),
    unsignedInteger(directive.signingKeyEpoch),
    unsignedInteger(directive.issuedAt),
    Buffer.from(directive.canonicalDirectiveSha256, "base64url"),
    unsignedInteger(directive.canonicalDirectiveLength),
  ]);
}

function assertFrames(signedBytesHex, frameHexes) {
  const bytes = Buffer.from(signedBytesHex, "hex");
  let offset = 0;
  for (const frameHex of frameHexes) {
    const expected = Buffer.from(frameHex, "hex");
    const length = bytes.readUInt16BE(offset);
    offset += limits.frameLengthBytes;
    assert.equal(length, expected.length);
    assert.deepEqual(bytes.subarray(offset, offset + length), expected);
    offset += length;
  }
  assert.equal(offset, bytes.length);
}

function publicKey(authority) {
  const sec1 = Buffer.from(authority.policyRootPublicKey, "base64url");
  assert.equal(sec1.length, limits.publicKeyBytes);
  assert.equal(sec1[0], 4);
  assert.equal(
    createHash("sha256").update(sec1).digest("base64url"),
    authority.policyRootFingerprint,
  );
  return createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: sec1.subarray(1, 33).toString("base64url"),
      y: sec1.subarray(33).toString("base64url"),
    },
    format: "jwk",
  });
}

function assertCryptographicAuthority(item, key, validate) {
  const { directive } = item;
  assert.equal(validate(directive), true, item.id);
  const canonical = canonicalDirective(directive);
  assert.equal(canonical, item.canonicalDirective, item.id);
  assert.equal(Buffer.byteLength(canonical, "utf8"), directive.canonicalDirectiveLength, item.id);
  assert.equal(directive.canonicalDirectiveLength <= limits.canonicalDirectiveBytes, true, item.id);
  assert.equal(
    createHash("sha256").update(canonical, "utf8").digest("base64url"),
    directive.canonicalDirectiveSha256,
    item.id,
  );
  assert.equal(item.signatureFrames.length, limits.signedFrames, item.id);
  const bytes = signedBytes(directive);
  assert.equal(bytes.toString("hex"), item.signedBytesHex, item.id);
  assertFrames(item.signedBytesHex, item.signatureFrames);
  const signature = directive.signatures.find(({ epoch }) => epoch === directive.signingKeyEpoch);
  assert.notEqual(signature, undefined, item.id);
  const signatureBytes = Buffer.from(signature.signature, "base64url");
  assert.equal(signatureBytes.length, limits.signatureBytes, item.id);
  const signatureS = BigInt(
    `0x${signatureBytes.subarray(signatureBytes.length / 2).toString("hex")}`,
  );
  assert.equal(signatureS <= p256HalfOrder, true, `${item.id}: signature is low-S`);
  assert.equal(
    verify("sha256", bytes, { key, dsaEncoding: "ieee-p1363" }, signatureBytes),
    true,
    item.id,
  );
}

function applyAuthority(item, state, key, validate) {
  assertCryptographicAuthority(item, key, validate);
  const directive = item.directive;
  if (directive.instanceId !== valid.trustedAuthority.instanceId) return "instance-mismatch";
  if (directive.deviceId !== valid.trustedAuthority.deviceId) return "endpoint-mismatch";
  if ((state.revokedSigningEpochs ?? []).includes(directive.signingKeyEpoch)) {
    return "signing-epoch-revoked";
  }
  if (state.now >= directive.expiresAt) return "authority-expired";
  if (
    directive.expiresAt <= directive.issuedAt ||
    directive.expiresAt - directive.issuedAt > limits.maximumDirectiveLifetimeSeconds
  ) {
    return "invalid-lifetime";
  }
  if (directive.effectiveRevision < state.requiredEffectiveRevision) {
    return "stale-effective-revision";
  }
  if (directive.effectiveRevision < state.acceptedEffectiveRevision) return "replayed-authority";
  state.acceptedEffectiveRevision = directive.effectiveRevision;
  return "accepted";
}

test("the signed diagnostics-persistence directive is closed and has no privileged input surface", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  const validateUnsigned = new Ajv2020({ allErrors: true, strict: true }).compile(
    unsignedDiagnostics,
  );
  assert.equal(schema.$id, "urn:brewmdm:protocol:diagnostics-persistence-directive:v1");
  assert.deepEqual(Object.keys(schema.properties), [
    "schemaId",
    "protocolVersion",
    "instanceId",
    "deviceId",
    "baselineRevision",
    "effectiveRevision",
    "signingKeyEpoch",
    "issuedAt",
    "expiresAt",
    "levels",
    "canonicalDirectiveSha256",
    "canonicalDirectiveLength",
    "signatures",
  ]);
  assert.equal(schema.properties.protocolVersion.const, limits.protocolVersion);
  assert.equal(schema.properties.canonicalDirectiveLength.maximum, limits.canonicalDirectiveBytes);
  assert.equal(schema.properties.signatures.minItems, limits.minimumSignatures);
  assert.equal(schema.properties.signatures.maxItems, limits.maximumSignatures);
  assert.equal(schema.$defs.safeInteger.maximum, limits.maximumSafeInteger);
  assert.equal(Buffer.byteLength(valid.trustedAuthority.instanceId, "utf8"), limits.uuidTextBytes);
  assert.equal(
    Buffer.byteLength(valid.trustedAuthority.instanceId.replaceAll("-", ""), "utf8"),
    limits.uuidBytes * 2,
  );
  assert.equal(schema.$defs.base64url32.pattern, `^[A-Za-z0-9_-]{${limits.base64url32TextBytes}}$`);
  assert.equal(
    schema.$defs.p1363Signature.pattern,
    `^[A-Za-z0-9_-]{${limits.p1363SignatureTextBytes}}$`,
  );
  assert.equal(schema.$defs.level.enum.length, limits.diagnosticsLevels);
  assert.deepEqual(schema.$defs.level.enum, ["error", "info", "debug"]);
  assert.equal(unsignedDiagnostics.$comment.includes("Unsigned on purpose"), true);
  assert.equal(unsignedDiagnostics.$comment.includes("privileged path"), true);
  assert.equal(validateUnsigned(valid.authorities[0].directive), false);
  for (const item of structuralInvalid.cases) {
    assert.equal(validate(item.value), false, item.id);
  }
});

test("valid vectors fix canonical directives, frames, and genuine P-256 signatures", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  const key = publicKey(valid.trustedAuthority);
  for (const item of valid.authorities) assertCryptographicAuthority(item, key, validate);
});

test("stateful conformance refuses stale, expired, revoked, replayed, and endpoint-mismatched authority", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);
  const key = publicKey(valid.trustedAuthority);
  const authorities = new Map(valid.authorities.map((item) => [item.id, item]));
  assert.deepEqual(
    refusals.cases.map(({ id }) => id),
    [
      "stale-effective-revision",
      "expired-authority",
      "revoked-signing-epoch",
      "replayed-after-later-accepted-revision",
      "endpoint-mismatch",
    ],
  );
  for (const item of refusals.cases) {
    const state = structuredClone(item.state);
    const operations = item.operations ?? [{ authority: item.authority, expected: item.expected }];
    for (const operation of operations) {
      const authority = authorities.get(operation.authority);
      assert.notEqual(authority, undefined, `${item.id}: missing authority`);
      assert.equal(applyAuthority(authority, state, key, validate), operation.expected, item.id);
    }
  }
});
