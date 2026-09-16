import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));

const limits = read("schema/device-authentication-limits.v2.json");
const authV1 = read("schema/device-authentication.v1.schema.json");
const enrollmentV1 = read("schema/device-enrollment.v1.schema.json");
const authV2 = read("schema/device-authentication.v2.schema.json");
const enrollmentV2 = read("schema/device-enrollment.v2.schema.json");
const validReaderCapabilityCandidates = read(
  "vectors/valid/device-authentication-v2.json",
).readerCapabilityCandidates;
const invalidReaderCapabilityCandidates = read(
  "vectors/invalid/device-authentication-v2.json",
).readerCapabilityCandidates;

function expectedAuthV2() {
  const expected = structuredClone(authV1);
  expected.$id = "urn:brewmdm:protocol:device-authentication:v2";
  expected.title = "BrewMDM P-256 device authentication v2 messages";
  expected.$defs.protocolVersion.const = limits.protocolVersion;
  const challenge = expected.$defs.proofChallenge;
  challenge.required.splice(2, 0, "instanceId");
  challenge.properties.instanceId = { $ref: "#/$defs/uuid" };
  const submission = expected.$defs.proofSubmission;
  submission.required.splice(2, 0, "challenge");
  submission.properties.challenge = { $ref: "#/$defs/canonicalBase64url32" };
  expected.$defs.readerCapability = { const: "upgrade-safety-reader/v1" };
  expected.$defs.readerCapabilityCandidate = {
    type: "object",
    additionalProperties: false,
    required: ["deviceId", "keyId"],
    properties: {
      deviceId: { $ref: "#/$defs/uuid" },
      keyId: { $ref: "#/$defs/uuid" },
      readerCapabilities: {
        type: "array",
        minItems: 1,
        maxItems: limits.maximumReaderCapabilities,
        uniqueItems: true,
        items: { $ref: "#/$defs/readerCapability" },
      },
    },
  };
  return expected;
}

function expectedEnrollmentV2() {
  const expected = structuredClone(enrollmentV1);
  expected.$id = "urn:brewmdm:protocol:device-enrollment:v2";
  expected.title = "BrewMDM interactive device enrollment v2 messages";
  expected.$defs.protocolVersion.const = limits.protocolVersion;
  expected.$defs.endpointUpdateVariant = {
    type: "string",
    enum: ["test", "production"],
  };
  const initiation = expected.$defs.interactiveClaimInitiation;
  initiation.required.splice(2, 0, "endpointUpdateVariant");
  initiation.properties.endpointUpdateVariant = { $ref: "#/$defs/endpointUpdateVariant" };
  for (const name of ["interactiveClaimCreated", "claimConsumptionChallenge"]) {
    const proof = expected.$defs[name];
    proof.required.splice(2, 0, "instanceId");
    proof.properties.instanceId = { $ref: "#/$defs/uuid" };
  }
  const projection = expected.$defs.ownerApprovalProjection;
  projection.required[projection.required.indexOf("organizationId")] = "instanceId";
  delete projection.properties.organizationId;
  projection.properties.instanceId = { $ref: "#/$defs/uuid" };
  return expected;
}

test("v2 schemas are exact v1 constraints with instance identity and raw proof challenge", () => {
  assert.deepEqual(authV2, expectedAuthV2());
  const expected = expectedEnrollmentV2();
  for (const key of [
    "protocolVersion",
    "uuid",
    "unixSeconds",
    "canonicalBase64url32",
    "canonicalBase64url65",
    "endpointUpdateVariant",
    "deviceName",
    "placement",
    "interactiveClaimInitiation",
    "interactiveClaimCreated",
    "claimConsumptionChallenge",
    "interactiveClaimStatus",
    "ownerApprovalProjection",
    "enrollmentCompletion",
  ]) {
    assert.deepEqual(enrollmentV2.$defs[key], expected.$defs[key], key);
  }
  assert.deepEqual(enrollmentV2.oneOf.slice(0, 6), expected.oneOf);
  for (const key of [
    "preauthorizedClaimInitiation",
    "preauthorizedClaimCreated",
    "preauthorizedClaimRefused",
    "preauthorizedPrepareInitiation",
    "preauthorizedPrepareCreated",
    "preauthorizedReconciliationRequest",
    "preauthorizedReconciliationDisposition",
  ])
    assert.ok(enrollmentV2.$defs[key], key);
});

test("every numeric v2 schema constraint is tied back to the v2 limit source", () => {
  const canonicalBase64urlPattern = (bytes) => `^[A-Za-z0-9_-]{${Math.ceil((bytes * 8) / 6)}}$`;
  const uuidPattern = () => {
    const hexadecimalCharacters = limits.uuidBytes * 2;
    return `^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{${
      hexadecimalCharacters - 20
    }}$`;
  };
  for (const schema of [authV2, enrollmentV2]) {
    assert.equal(schema.$defs.protocolVersion.const, limits.protocolVersion);
    assert.equal(schema.$defs.uuid.pattern, uuidPattern());
    assert.equal(schema.$defs.unixSeconds.maximum, limits.maximumUnixSeconds);
    assert.equal(
      schema.$defs.canonicalBase64url32.pattern,
      canonicalBase64urlPattern(limits.credentialBytes),
    );
  }
  assert.equal(
    authV2.$defs.proofChallenge.properties.method.pattern,
    `^[A-Z]{1,${limits.methodAsciiBytes}}$`,
  );
  assert.equal(
    authV2.$defs.proofChallenge.properties.registeredRoute.maxLength,
    limits.registeredRouteUtf8Bytes,
  );
  assert.equal(
    authV2.$defs.proofSubmission.properties.signature.pattern,
    canonicalBase64urlPattern(limits.signatureBytes),
  );
  assert.equal(
    enrollmentV2.$defs.canonicalBase64url65.pattern,
    canonicalBase64urlPattern(limits.publicKeyBytes),
  );
  assert.equal(enrollmentV2.$defs.deviceName.maxLength, limits.deviceNameUtf8Bytes);
  assert.equal(enrollmentV2.$defs.placement.maxLength, limits.placementUtf8Bytes);
  for (const projection of [
    enrollmentV2.$defs.interactiveClaimCreated,
    enrollmentV2.$defs.ownerApprovalProjection,
  ]) {
    assert.equal(
      projection.properties.locatorCode.pattern,
      `^[0-9A-HJKMNP-TV-Z]{${limits.locatorCodeCharacters}}$`,
    );
  }
  assert.equal(
    enrollmentV2.$defs.interactiveClaimCreated.properties.verificationUri.maxLength,
    limits.verificationUriUtf8Bytes,
  );
  assert.equal(
    enrollmentV2.$defs.enrollmentCompletion.properties.signature.pattern,
    canonicalBase64urlPattern(limits.signatureBytes),
  );
});

test("v2 schemas retain exact UUID, canonical encoding, and numeric boundary constraints", () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  const validateAuth = ajv.compile(authV2);
  const validateEnrollment = ajv.compile(enrollmentV2);
  const uuid = "00112233-4455-6677-8899-aabbccddeeff";
  const instanceId = "11223344-5566-7788-99aa-bbccddeeff00";
  const challenge = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
  const digest = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
  const publicKey =
    "BGsX0fLhLEJH-Lzm5WOkQPJ3A32BLeszoPShOUXYmMKW" + "T-NC4v4af5uO5-tKfA-eFivOM1drMV7Oy7ZAaDe_UfU";
  const signature =
    "VR2mUo8IYDKk4TMEHvIgxEqI-CQukXsIrftWftQMQe8" + "6tqBMXz8InfGOvrW34kveywqN3aTi4nnfqlbwcT1E1A";
  const authChallenge = {
    messageType: "proof-challenge",
    protocolVersion: limits.protocolVersion,
    instanceId,
    proofKind: "device-session",
    challenge,
    challengeId: uuid,
    deviceId: uuid,
    keyId: uuid,
    method: "POST",
    registeredRoute: "/agent/v1/authentication/session",
    issuedAt: 1,
    expiresAt: 2,
    bodyDigest: digest,
  };
  const enrollmentChallenge = {
    messageType: "interactive-claim-created",
    protocolVersion: limits.protocolVersion,
    instanceId,
    claimId: uuid,
    claimSecret: challenge,
    locatorCode: "01ABCDEF",
    verificationUri: `https://${"a".repeat(limits.verificationUriUtf8Bytes - "https://".length)}`,
    expiresAt: limits.maximumUnixSeconds,
    proofKind: "enrollment-key-possession",
    challenge,
    challengeId: uuid,
    deviceId: uuid,
    keyId: uuid,
    method: "POST",
    registeredRoute: "/agent/v1/enrollment/complete",
    issuedAt: 1,
    challengeExpiresAt: 2,
    bodyDigest: digest,
  };
  const claimInitiation = {
    messageType: "interactive-claim-initiation",
    protocolVersion: limits.protocolVersion,
    endpointUpdateVariant: "test",
    proposedDeviceName: "Mac",
    proposedPlacement: null,
    publicKey,
  };

  assert.equal(validateAuth(authChallenge), true, JSON.stringify(validateAuth.errors));
  assert.equal(
    validateAuth({
      messageType: "proof-submission",
      protocolVersion: limits.protocolVersion,
      challenge,
      challengeId: uuid,
      deviceId: uuid,
      keyId: uuid,
      signature,
      bodyDigest: digest,
    }),
    true,
    JSON.stringify(validateAuth.errors),
  );
  assert.equal(
    validateEnrollment(enrollmentChallenge),
    true,
    JSON.stringify(validateEnrollment.errors),
  );
  assert.equal(
    validateEnrollment(claimInitiation),
    true,
    JSON.stringify(validateEnrollment.errors),
  );
  assert.equal(
    validateEnrollment({ ...claimInitiation, endpointUpdateVariant: "production" }),
    true,
    JSON.stringify(validateEnrollment.errors),
  );
  for (const endpointUpdateVariant of [undefined, "development", null]) {
    const candidate = { ...claimInitiation, endpointUpdateVariant };
    if (endpointUpdateVariant === undefined) delete candidate.endpointUpdateVariant;
    assert.equal(validateEnrollment(candidate), false, JSON.stringify(candidate));
  }
  for (const value of [
    { ...authChallenge, instanceId: "00112233-4455-6677-8899-aabbccddeef" },
    { ...authChallenge, challenge: challenge.slice(1) },
    { ...authChallenge, bodyDigest: `${digest}A` },
    { ...authChallenge, expiresAt: limits.maximumUnixSeconds + 1 },
  ]) {
    assert.equal(validateAuth(value), false, JSON.stringify(value));
  }
  for (const value of [
    { ...enrollmentChallenge, claimSecret: challenge.slice(1) },
    { ...enrollmentChallenge, locatorCode: `${enrollmentChallenge.locatorCode}A` },
    { ...enrollmentChallenge, verificationUri: `${enrollmentChallenge.verificationUri}a` },
    { ...enrollmentChallenge, instanceId: "00112233-4455-6677-8899-aabbccddeef" },
  ]) {
    assert.equal(validateEnrollment(value), false, JSON.stringify(value));
  }
  assert.equal(
    validateEnrollment({
      messageType: "interactive-claim-initiation",
      protocolVersion: limits.protocolVersion,
      endpointUpdateVariant: "test",
      proposedDeviceName: "a".repeat(limits.deviceNameUtf8Bytes + 1),
      proposedPlacement: "a".repeat(limits.placementUtf8Bytes + 1),
      publicKey,
    }),
    false,
  );
  assert.equal(
    validateEnrollment({
      messageType: "enrollment-completion",
      protocolVersion: limits.protocolVersion,
      claimId: uuid,
      claimSecret: challenge,
      challengeId: uuid,
      deviceId: uuid,
      keyId: uuid,
      signature: signature.slice(1),
    }),
    false,
  );
});

test("reader capability candidate is closed and capability-gated", () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  const validate = ajv.compile({
    $schema: authV2.$schema,
    $defs: authV2.$defs,
    ...authV2.$defs.readerCapabilityCandidate,
  });
  assert.equal(
    authV2.$defs.readerCapabilityCandidate.properties.readerCapabilities.maxItems,
    limits.maximumReaderCapabilities,
  );
  for (const vector of validReaderCapabilityCandidates) {
    assert.equal(validate(vector.candidate), true, vector.id);
  }
  for (const vector of invalidReaderCapabilityCandidates) {
    if (vector.candidate !== undefined) {
      assert.equal(validate(vector.candidate), false, vector.id);
    }
  }
});
