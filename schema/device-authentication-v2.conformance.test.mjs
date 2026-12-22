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
  addPreauthorisedEnrolmentBranches(expected);
  return expected;
}

const ref = (name) => ({ $ref: `#/$defs/${name}` });
const closed = (required, properties, extra) => ({
  type: "object",
  additionalProperties: false,
  required,
  properties,
  ...extra,
});
/** The exact `if/then/else` shape every conditional pre-authorised member uses. */
const onlyWhen = (discriminator, value, member, memberSchema, present) => ({
  if: { properties: { [discriminator]: { const: value } } },
  // biome-ignore lint/suspicious/noThenProperty: `then` is a JSON Schema keyword here, not a thenable
  then: present ? { required: [member], properties: { [member]: memberSchema } } : {},
  else: { not: { required: [member], properties: { [member]: memberSchema } } },
});

/**
 * The one-use pre-authorised enrolment branches, written out independently of the schema
 * so a member, bound, branch condition or discriminator cannot drift in unobserved.
 */
function addPreauthorisedEnrolmentBranches(expected) {
  expected.title = "BrewMDM device enrollment v2 messages";
  const base64url = (bytes) => ({
    type: "string",
    pattern: `^[A-Za-z0-9_-]{${Math.ceil((bytes * 8) / 6)}}$`,
  });
  const epoch = { type: "integer", minimum: 1, maximum: limits.maximumSafeInteger };
  const epochs = { type: "array", minItems: 1, uniqueItems: true, items: epoch };
  const signature = base64url(limits.signatureBytes);
  const dispositions = ["replayable", "terminal-consumed", "revoked", "terminal-without-binding"];
  const coordinateRequired = [
    "instanceId",
    "authorizationId",
    "keyFingerprint",
    "prepareAttemptNonce",
    "requestNonce",
    "endpointUpdateVariant",
    "proposedDeviceName",
    "publicKey",
  ];
  const coordinate = {
    instanceId: ref("uuid"),
    authorizationId: ref("uuid"),
    keyFingerprint: ref("canonicalBase64url32"),
    prepareAttemptNonce: ref("canonicalBase64url32"),
    requestNonce: ref("canonicalBase64url32"),
    endpointUpdateVariant: ref("endpointUpdateVariant"),
    proposedDeviceName: ref("deviceName"),
    publicKey: ref("canonicalBase64url65"),
  };
  const useIdentity = {
    claimId: ref("uuid"),
    authorizationUseId: ref("uuid"),
    deviceId: ref("uuid"),
    keyId: ref("uuid"),
    claimSecret: ref("canonicalBase64url32"),
  };
  const useIdentityRequired = ["claimId", "authorizationUseId", "deviceId", "keyId", "claimSecret"];
  const branches = {
    preauthorizedClaimInitiation: closed(
      [
        "messageType",
        "protocolVersion",
        "endpointUpdateVariant",
        "proposedDeviceName",
        "publicKey",
        "preAuthorization",
      ],
      {
        messageType: { type: "string", const: "preauthorized-claim-initiation" },
        protocolVersion: ref("protocolVersion"),
        endpointUpdateVariant: ref("endpointUpdateVariant"),
        proposedDeviceName: ref("deviceName"),
        publicKey: ref("canonicalBase64url65"),
        preAuthorization: ref("canonicalBase64url32"),
        serialNumber: ref("presenterSerialNumber"),
        hardwareUuid: ref("uuid"),
      },
      { dependentRequired: { serialNumber: ["hardwareUuid"], hardwareUuid: ["serialNumber"] } },
    ),
    preauthorizedClaimCreated: closed(
      [
        "messageType",
        "protocolVersion",
        "instanceId",
        "claimId",
        "authorizationUseId",
        "claimSecret",
        "expiresAt",
        "proofKind",
        "challenge",
        "challengeId",
        "deviceId",
        "keyId",
        "method",
        "registeredRoute",
        "issuedAt",
        "challengeExpiresAt",
        "bodyDigest",
      ],
      {
        messageType: { type: "string", const: "preauthorized-claim-created" },
        protocolVersion: ref("protocolVersion"),
        instanceId: ref("uuid"),
        claimId: ref("uuid"),
        authorizationUseId: ref("uuid"),
        claimSecret: ref("canonicalBase64url32"),
        proofKind: { type: "string", const: "enrollment-key-possession" },
        challenge: ref("canonicalBase64url32"),
        challengeId: ref("uuid"),
        deviceId: ref("uuid"),
        keyId: ref("uuid"),
        method: { type: "string", const: "POST" },
        registeredRoute: { type: "string", const: "/agent/v1/enrollment/complete" },
        issuedAt: ref("unixSeconds"),
        challengeExpiresAt: ref("unixSeconds"),
        bodyDigest: ref("canonicalBase64url32"),
        expiresAt: ref("unixSeconds"),
      },
    ),
    preauthorizedClaimRefused: closed(["messageType", "protocolVersion", "reason"], {
      messageType: { type: "string", const: "preauthorized-claim-refused" },
      protocolVersion: ref("protocolVersion"),
      reason: { type: "string", const: "authorization-refused" },
    }),
    preauthorizedPrepareInitiation: closed(
      [
        "messageType",
        "protocolVersion",
        "serializerVersion",
        ...coordinateRequired,
        "trustedResponseSigningEpochs",
        "prepareMode",
        "signature",
      ],
      {
        messageType: { type: "string", const: "preauthorized-prepare-initiation" },
        protocolVersion: ref("protocolVersion"),
        serializerVersion: { const: 1 },
        ...coordinate,
        trustedResponseSigningEpochs: epochs,
        prepareMode: { enum: ["first", "recover"] },
        preAuthorization: ref("canonicalBase64url32"),
        signature,
      },
      {
        allOf: [
          onlyWhen("prepareMode", "first", "preAuthorization", ref("canonicalBase64url32"), true),
        ],
      },
    ),
    preauthorizedBoundActiveContinuation: closed(["phase"], {
      phase: { type: "string", const: "bound-active" },
    }),
    preauthorizedReservedLiveContinuation: closed(["phase", "claimCreated"], {
      phase: { type: "string", const: "reserved-live" },
      claimCreated: ref("preauthorizedClaimCreated"),
    }),
    preauthorizedApprovedAwaitingChallengeContinuation: closed(["phase", ...useIdentityRequired], {
      phase: { type: "string", const: "approved-awaiting-completion-challenge" },
      ...useIdentity,
    }),
    preauthorizedApprovedChallengeLiveContinuation: closed(
      ["phase", ...useIdentityRequired, "completionChallenge"],
      {
        phase: { type: "string", const: "approved-completion-challenge-live" },
        completionChallenge: ref("claimConsumptionChallenge"),
        ...useIdentity,
      },
    ),
    preauthorizedContinuation: {
      oneOf: [
        ref("preauthorizedBoundActiveContinuation"),
        ref("preauthorizedReservedLiveContinuation"),
        ref("preauthorizedApprovedAwaitingChallengeContinuation"),
        ref("preauthorizedApprovedChallengeLiveContinuation"),
      ],
    },
    preauthorizedRepair: closed(["repairLinkId", "successorAuthorizationId"], {
      repairLinkId: ref("uuid"),
      successorAuthorizationId: ref("uuid"),
    }),
    preauthorizedPrepareCreated: closed(
      [
        "messageType",
        "protocolVersion",
        "serializerVersion",
        ...coordinateRequired,
        "requestMode",
        "prepareOutcome",
        "disposition",
        "signingKeyEpoch",
        "serverSignature",
      ],
      {
        messageType: { type: "string", const: "preauthorized-prepare-created" },
        protocolVersion: ref("protocolVersion"),
        serializerVersion: { const: 1 },
        ...coordinate,
        requestMode: { enum: ["first", "recover"] },
        disposition: { enum: dispositions },
        signingKeyEpoch: epoch,
        serverSignature: signature,
        continuation: ref("preauthorizedContinuation"),
        prepareOutcome: { enum: ["binding-committed", "terminal-without-binding"] },
      },
      {
        allOf: [
          onlyWhen(
            "disposition",
            "replayable",
            "continuation",
            ref("preauthorizedContinuation"),
            true,
          ),
        ],
      },
    ),
    preauthorizedReconciliationRequest: closed(
      [
        "messageType",
        "protocolVersion",
        "serializerVersion",
        ...coordinateRequired,
        "trustedResponseSigningEpochs",
        "signature",
      ],
      {
        messageType: { type: "string", const: "preauthorized-reconciliation-request" },
        protocolVersion: ref("protocolVersion"),
        serializerVersion: { const: 1 },
        ...coordinate,
        trustedResponseSigningEpochs: epochs,
        signature,
      },
    ),
    preauthorizedReconciliationDisposition: closed(
      [
        "messageType",
        "protocolVersion",
        "serializerVersion",
        ...coordinateRequired,
        "requestMode",
        "disposition",
        "signingKeyEpoch",
        "serverSignature",
      ],
      {
        messageType: { type: "string", const: "preauthorized-reconciliation-disposition" },
        protocolVersion: ref("protocolVersion"),
        serializerVersion: { const: 1 },
        ...coordinate,
        requestMode: { type: "string", const: "reconcile" },
        disposition: { enum: dispositions },
        signingKeyEpoch: epoch,
        serverSignature: signature,
        continuation: ref("preauthorizedContinuation"),
        repair: ref("preauthorizedRepair"),
      },
      {
        allOf: [
          onlyWhen(
            "disposition",
            "replayable",
            "continuation",
            ref("preauthorizedContinuation"),
            true,
          ),
          onlyWhen("disposition", "terminal-consumed", "repair", ref("preauthorizedRepair"), false),
        ],
      },
    ),
  };
  Object.assign(expected.$defs, branches, {
    presenterSerialNumber: {
      ...expected.$defs.deviceName,
      maxLength: limits.enrollmentPresenterSerialNumberUtf8Bytes,
    },
  });
  expected.oneOf.push(
    ...[
      "preauthorizedClaimInitiation",
      "preauthorizedClaimCreated",
      "preauthorizedClaimRefused",
      "preauthorizedPrepareInitiation",
      "preauthorizedPrepareCreated",
      "preauthorizedReconciliationRequest",
      "preauthorizedReconciliationDisposition",
    ].map(ref),
  );
}

test("v2 schemas are exact v1 constraints with instance identity and raw proof challenge", () => {
  assert.deepEqual(authV2, expectedAuthV2());
  assert.deepEqual(enrollmentV2, expectedEnrollmentV2());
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
  assert.equal(
    enrollmentV2.$defs.presenterSerialNumber.maxLength,
    limits.enrollmentPresenterSerialNumberUtf8Bytes,
  );
  assert.equal(
    limits.enrollmentPresenterSerialNumberUtf8Bytes,
    read("schema/device-facts-limits.v1.json").serialNumberUtf8Bytes,
    "every serial number device facts can report fits a claim initiation",
  );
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
