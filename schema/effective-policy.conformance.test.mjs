import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

import { managedScriptPolicyRefusal } from "./managed-script-policy-validation.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const paths = {
  effectivePolicy: resolve(root, "schema/effective-policy.v2.schema.json"),
  bootstrap: resolve(root, "schema/policy-trust-bootstrap.v2.schema.json"),
  transition: resolve(root, "schema/policy-trust-transition.v2.schema.json"),
  limits: resolve(root, "schema/effective-policy-limits.v1.json"),
  valid: resolve(root, "vectors/valid/effective-policy-v2.json"),
  invalid: resolve(root, "vectors/invalid/effective-policy-v2.json"),
};

function readJson(path) {
  assert.equal(existsSync(path), true, `required policy protocol source is missing: ${path}`);
  return JSON.parse(readFileSync(path, "utf8"));
}

function publicKeyFromSec1Base64url(text) {
  const sec1 = Buffer.from(text, "base64url");
  assert.equal(sec1.length, 65);
  assert.equal(sec1[0], 4);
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

function assertTwoByteFrames(signedBytesHex, frameHexes) {
  const signedBytes = Buffer.from(signedBytesHex, "hex");
  let offset = 0;
  for (const frameHex of frameHexes) {
    const expected = Buffer.from(frameHex, "hex");
    assert.ok(offset + 2 <= signedBytes.length, "missing two-byte frame length");
    const length = signedBytes.readUInt16BE(offset);
    offset += 2;
    assert.equal(
      length,
      expected.length,
      `frame at byte ${offset - 2} has its exact two-byte length`,
    );
    assert.deepEqual(signedBytes.subarray(offset, offset + length), expected);
    offset += length;
  }
  assert.equal(offset, signedBytes.length, "signed bytes have no trailing data");
}

function assertCanonicalBase64url(text, byteLength) {
  const bytes = Buffer.from(text, "base64url");
  assert.equal(bytes.length, byteLength);
  assert.equal(bytes.toString("base64url"), text);
}

test("the complete language-neutral effective-policy source exists", () => {
  for (const path of Object.values(paths)) {
    assert.equal(existsSync(path), true, `required policy protocol source is missing: ${path}`);
  }
});

test("the three policy schemas are closed and the limits freeze portable bounds", () => {
  const effectivePolicy = readJson(paths.effectivePolicy);
  const bootstrap = readJson(paths.bootstrap);
  const transition = readJson(paths.transition);
  const limits = readJson(paths.limits);
  const ajv = new Ajv2020({ allErrors: true, strict: true });
  const validateEffectivePolicy = ajv.compile(effectivePolicy);
  const validateBootstrap = ajv.compile(bootstrap);
  const validateTransition = ajv.compile(transition);
  const valid = readJson(paths.valid);

  assert.equal(effectivePolicy.$id, "urn:brewmdm:protocol:effective-policy:v2");
  assert.equal(bootstrap.$id, "urn:brewmdm:protocol:policy-trust-bootstrap:v2");
  assert.equal(transition.$id, "urn:brewmdm:protocol:policy-trust-transition:v2");
  for (const name of [
    "outerIngressBytes",
    "canonicalPayloadBytes",
    "nestingDepth",
    "aggregateJsonNodes",
    "maximumSafeInteger",
    "uuidBytes",
    "uuidTextBytes",
    "unsignedIntegerFrameBytes",
    "payloadDigestBytes",
    "base64url32TextBytes",
    "publicKeyBytes",
    "p256PublicKeyTextBytes",
    "signatureBytes",
    "p1363SignatureTextBytes",
    "frameLengthBytes",
    "maximumSignatures",
    "packageIdentityUTF8Bytes",
    "policySectionEntries",
    "effectivePolicySignedFrames",
    "trustBootstrapSignedFrames",
    "trustTransitionRootSignedFrames",
    "trustTransitionNewKeyProofFrames",
    "canonicalOriginUtf8Bytes",
  ])
    assert.equal(typeof limits[name], "number", `missing numeric limit ${name}`);
  assert.equal(
    effectivePolicy.properties.canonicalPayloadLength.maximum,
    limits.canonicalPayloadBytes,
  );
  assert.equal(effectivePolicy.properties.signatures.maxItems, limits.maximumSignatures);
  assert.equal(effectivePolicy.$defs.safeInteger.maximum, limits.maximumSafeInteger);
  assert.equal(bootstrap.$defs.canonicalOrigin.maxLength, limits.canonicalOriginUtf8Bytes);

  assert.equal(
    validateEffectivePolicy(valid.bundle),
    true,
    JSON.stringify(validateEffectivePolicy.errors),
  );
  assert.equal(validateBootstrap(valid.bootstrap), true, JSON.stringify(validateBootstrap.errors));
  for (const entry of valid.splitOriginBootstrap.cases) {
    assert.equal(
      validateBootstrap(entry.bootstrap),
      true,
      JSON.stringify(validateBootstrap.errors),
    );
  }
  assert.equal(
    validateTransition(valid.transition),
    true,
    JSON.stringify(validateTransition.errors),
  );
  assert.equal(validateEffectivePolicy({ ...valid.bundle, extra: true }), false);
  assert.equal(validateBootstrap({ ...valid.bootstrap, extra: true }), false);
  assert.equal(validateTransition({ ...valid.transition, extra: true }), false);
  assert.equal(
    validateBootstrap({
      ...valid.bootstrap,
      canonicalOrigin: "https://control.brewmdm.example:443",
    }),
    false,
  );
  assert.equal(
    validateBootstrap({
      ...valid.bootstrap,
      canonicalOrigin: "https://control.brewmdm.example:65536",
    }),
    false,
  );
});

test("policy vectors freeze literal signed bytes and required negative coverage", () => {
  const valid = readJson(paths.valid);
  assert.equal(valid.domain, "brewmdm.effective-policy");
  assert.equal(valid.signedEnvelope.signedBytesHex.length / 2 > 0, true);
  assert.equal(valid.bootstrapSignedBytes.signedBytesHex.length / 2 > 0, true);
  assert.equal(valid.transitionSignedBytes.rootSignedBytesHex.length / 2 > 0, true);
  assert.equal(valid.transitionSignedBytes.newKeyProofBytesHex.length / 2 > 0, true);
  assert.equal(valid.signedEnvelope.signatureFrames.length, 10);
  assert.equal(valid.bootstrapSignedBytes.signatureFrames.length, 10);
  assert.equal(valid.transitionSignedBytes.rootSignatureFrames.length, 9);
  assert.equal(valid.transitionSignedBytes.newKeyProofFrames.length, 9);
  assert.deepEqual(valid.pinnedTrust, {
    instanceId: valid.instanceId,
    deviceId: valid.deviceId,
    policyKeyEpoch: 3,
    policyRootPublicKey: valid.rootPublicKey,
    policyRootFingerprint: valid.rootFingerprint,
  });
  assert.deepEqual(valid.postTransitionTrust, {
    instanceId: valid.instanceId,
    deviceId: valid.deviceId,
    policyKeyEpoch: 4,
    policyRootPublicKey: valid.nextRootPublicKey,
    policyRootFingerprint: valid.nextRootFingerprint,
  });
  assertTwoByteFrames(valid.signedEnvelope.signedBytesHex, valid.signedEnvelope.signatureFrames);
  assertTwoByteFrames(
    valid.bootstrapSignedBytes.signedBytesHex,
    valid.bootstrapSignedBytes.signatureFrames,
  );
  assertTwoByteFrames(
    valid.transitionSignedBytes.rootSignedBytesHex,
    valid.transitionSignedBytes.rootSignatureFrames,
  );
  assertTwoByteFrames(
    valid.transitionSignedBytes.newKeyProofBytesHex,
    valid.transitionSignedBytes.newKeyProofFrames,
  );
  assertCanonicalBase64url(valid.rootPublicKey, 65);
  assertCanonicalBase64url(valid.nextRootPublicKey, 65);
  assertCanonicalBase64url(valid.bootstrap.deviceKeyFingerprint, 32);
  assertCanonicalBase64url(valid.rootFingerprint, 32);
  assertCanonicalBase64url(valid.nextRootFingerprint, 32);
  assertCanonicalBase64url(valid.bundle.signatures[0].signature, 64);
  assertCanonicalBase64url(valid.bootstrap.signature, 64);
  assertCanonicalBase64url(valid.transition.rootSignature, 64);
  assertCanonicalBase64url(valid.transition.newKeyProof, 64);

  const rootPublicKey = publicKeyFromSec1Base64url(valid.rootPublicKey);
  const nextPublicKey = publicKeyFromSec1Base64url(valid.nextRootPublicKey);
  const verifies = (publicKey, bytes, signature) =>
    verify(
      "sha256",
      Buffer.from(bytes, "hex"),
      { key: publicKey, dsaEncoding: "ieee-p1363" },
      Buffer.from(signature, "base64url"),
    );
  assert.equal(
    verifies(
      rootPublicKey,
      valid.signedEnvelope.signedBytesHex,
      valid.bundle.signatures[0].signature,
    ),
    true,
  );
  assert.equal(
    verifies(rootPublicKey, valid.bootstrapSignedBytes.signedBytesHex, valid.bootstrap.signature),
    true,
  );
  assert.equal(
    verifies(
      rootPublicKey,
      valid.transitionSignedBytes.rootSignedBytesHex,
      valid.transition.rootSignature,
    ),
    true,
  );
  assert.equal(
    verifies(
      nextPublicKey,
      valid.transitionSignedBytes.newKeyProofBytesHex,
      valid.transition.newKeyProof,
    ),
    true,
  );

  const invalid = readJson(paths.invalid);
  const ids = new Set(invalid.cases.map(({ id }) => id));
  for (const id of [
    "open-open-default",
    "allowlist-empty-deny-all",
    "required-prohibited-overlap",
    "formula-cask-separation",
    "local-path-denied",
    "dependency-handoff",
    "identity-order",
    "identity-duplicate",
    "required-denied-by-admission",
    "wrong-instance",
    "wrong-device",
    "baseline-revision-substitution",
    "effective-revision-substitution",
    "signing-key-epoch-substitution",
    "issued-at-substitution",
    "payload-hash-substitution",
    "payload-length-substitution",
    "payload-substitution",
    "signature-substitution",
    "padded-base64url",
    "der-signature",
    "high-s-signature",
    "compressed-sec1-key",
    "off-curve-sec1-key",
    "truncated-frame",
    "trailing-frame-byte",
    "duplicate-signature-epoch",
    "unsorted-signatures",
    "missing-current-signer",
    "raw-duplicate-key",
    "raw-bom",
    "raw-invalid-utf8",
    "raw-unpaired-surrogate",
    "raw-depth-over-limit",
    "raw-nodes-over-limit",
    "raw-over-ingress-limit",
    "bootstrap-context-substitution",
    "bootstrap-explicit-default-port",
    "bootstrap-root-fingerprint-substitution",
    "transition-current-key-substitution",
    "transition-next-key-substitution",
    "transition-next-fingerprint-substitution",
    "transition-successor-equals-current-root",
    "transition-epoch-substitution",
    "transition-proof-failure",
    "lower-epoch",
    "lower-revision",
    "lower-baseline-only",
    "lower-effective-only",
    "same-revision-equivocation",
    "exact-retry",
    "pinned-root-fingerprint-mismatch",
    "post-transition-old-root-only",
    "absent-local-trust",
    "corrupt-local-trust",
  ]) {
    assert.equal(ids.has(id), true, `missing policy invalid vector ${id}`);
  }
});

// New-family registration only. Raw preflight, ordering, capability and full
// envelope budget negatives execute through the Go public ingress tests; JSON
// Schema does not claim to implement those semantic/cryptographic checks.
test("v4 policy shared fixtures validate schemas and genuine literal preimages", () => {
  const valid = readJson(resolve(root, "vectors/valid/effective-policy-v4.json"));
  const invalid = readJson(resolve(root, "vectors/invalid/effective-policy-v4.json"));
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  const validate = ajv.compile(readJson(resolve(root, "schema/effective-policy.v4.schema.json")));
  const key = publicKeyFromSec1Base64url(valid.publicKey);
  for (const vector of valid.cases) {
    assert.equal(validate(vector.bundle), true, `${vector.id}: ${JSON.stringify(validate.errors)}`);
    assert.deepEqual(JSON.parse(vector.rawJson), vector.bundle);
    assert.equal(
      Buffer.from(vector.canonicalPayload, "utf8").toString("hex"),
      vector.canonicalPayloadHex,
    );
    assert.deepEqual(JSON.parse(vector.canonicalPayload), vector.bundle.payload);
    assert.equal(Buffer.byteLength(vector.canonicalPayload), vector.bundle.canonicalPayloadLength);
    assert.equal(
      createHash("sha256").update(vector.canonicalPayload).digest("base64url"),
      vector.bundle.canonicalPayloadSha256,
    );
    assertTwoByteFrames(vector.signedBytesHex, vector.signatureFrames);
    assert.equal(vector.signatureFrames[1], "04");
    assert.equal(
      verify(
        "sha256",
        Buffer.from(vector.signedBytesHex, "hex"),
        { key, dsaEncoding: "ieee-p1363" },
        Buffer.from(vector.signature, "base64url"),
      ),
      true,
      vector.id,
    );
  }
  // Cases without a schemaValid member (raw bytes, recipes, envelope and
  // signature cases) are refused outside the schema and are not checked here.
  const schemaChecked = invalid.cases.filter((v) => typeof v.schemaValid === "boolean");
  assert.equal(schemaChecked.length, 34);
  assert.equal(schemaChecked.filter((v) => v.schemaValid).length, 7);
  for (const vector of schemaChecked) {
    assert.equal(validate(JSON.parse(vector.rawJson)), vector.schemaValid, vector.id);
    assert.equal(vector.schemaValid, vector.expectedFailure !== "schema", vector.id);
  }
});

function managedScriptSchemas() {
  const read = (file) => readJson(resolve(root, file));
  const v4 = read("schema/effective-policy.v4.schema.json");
  const limits = read("schema/managed-script-limits.v1.json");
  const ajv = new Ajv2020({ strict: true, allErrors: true })
    .addFormat("uuid", new RegExp(v4.$defs.uuid.pattern, "u"))
    .addFormat("date-time", (value) => Number.isFinite(Date.parse(value)))
    .addSchema(v4)
    .addSchema(limits)
    .addSchema(read("schema/custom-attributes.v1.schema.json"))
    .addSchema(read("schema/managed-script.v1.schema.json"));
  const validatePolicy = ajv.compile(read("schema/effective-policy.v5.schema.json"));
  const validateResult = ajv.compile(read("schema/managed-script-result.v1.schema.json"));
  return { read, v4, limits: limits.$defs, ajv, validatePolicy, validateResult };
}

test("v5 policy binds managed script authority to the existing policy signature", () => {
  const { read, v4, ajv, validatePolicy: validate } = managedScriptSchemas();
  const { bundle, publicKey, canonicalPayload, signatureFrames, signedBytesHex } = read(
    "vectors/valid/effective-policy-v5.json",
  );
  assert.equal(validate(bundle), true, JSON.stringify(validate.errors));
  assert.equal(ajv.getSchema(v4.$id)(bundle), false);
  const legacyRevision = structuredClone(bundle);
  legacyRevision.schemaId = v4.$id;
  legacyRevision.protocolVersion = 4;
  legacyRevision.payload.schemaRevision = "brewmdm.effective-policy/v4";
  assert.equal(ajv.getSchema(v4.$id)(legacyRevision), false, "v4 cannot take the new member");

  const canonical = (payload) => JSON.stringify(payload, [...new Set(collectKeys(payload))].sort());
  function collectKeys(value) {
    if (Array.isArray(value)) return value.flatMap(collectKeys);
    if (value === null || typeof value !== "object") return [];
    return Object.entries(value).flatMap(([key, child]) => [key, ...collectKeys(child)]);
  }
  const uint = (value) => BigInt(value).toString(16).padStart(16, "0");
  const frames = (payload) => [
    Buffer.from("brewmdm.effective-policy").toString("hex"),
    bundle.protocolVersion.toString(16).padStart(2, "0"),
    bundle.instanceId.replaceAll("-", ""),
    bundle.deviceId.replaceAll("-", ""),
    ...[
      bundle.baselineRevision,
      bundle.effectiveRevision,
      bundle.signingKeyEpoch,
      bundle.issuedAt,
    ].map(uint),
    createHash("sha256").update(payload).digest("hex"),
    uint(Buffer.byteLength(payload)),
  ];
  assert.equal(canonical(bundle.payload), canonicalPayload);
  assert.equal(Buffer.byteLength(canonicalPayload), bundle.canonicalPayloadLength);
  assert.equal(
    createHash("sha256").update(canonicalPayload).digest("base64url"),
    bundle.canonicalPayloadSha256,
  );
  assert.deepEqual(frames(canonicalPayload), signatureFrames);
  assertTwoByteFrames(signedBytesHex, signatureFrames);
  const verifies = (message) =>
    verify(
      "sha256",
      message,
      { key: publicKeyFromSec1Base64url(publicKey), dsaEncoding: "ieee-p1363" },
      Buffer.from(bundle.signatures[0].signature, "base64url"),
    );
  assert.equal(verifies(Buffer.from(signedBytesHex, "hex")), true);
  const modified = structuredClone(bundle.payload);
  modified.managedScripts[0].scriptRevision += 1;
  const tampered = Buffer.concat(
    frames(canonical(modified)).map((frame) => {
      const bytes = Buffer.from(frame, "hex");
      return Buffer.concat([Buffer.from([0, bytes.length]), bytes]);
    }),
  );
  assert.equal(verifies(tampered), false, "a new script revision cannot reuse the signature");
});

test("v5 managed script authority refuses schema-valid substitutions", () => {
  const { read, validatePolicy, limits } = managedScriptSchemas();
  const { bundle, publicKey, canonicalPayload } = read("vectors/valid/effective-policy-v5.json");
  const envelope = read("schema/effective-policy-limits.v1.json");
  const trust = {
    instanceId: bundle.instanceId,
    deviceId: bundle.deviceId,
    signingKeyEpoch: bundle.signingKeyEpoch,
    publicKey: publicKeyFromSec1Base64url(publicKey),
    capabilities: ["managed-scripts-reader/v1"],
  };
  const check = (candidate, pinned = trust, bounds = envelope) =>
    managedScriptPolicyRefusal(candidate, pinned, {
      validateShape: validatePolicy,
      script: limits,
      envelope: bounds,
    });
  assert.equal(check(bundle), null, "the original signed authority verifies");
  assert.equal(
    check(bundle, { ...trust, deviceId: bundle.instanceId }),
    "pinned-context",
    "a valid signature for the wrong pinned device grants no authority",
  );
  assert.equal(check(bundle, { ...trust, instanceId: bundle.deviceId }), "pinned-context");
  assert.equal(
    check(bundle, { ...trust, signingKeyEpoch: trust.signingKeyEpoch + 1 }),
    "pinned-context",
  );
  const otherPublicKey = read("vectors/valid/effective-policy-v2.json").rootPublicKey;
  assert.equal(
    check(bundle, { ...trust, publicKey: publicKeyFromSec1Base64url(otherPublicKey) }),
    "signature",
    "the policy must verify with the pinned key, not a key supplied alongside the policy",
  );

  const unsupported = structuredClone(bundle);
  delete unsupported.payload.managedScripts;
  assert.equal(check(unsupported, { ...trust, capabilities: [] }), "reader-capability");
  const [signer] = bundle.signatures;
  const earlierSigner = { ...signer, epoch: signer.epoch - 1 };
  for (const signatures of [[earlierSigner], [signer, signer], [signer, earlierSigner]]) {
    assert.equal(check({ ...bundle, signatures }), "signer-epoch");
  }
  const zeroSignature = {
    ...signer,
    signature: Buffer.alloc(envelope.signatureBytes).toString("base64url"),
  };
  assert.equal(check({ ...bundle, signatures: [zeroSignature] }), "signature-encoding");

  const candidate = structuredClone(bundle);
  const [admin, attribute] = candidate.payload.managedScripts;
  candidate.payload.managedScripts = [attribute, admin];
  assert.equal(check(candidate), "script-order", "list order is not repaired");
  candidate.payload.managedScripts = [admin, { ...attribute, scriptId: admin.scriptId }];
  assert.equal(check(candidate), "script-order", "duplicate script identity");
  candidate.payload.managedScripts = [admin, attribute];

  const originalBody = admin.body;
  admin.body = "# Inert fixture: amended";
  assert.equal(check(candidate), "payload-binding", "tampered body with the original envelope");
  const edited = canonicalPayload.replace(originalBody, admin.body);
  candidate.canonicalPayloadLength = Buffer.byteLength(edited, "utf8");
  candidate.canonicalPayloadSha256 = createHash("sha256").update(edited).digest("base64url");
  assert.equal(check(candidate), "signature", "a rehashed body still needs a valid signature");

  for (const entry of candidate.payload.managedScripts) {
    const original = entry.body;
    const maximum = limits[`${entry.purpose}Body`].maxLength;
    const glyph = "é";
    const width = Buffer.byteLength(glyph, "utf8");
    entry.body = glyph.repeat(Math.floor(maximum / width)) + "x".repeat(maximum % width);
    assert.equal(check(candidate), "payload-binding", "the exact byte limit passes the body check");
    entry.body += "x";
    assert.equal(
      check(candidate),
      "script-body-bytes",
      `${entry.purpose}: schema-valid UTF-8 excess`,
    );
    entry.body = original;
  }
  assert.equal(
    check(bundle, trust, { ...envelope, canonicalPayloadBytes: bundle.canonicalPayloadLength }),
    null,
  );
  assert.equal(
    check(bundle, trust, { ...envelope, canonicalPayloadBytes: bundle.canonicalPayloadLength - 1 }),
    "payload-budget",
  );

  // Closed schema must refuse privilege selection even before signature verification.
  for (const request of [{ executionContext: "root" }, { uid: 0 }, { runAs: "root" }]) {
    const denied = structuredClone(bundle);
    Object.assign(denied.payload.managedScripts[0], request);
    assert.equal(check(denied), "schema", JSON.stringify(request));
  }
});

test("managed script schema vectors refuse privilege selection and keep result values inert", () => {
  const { read, validatePolicy, validateResult } = managedScriptSchemas();
  const { bundle } = read("vectors/valid/effective-policy-v5.json");
  const results = read("vectors/valid/managed-script-result-v1.json");
  const invalid = read("vectors/invalid/managed-script-v1.json");
  assert.equal(validatePolicy(bundle), true, JSON.stringify(validatePolicy.errors));
  for (const result of Object.values(results)) {
    assert.equal(validateResult(result), true, JSON.stringify(validateResult.errors));
    assert.equal(result.instanceId, bundle.instanceId);
    assert.equal(result.deviceId, bundle.deviceId);
    assert.equal(result.effectiveRevision, bundle.effectiveRevision);
    const authority = bundle.payload.managedScripts.find(
      (script) => script.scriptId === result.scriptId,
    );
    assert.equal(result.scriptRevision, authority.scriptRevision);
    assert.equal(result.purpose, authority.purpose);
  }
  const attributeAuthority = bundle.payload.managedScripts.find(
    (script) => script.purpose === "attribute",
  );
  assert.deepEqual(results.attribute.attribute, { ...attributeAuthority.attribute, value: false });

  function mutate(base, vector) {
    const record = structuredClone(base);
    const target = vector.path.slice(0, -1).reduce((object, key) => object[key], record);
    const key = vector.path.at(-1);
    if (Object.hasOwn(vector, "value")) target[key] = vector.value;
    else delete target[key];
    return record;
  }
  for (const vector of invalid.policy) {
    assert.equal(validatePolicy(mutate(bundle, vector)), false, vector.id);
  }
  for (const vector of invalid.result) {
    assert.equal(validateResult(mutate(results[vector.fixture], vector)), false, vector.id);
  }
});

test("managed script schemas enforce the manifest profiles on both sides", () => {
  const { read, limits, validatePolicy, validateResult } = managedScriptSchemas();
  const { bundle } = read("vectors/valid/effective-policy-v5.json");
  const results = read("vectors/valid/managed-script-result-v1.json");
  for (const [index, script] of bundle.payload.managedScripts.entries()) {
    const { purpose } = script;
    const policy = structuredClone(bundle);
    const entry = policy.payload.managedScripts[index];
    const probes = [
      [entry, "body", limits[`${purpose}Body`].maxLength, (n) => "x".repeat(n), 1],
      [
        entry.runLimits,
        "timeoutMilliseconds",
        limits[`${purpose}TimeoutMilliseconds`].maximum,
        (n) => n,
        1,
      ],
      [
        entry.runLimits,
        "outputBytesPerStream",
        limits[`${purpose}OutputBytesPerStream`].maximum,
        (n) => n,
        1,
      ],
      [
        entry.schedule,
        "intervalSeconds",
        limits[`${purpose}IntervalSeconds`].minimum,
        (n) => n,
        -1,
      ],
    ];
    entry.schedule.kind = "recurring";
    entry.schedule.intervalSeconds = limits[`${purpose}IntervalSeconds`].minimum;
    for (const [target, field, edge, make, out] of probes) {
      const original = target[field];
      target[field] = make(edge);
      assert.equal(
        validatePolicy(policy),
        true,
        `${purpose} ${field}: ${JSON.stringify(validatePolicy.errors)}`,
      );
      target[field] = make(edge + out);
      assert.equal(validatePolicy(policy), false, `${purpose} ${field} beyond manifest`);
      target[field] = original;
    }
    const entries = Array.from({ length: limits[`${purpose}Count`].maxContains + 1 }, (_, i) => ({
      ...script,
      scriptId: `10000000-0000-4000-8000-${String(i).padStart(12, "0")}`,
    }));
    policy.payload.managedScripts = entries.slice(1);
    assert.equal(
      validatePolicy(policy),
      true,
      `${purpose}: ${JSON.stringify(validatePolicy.errors)}`,
    );
    policy.payload.managedScripts = entries;
    assert.equal(validatePolicy(policy), false, `${purpose} count beyond manifest`);

    const result = results[purpose];
    const outputLimit = limits[`${purpose}OutputText`].maxLength;
    assert.equal(outputLimit, limits[`${purpose}OutputBytesPerStream`].maximum);
    for (const channel of ["stdout", "stderr"]) {
      const stream = result[channel];
      const original = stream.maskedText;
      stream.maskedText = "x".repeat(outputLimit);
      assert.equal(
        validateResult(result),
        true,
        `${purpose} ${channel} at manifest limit: ${JSON.stringify(validateResult.errors)}`,
      );
      stream.maskedText += "x";
      assert.equal(validateResult(result), false, `${purpose} ${channel} output beyond manifest`);
      stream.maskedText = original;
    }
    result.durationMilliseconds = limits.durationMilliseconds.maximum;
    assert.equal(validateResult(result), true, JSON.stringify(validateResult.errors));
    result.durationMilliseconds += 1;
    assert.equal(validateResult(result), false, "duration beyond manifest");
  }
});

test("tagged candidate shared fixtures retain genuine authentication-v2 preimages", () => {
  const valid = readJson(resolve(root, "vectors/valid/reader-capability-candidate-v2.json"));
  const invalid = readJson(resolve(root, "vectors/invalid/reader-capability-candidate-v2.json"));
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  const auth = readJson(resolve(root, "schema/device-authentication.v2.schema.json"));
  ajv.addSchema(auth);
  const validate = ajv.compile(
    readJson(resolve(root, "schema/reader-capability-candidate.v2.schema.json")),
  );
  const legacy = ajv.compile({ $ref: `${auth.$id}#/$defs/readerCapabilityCandidate` });
  const key = publicKeyFromSec1Base64url(valid.publicKey);
  for (const vector of valid.cases) {
    assert.equal(
      validate(vector.candidate),
      true,
      `${vector.id}: ${JSON.stringify(validate.errors)}`,
    );
    assert.equal(legacy(vector.candidate), false, vector.id);
    assert.deepEqual(JSON.parse(vector.rawJson), vector.candidate);
    assert.equal(
      createHash("sha256").update(vector.rawJson, "utf8").digest("base64url"),
      vector.bodyDigest,
    );
    assert.equal(vector.envelope.bodyDigest, vector.bodyDigest);
    assert.equal(
      createHash("sha256").update(Buffer.from(vector.setPreimageHex, "hex")).digest("hex"),
      vector.setDigest,
    );
    assertTwoByteFrames(vector.signedBytesHex, vector.signatureFrames);
    assert.equal(vector.signatureFrames[1], "02");
    assert.equal(
      verify(
        "sha256",
        Buffer.from(vector.signedBytesHex, "hex"),
        { key, dsaEncoding: "ieee-p1363" },
        Buffer.from(vector.signature, "base64url"),
      ),
      true,
      vector.id,
    );
  }
  for (const vector of invalid.cases.filter((v) => v.expectedFailure === "schema")) {
    assert.equal(validate(JSON.parse(vector.rawJson)), false, vector.id);
  }
});
