import assert from "node:assert/strict";
import { createHash, createPublicKey, verify as verifySignature } from "node:crypto";
import { readFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";

import Ajv2020 from "ajv/dist/2020.js";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "..");
const read = (path) => JSON.parse(readFileSync(resolve(root, path), "utf8"));

const limitsPath = "schema/device-authentication-limits.v2.json";
const limits = read(limitsPath);
const reusableBounds = read("vectors/reusable-enrolment-token-limits-boundaries.v1.json");
const enrollment = read("schema/device-enrollment.v2.schema.json");
const approval = read("schema/device-enrollment-approval.v1.schema.json");
const valid = read("vectors/valid/preauthorised-enrolment-v2.json");
const invalid = read("vectors/invalid/preauthorised-enrolment-v2.json");
const projection = read("vectors/valid/preauthorised-claim-proof-projection-v1.json");

const ajv = new Ajv2020({ allErrors: true, strict: true });
const validateEnrollment = ajv.compile(enrollment);
const validateApproval = ajv.compile(approval);
const validators = {
  [enrollment.$id]: validateEnrollment,
  [approval.$id]: validateApproval,
};

const byId = new Map(valid.cases.map((entry) => [entry.id, entry]));
const fromBase64url = (value) => Buffer.from(value, "base64url");
const sha256 = (value) => createHash("sha256").update(value).digest();
const ORDER = BigInt("0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551");

/** RFC 8785 canonical bytes for the number-free subset these frames carry. */
function canonical(value) {
  if (value === null || typeof value === "boolean") return JSON.stringify(value);
  if (typeof value === "number") {
    assert.ok(Number.isInteger(value), "canonical bytes carry integers only");
    return String(value);
  }
  if (typeof value === "string") return JSON.stringify(value);
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  return `{${Object.keys(value)
    .sort()
    .map((key) => `${JSON.stringify(key)}:${canonical(value[key])}`)
    .join(",")}}`;
}

function splitFrames(hex) {
  const bytes = Buffer.from(hex, "hex");
  const frames = [];
  let offset = 0;
  while (offset < bytes.length) {
    assert.ok(offset + 2 <= bytes.length, "a frame length prefix is exactly two bytes");
    const length = bytes.readUInt16BE(offset);
    assert.ok(offset + 2 + length <= bytes.length, "a declared frame must fit the remaining bytes");
    frames.push(bytes.subarray(offset + 2, offset + 2 + length));
    offset += 2 + length;
  }
  assert.equal(offset, bytes.length, "no trailing bytes after the last frame");
  return frames;
}

function verifyP256(publicKey, message, signature) {
  const point = fromBase64url(publicKey);
  if (point.length !== 65 || point[0] !== 0x04) return false;
  const raw = fromBase64url(signature);
  if (raw.length !== 64) return false;
  const r = BigInt(`0x${raw.subarray(0, 32).toString("hex")}`);
  const s = BigInt(`0x${raw.subarray(32).toString("hex")}`);
  if (r <= 0n || r >= ORDER || s <= 0n || s >= ORDER || s > ORDER / 2n) return false;
  let key;
  try {
    key = createPublicKey({
      key: {
        kty: "EC",
        crv: "P-256",
        x: point.subarray(1, 33).toString("base64url"),
        y: point.subarray(33).toString("base64url"),
      },
      format: "jwk",
    });
  } catch {
    return false;
  }
  return verifySignature("sha256", message, { key, dsaEncoding: "ieee-p1363" }, raw);
}

function applyPatch(message, patch) {
  const copy = structuredClone(message);
  for (const step of patch) {
    let node = copy;
    for (const key of step.path.slice(0, -1)) node = node[key];
    const last = step.path.at(-1);
    if (step.remove === true) delete node[last];
    else node[last] = step.value;
  }
  return copy;
}

test("the frozen pre-authorisation limit keys come from the limits source", () => {
  for (const [name, value] of [
    ["maximumPreauthorizationMintBatch", 500],
    ["preauthorizationLifetimeSeconds", 86400],
    ["maximumPreauthorizationUses", 1],
    ["preauthorizationReservationLifetimeSeconds", 300],
  ]) {
    assert.equal(limits[name], value, name);
  }
  assert.equal(limits.credentialBytes, 32);
  assert.equal(
    enrollment.$defs.deviceName.maxLength,
    limits.deviceNameUtf8Bytes,
    "proposedDeviceName is bounded by the deviceName limit",
  );
});

test("reusable issuance vectors cover both sides of each separate ceiling", () => {
  assert.equal(reusableBounds.limitsSource, limitsPath);
  const limitPairs = {
    maximumReusableEnrollmentTokenUses: "maximumPreauthorizationUses",
    reusableEnrollmentTokenLifetimeSeconds: "preauthorizationLifetimeSeconds",
  };
  assert.deepEqual(
    [...new Set(reusableBounds.cases.map(({ key }) => key))].sort(),
    Object.keys(limitPairs).sort(),
  );
  for (const [key, oneUseKey] of Object.entries(limitPairs)) {
    const ceiling = limits[key];
    assert.ok(Number.isSafeInteger(ceiling) && ceiling > limits[oneUseKey], key);
    const cases = reusableBounds.cases.filter((entry) => entry.key === key);
    assert.deepEqual(
      cases.map(({ offset, accepted }) => [ceiling + offset, accepted]),
      [
        [ceiling, true],
        [ceiling + 1, false],
      ],
      key,
    );
  }
});

test("the trusted response-signing epoch range is separate from the Unix-seconds range", () => {
  for (const name of ["preauthorizedPrepareInitiation", "preauthorizedReconciliationRequest"]) {
    const epochs = enrollment.$defs[name].properties.trustedResponseSigningEpochs;
    assert.equal(epochs.type, "array");
    assert.equal(epochs.minItems, 1);
    assert.equal(epochs.uniqueItems, true, "the declared epoch array is duplicate-free");
    assert.deepEqual(epochs.items, {
      type: "integer",
      minimum: 1,
      maximum: limits.maximumSafeInteger,
    });
  }
  for (const name of ["preauthorizedPrepareCreated", "preauthorizedReconciliationDisposition"]) {
    assert.deepEqual(enrollment.$defs[name].properties.signingKeyEpoch, {
      type: "integer",
      minimum: 1,
      maximum: limits.maximumSafeInteger,
    });
  }
  assert.notEqual(limits.maximumSafeInteger, limits.maximumUnixSeconds);
  assert.equal(enrollment.$defs.unixSeconds.maximum, limits.maximumUnixSeconds);
});

test("the prepare response carries no repair member and never answers a reconcile request", () => {
  const created = enrollment.$defs.preauthorizedPrepareCreated;
  assert.ok(!("repair" in created.properties), "repair belongs only to the reconciliation answer");
  assert.deepEqual(created.properties.requestMode.enum, ["first", "recover"]);
  const disposition = enrollment.$defs.preauthorizedReconciliationDisposition;
  assert.deepEqual(disposition.properties.requestMode, { type: "string", const: "reconcile" });
  assert.deepEqual(disposition.properties.repair, { $ref: "#/$defs/preauthorizedRepair" });
  assert.ok(!disposition.required.includes("repair"), "repair is optional for terminal-consumed");
});

test("approval provenance is two closed branches and neither carries a secret-derived value", () => {
  assert.equal(approval.$id, "urn:brewmdm:protocol:device-enrollment-approval:v1");
  assert.equal(approval.oneOf.length, 2);
  const uuidPattern = enrollment.$defs.uuid.pattern;
  for (const branch of approval.oneOf) {
    assert.equal(branch.type, "object");
    assert.equal(branch.additionalProperties, false);
    assert.equal(branch.required.length, 3);
    assert.deepEqual(Object.keys(branch.properties).sort(), [...branch.required].sort());
    assert.deepEqual(branch.properties.protocolVersion, { const: 1 });
    for (const name of ["approvingOwnerUserId", "authorizationUseId"]) {
      if (name in branch.properties) {
        assert.deepEqual(branch.properties[name], { type: "string", pattern: uuidPattern });
      }
    }
  }
  assert.deepEqual(approval.oneOf.map((branch) => branch.properties.approvalSource.const).sort(), [
    "interactive",
    "pre-authorised",
  ]);
});

test("every accepted pre-authorised case satisfies its declared schema", () => {
  assert.equal(valid.cases.length, 25);
  const branches = new Set(valid.cases.map((entry) => entry.branch));
  for (const branch of [
    "preauthorizedClaimInitiation",
    "preauthorizedClaimCreated",
    "preauthorizedClaimRefused",
    "preauthorizedPrepareInitiation",
    "preauthorizedPrepareCreated",
    "preauthorizedReconciliationRequest",
    "preauthorizedReconciliationDisposition",
  ]) {
    assert.ok(branches.has(branch), branch);
  }
  for (const entry of valid.cases) {
    const validate = validators[entry.schema];
    assert.ok(validate, entry.schema);
    assert.equal(validate(entry.message), true, `${entry.id}: ${JSON.stringify(validate.errors)}`);
  }
});

test("the claim proof projection binds the presenter pair only when it was sent", () => {
  const always = [
    "authorizationUseId",
    "challengeId",
    "claimId",
    "deviceId",
    "endpointUpdateVariant",
    "keyId",
    "proposedDeviceName",
    "publicKey",
  ];
  const presenter = ["hardwareUuid", "serialNumber"];
  assert.equal(projection.domain, "brewmdm.pre-authorisation-proof-projection.v1");
  assert.deepEqual(
    projection.cases.map((entry) => entry.id),
    ["without-presenter", "with-presenter", "with-presenter-escaping"],
  );
  for (const entry of projection.cases) {
    const expected = entry.id === "without-presenter" ? always : [...always, ...presenter].sort();
    assert.deepEqual(Object.keys(entry.members).sort(), expected, entry.id);
    assert.equal(canonical(entry.members), entry.canonicalJson, entry.id);
    const preimage = Buffer.concat([
      Buffer.from(projection.domain, "ascii"),
      Buffer.from([0]),
      Buffer.from(entry.canonicalJson, "utf8"),
    ]);
    assert.equal(sha256(preimage).toString("base64url"), entry.bodyDigest, entry.id);
  }
  const digests = projection.cases.map((entry) => entry.bodyDigest);
  assert.equal(new Set(digests).size, digests.length);
});

test("every continuation phase and the repair link are exercised once", () => {
  const phases = new Set();
  let repairs = 0;
  for (const entry of valid.cases) {
    const continuation = entry.message.continuation;
    if (continuation !== undefined) phases.add(continuation.phase);
    if (entry.message.repair !== undefined) repairs += 1;
  }
  assert.deepEqual([...phases].sort(), [
    "approved-awaiting-completion-challenge",
    "approved-completion-challenge-live",
    "bound-active",
    "reserved-live",
  ]);
  assert.ok(repairs > 0, "the Owner repair link is carried by at least one case");
});

test("every signed case frames exactly 16 request or 19 response positions", () => {
  for (const entry of valid.cases) {
    if (entry.signed === "none") {
      assert.ok(entry.frames === undefined, `${entry.id} carries no frames`);
      continue;
    }
    const expectedCount =
      entry.signed === "request" ? valid.requestFrameCount : valid.responseFrameCount;
    assert.equal(entry.frames.length, expectedCount, entry.id);
    const frames = splitFrames(entry.signedBytesHex);
    assert.equal(frames.length, expectedCount, entry.id);
    for (const [position, frame] of frames.entries()) {
      assert.equal(
        frame.toString("base64url"),
        entry.frames[position],
        `${entry.id} frame ${position}`,
      );
    }
    assert.equal(
      sha256(Buffer.from(entry.signedBytesHex, "hex")).toString("hex"),
      entry.signedBytesSha256Hex,
      entry.id,
    );
    assert.deepEqual(
      [...frames[1]],
      [0x02],
      `${entry.id} frame 1 is the one-byte protocol version`,
    );
    assert.deepEqual(
      [...frames[2]],
      [0x01],
      `${entry.id} frame 2 is the one-byte serializer version`,
    );
  }
});

test("request frames bind the domain, method, route, mode, trust list and capability slot", () => {
  for (const entry of valid.cases.filter((candidate) => candidate.signed === "request")) {
    const frames = splitFrames(entry.signedBytesHex);
    const reconcile = entry.message.messageType === "preauthorized-reconciliation-request";
    const mode = reconcile ? "reconcile" : entry.message.prepareMode;
    assert.equal(
      frames[0].toString("utf8"),
      reconcile ? valid.requestDomains.reconcile : valid.requestDomains.prepare,
      entry.id,
    );
    assert.equal(frames[3].toString("utf8"), "POST", entry.id);
    assert.equal(
      frames[4].toString("utf8"),
      reconcile ? valid.routes.reconcile : valid.routes.prepare,
      entry.id,
    );
    assert.equal(frames[5].toString("utf8"), mode, entry.id);
    assert.equal(frames[6].toString("hex"), entry.message.instanceId.replaceAll("-", ""), entry.id);
    assert.equal(
      frames[7].toString("hex"),
      entry.message.authorizationId.replaceAll("-", ""),
      entry.id,
    );
    for (const [position, member] of [
      [8, "keyFingerprint"],
      [9, "prepareAttemptNonce"],
      [10, "requestNonce"],
    ]) {
      assert.equal(
        frames[position].length,
        limits.credentialBytes,
        `${entry.id} frame ${position}`,
      );
      assert.equal(frames[position].toString("base64url"), entry.message[member], entry.id);
    }
    assert.equal(frames[11].toString("utf8"), entry.message.endpointUpdateVariant, entry.id);
    assert.equal(frames[12].toString("utf8"), entry.message.proposedDeviceName, entry.id);
    assert.equal(frames[13].toString("base64url"), entry.message.publicKey, entry.id);
    assert.equal(
      frames[14].toString("utf8"),
      canonical(entry.message.trustedResponseSigningEpochs),
      `${entry.id} frame 14 is canonical epoch-array JSON`,
    );
    assert.equal(
      frames[15].toString("base64url"),
      mode === "first" ? entry.message.preAuthorization : "",
      `${entry.id} frame 15 is the capability slot`,
    );
  }
});

test("response frames bind the route, mode, outcome, disposition, epoch, continuation and repair", () => {
  for (const entry of valid.cases.filter((candidate) => candidate.signed === "response")) {
    const frames = splitFrames(entry.signedBytesHex);
    const reconcile = entry.message.requestMode === "reconcile";
    assert.equal(frames[0].toString("utf8"), valid.responseDomain, entry.id);
    assert.equal(
      frames[3].toString("utf8"),
      reconcile ? valid.routes.reconcile : valid.routes.prepare,
      entry.id,
    );
    assert.equal(frames[4].toString("utf8"), entry.message.requestMode, entry.id);
    assert.equal(frames[13].toString("utf8"), entry.message.messageType, entry.id);
    assert.equal(
      frames[14].toString("utf8"),
      reconcile ? "" : entry.message.prepareOutcome,
      `${entry.id} frame 14 is empty for reconciliation`,
    );
    assert.equal(frames[15].toString("utf8"), entry.message.disposition, entry.id);
    assert.equal(frames[16].length, 8, `${entry.id} frame 16 is exactly eight bytes`);
    assert.equal(Number(frames[16].readBigUInt64BE(0)), entry.message.signingKeyEpoch, entry.id);
    assert.equal(
      frames[17].toString("utf8"),
      entry.message.continuation === undefined ? "" : canonical(entry.message.continuation),
      `${entry.id} frame 17 is canonical continuation JSON or empty`,
    );
    assert.equal(
      frames[18].toString("utf8"),
      entry.message.repair === undefined ? "" : canonical(entry.message.repair),
      `${entry.id} frame 18 is canonical repair JSON or empty`,
    );
  }
});

test("every signed case carries a genuine low-S ES256 signature over its exact frames", () => {
  for (const entry of valid.cases.filter((candidate) => candidate.signed !== "none")) {
    const member = entry.signed === "request" ? "signature" : "serverSignature";
    assert.equal(entry.message[member], entry.signature, entry.id);
    assert.equal(
      verifyP256(entry.signingPublicKey, Buffer.from(entry.signedBytesHex, "hex"), entry.signature),
      true,
      entry.id,
    );
  }
  assert.equal(
    valid.keys.device.keyFingerprint,
    sha256(fromBase64url(valid.keys.device.publicKey)).toString("base64url"),
    "keyFingerprint equals SHA-256 of the decoded public key",
  );
  for (const entry of valid.cases) {
    if (entry.message.keyFingerprint === undefined) continue;
    assert.equal(
      entry.message.keyFingerprint,
      sha256(fromBase64url(entry.message.publicKey)).toString("base64url"),
      entry.id,
    );
  }
});

test("the rejection-class vocabulary is closed and every class is exercised", () => {
  const counts = new Map();
  for (const entry of invalid.cases) {
    assert.ok(invalid.rejectionClasses.includes(entry.class), `${entry.id}: ${entry.class}`);
    assert.ok(entry.layer in invalid.layers, `${entry.id}: ${entry.layer}`);
    assert.ok(entry.operation in invalid.operations, `${entry.id}: ${entry.operation}`);
    if (entry.base !== undefined) assert.ok(byId.has(entry.base), `${entry.id}: ${entry.base}`);
    counts.set(entry.class, (counts.get(entry.class) ?? 0) + 1);
  }
  for (const name of invalid.rejectionClasses) assert.ok((counts.get(name) ?? 0) > 0, name);
  assert.equal(new Set(invalid.cases.map((entry) => entry.id)).size, invalid.cases.length);
});

test("every schema-layer rejection is refused by JSON Schema alone", () => {
  let checked = 0;
  for (const entry of invalid.cases) {
    if (entry.layer !== "schema") continue;
    assert.equal(entry.operation, "reject-message", entry.id);
    const base = byId.get(entry.base);
    const validate = validators[base.schema];
    assert.equal(validate(applyPatch(base.message, entry.patch)), false, entry.id);
    checked += 1;
  }
  assert.ok(checked > 200, `${checked} schema-layer cases`);
});

test("decoder-layer and predecode-layer rejections are invisible to JSON Schema", () => {
  for (const entry of invalid.cases) {
    if (entry.layer === "decoder") {
      const base = byId.get(entry.base);
      assert.equal(
        validators[base.schema](applyPatch(base.message, entry.patch)),
        true,
        `${entry.id} must be refused below the schema, not by it`,
      );
      continue;
    }
    if (entry.layer !== "predecode") continue;
    const text = Buffer.from(entry.rawHex, "hex");
    let parsed;
    try {
      parsed = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(text));
    } catch {
      continue;
    }
    if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) continue;
    const base = byId.get(entry.base);
    assert.equal(
      validators[base.schema](parsed),
      true,
      `${entry.id} must be refused before the schema, not by it`,
    );
  }
});

test("every codec-layer rejection breaks the frames, the signature or the point", () => {
  for (const entry of invalid.cases) {
    if (entry.layer !== "codec") continue;
    if (entry.operation === "reject-signed-bytes") {
      const base = byId.get(entry.base);
      assert.notEqual(entry.signedBytesHex, base.signedBytesHex, entry.id);
      assert.equal(
        verifyP256(base.signingPublicKey, Buffer.from(entry.signedBytesHex, "hex"), base.signature),
        false,
        entry.id,
      );
      continue;
    }
    if (entry.operation === "reject-frames") {
      const base = byId.get("prepare-initiation-first");
      assert.equal(
        verifyP256(base.signingPublicKey, Buffer.from(entry.signedBytesHex, "hex"), base.signature),
        false,
        entry.id,
      );
      continue;
    }
    if (entry.operation === "reject-signature") {
      const base = byId.get(entry.base);
      assert.equal(
        verifyP256(base.signingPublicKey, Buffer.from(base.signedBytesHex, "hex"), entry.signature),
        false,
        entry.id,
      );
      continue;
    }
    assert.equal(entry.operation, "reject-public-key", entry.id);
    const base = byId.get(entry.base);
    assert.equal(
      verifyP256(entry.publicKey, Buffer.from(base.signedBytesHex, "hex"), base.signature),
      false,
      entry.id,
    );
  }
});

test("wrong frame counts never parse as a 16- or 19-frame vector", () => {
  for (const entry of invalid.cases) {
    if (entry.operation !== "reject-frames") continue;
    let frames;
    try {
      frames = splitFrames(entry.signedBytesHex);
    } catch {
      continue;
    }
    assert.ok(
      frames.length !== 16 && frames.length !== 19,
      `${entry.id} parsed as ${frames.length} well-formed frames`,
    );
  }
});
