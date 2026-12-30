import assert from "node:assert/strict";
import {
  createHash,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign,
  verify,
} from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";

import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const configurationSchema = read("endpoint-log-stream-configuration.v1.schema.json");
const batchSchema = read("endpoint-log-batch.v1.schema.json");
const limits = read("endpoint-log-stream-limits.v1.json");
const enabledConfiguration = read("../vectors/valid/endpoint-log-stream-configuration-v1.json");
const disabledConfiguration = read(
  "../vectors/valid/endpoint-log-stream-configuration-disabled-v1.json",
);
const batchFixture = read("../vectors/valid/endpoint-log-batch-v1.json");
const batch = batchFixture.batch;
const acceptedReceipt = read("../vectors/valid/endpoint-log-batch-receipt-v1.json");
const refusedReceipt = read("../vectors/valid/endpoint-log-batch-refused-receipt-v1.json");
const invalidConfiguration = read("../vectors/invalid/endpoint-log-stream-configuration-v1.json");
const invalidBatch = read("../vectors/invalid/endpoint-log-batch-v1.json");
const readInvalidReference = (path) =>
  JSON.parse(readFileSync(new URL(path, new URL("../vectors/invalid/", import.meta.url)), "utf8"));

const validateConfiguration = new Ajv2020({ allErrors: true, strict: true }).compile(
  configurationSchema,
);
const validateBatch = new Ajv2020({ allErrors: true, strict: true }).compile(batchSchema);

function strictConfiguration(value, now) {
  return (
    value.expiresAt > value.issuedAt &&
    value.expiresAt - value.issuedAt <= limits.configurationMaximumLifetimeSeconds &&
    now < value.expiresAt
  );
}

function records(value) {
  return value.resourceLogs[0].scopeLogs[0].logRecords;
}

function uuidBytes(value) {
  return Buffer.from(value.replaceAll("-", ""), "hex");
}

function unsignedInteger(value) {
  const bytes = Buffer.alloc(limits.unsignedIntegerFrameBytes);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}

function framed(values) {
  return Buffer.concat(
    values.map((value) => {
      assert.equal(value.length <= 2 ** (limits.frameLengthBytes * 8) - 1, true);
      const length = Buffer.alloc(limits.frameLengthBytes);
      length.writeUInt16BE(value.length);
      return Buffer.concat([length, value]);
    }),
  );
}

function signedBytes(value) {
  return framed([
    Buffer.from(value.schemaId, "utf8"),
    uuidBytes(value.batchId),
    unsignedInteger(value.firstSequence),
    unsignedInteger(value.lastSequence),
    unsignedInteger(value.recordCount),
    Buffer.from(value.lossLedgerSha256, "base64url"),
    Buffer.from(value.uncompressedPayloadSha256, "base64url"),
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

function fixturePublicKey(text) {
  const sec1 = Buffer.from(text, "base64url");
  assert.equal(sec1.length, limits.p256PublicKeyBytes);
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

function strictBatch(value, publicKey) {
  const first = BigInt(value.firstSequence);
  const last = BigInt(value.lastSequence);
  const count = BigInt(value.recordCount);
  if (
    last < first ||
    count === 0n ||
    count !== last - first + 1n ||
    count !== BigInt(records(value).length)
  ) {
    return false;
  }
  if (
    !value.lossIntervals.every(
      ({ firstSequence, lastSequence }) => BigInt(firstSequence) <= BigInt(lastSequence),
    )
  ) {
    return false;
  }
  const uncompressedPayload = Buffer.from(JSON.stringify(value.resourceLogs), "utf8");
  const lossLedger = Buffer.from(JSON.stringify(value.lossIntervals), "utf8");
  if (
    createHash("sha256").update(uncompressedPayload).digest("base64url") !==
      value.uncompressedPayloadSha256 ||
    createHash("sha256").update(lossLedger).digest("base64url") !== value.lossLedgerSha256
  ) {
    return false;
  }
  return verify(
    "sha256",
    signedBytes(value),
    { key: publicKey, dsaEncoding: "ieee-p1363" },
    Buffer.from(value.signature.value, "base64url"),
  );
}

function strictReceipt(value, receipt, priorAcceptedBatch, publicKey) {
  if (!strictBatch(value, publicKey)) return false;
  if (
    receipt.batchId !== value.batchId ||
    receipt.firstSequence !== value.firstSequence ||
    receipt.lastSequence !== value.lastSequence
  ) {
    return false;
  }
  return priorAcceptedBatch === undefined || receipt.disposition === "replayed";
}

function mutate(value, mutations) {
  const copy = structuredClone(value);
  for (const { path, value: replacement } of mutations) {
    const fields = path.split(".");
    const last = fields.pop();
    let target = copy;
    for (const field of fields) target = target[field];
    target[last] = replacement;
  }
  return copy;
}

test("endpoint log stream configuration v1 is closed and absolute-expiry bounded", () => {
  for (const value of [enabledConfiguration, disabledConfiguration]) {
    assert.equal(validateConfiguration(value), true, JSON.stringify(validateConfiguration.errors));
    assert.equal(strictConfiguration(value, value.issuedAt), true);
  }

  assert.equal(invalidConfiguration.cases.length, 3);
  for (const item of invalidConfiguration.cases) {
    if (item.classification === "schema") {
      assert.equal(validateConfiguration(item.value), false, item.name);
      continue;
    }
    assert.equal(validateConfiguration(item.value), true, item.name);
    assert.equal(strictConfiguration(item.value, item.now), false, item.name);
  }
  assert.equal(
    strictConfiguration(
      {
        ...enabledConfiguration,
        expiresAt: enabledConfiguration.issuedAt + limits.configurationMaximumLifetimeSeconds + 1,
      },
      enabledConfiguration.issuedAt,
    ),
    false,
  );
});

test("endpoint log batches are closed OTLP JSON with a whole-batch receipt boundary", () => {
  for (const value of [batch, acceptedReceipt, refusedReceipt]) {
    assert.equal(validateBatch(value), true, JSON.stringify(validateBatch.errors));
  }
  const publicKey = fixturePublicKey(batchFixture.fixtureOnly.publicKey);
  const signedEnvelope = batchFixture.signedEnvelope;
  const signatureBytes = Buffer.from(batch.signature.value, "base64url");
  assert.equal(signatureBytes.length, limits.p1363SignatureBytes);
  assert.equal(signatureBytes.toString("base64url"), batch.signature.value);
  assert.equal(batch.signature.domain, signedEnvelope.domain);
  assert.equal(signedEnvelope.signatureFrames.length, limits.signedEnvelopeFrames);
  assert.equal(
    createHash("sha256").update(signedEnvelope.uncompressedPayloadUtf8, "utf8").digest("base64url"),
    batch.uncompressedPayloadSha256,
  );
  assert.equal(
    createHash("sha256").update(signedEnvelope.lossLedgerUtf8, "utf8").digest("base64url"),
    batch.lossLedgerSha256,
  );
  assert.equal(signedEnvelope.uncompressedPayloadUtf8, JSON.stringify(batch.resourceLogs));
  assert.equal(signedEnvelope.lossLedgerUtf8, JSON.stringify(batch.lossIntervals));
  assert.equal(signedBytes(batch).toString("hex"), signedEnvelope.signedBytesHex);
  assert.equal(
    createHash("sha256").update(signedBytes(batch)).digest("base64url"),
    signedEnvelope.signedBytesSha256,
  );
  assertFrames(signedEnvelope.signedBytesHex, signedEnvelope.signatureFrames);
  assert.equal(strictBatch(batch, publicKey), true);
  assert.equal(strictReceipt(batch, acceptedReceipt, undefined, publicKey), true);
  assert.equal(strictReceipt(batch, refusedReceipt, undefined, publicKey), true);

  assert.equal(invalidBatch.cases.length, 13);
  for (const item of invalidBatch.cases) {
    if (item.classification === "schema") {
      assert.equal(validateBatch(item.value), false, item.name);
      continue;
    }
    if (item.classification === "strictDecoderCryptographic") {
      const fixture = readInvalidReference(item.batch);
      const value = mutate(fixture.batch, item.mutations);
      assert.equal(validateBatch(value), true, item.name);
      assert.equal(strictBatch(value, publicKey), false, item.name);
      continue;
    }
    if (item.value !== undefined) {
      assert.equal(validateBatch(item.value), true, item.name);
      assert.equal(strictBatch(item.value, publicKey), false, item.name);
      continue;
    }
    const vectorBatch = readInvalidReference(item.batch).batch;
    assert.equal(validateBatch(vectorBatch), true, item.name);
    assert.equal(validateBatch(item.receipt), true, item.name);
    const priorAcceptedBatch =
      item.priorAcceptedBatch === undefined
        ? undefined
        : readInvalidReference(item.priorAcceptedBatch).batch;
    assert.equal(
      strictReceipt(vectorBatch, item.receipt, priorAcceptedBatch, publicKey),
      false,
      item.name,
    );
  }
});

test("resolve response causes require the exact diagnostic record tuple", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const attribute = (key, stringValue) => ({ key: `brewmdm.${key}`, value: { stringValue } });
  const resolveAttributes = (cause) => [
    attribute("component", "daemon"),
    attribute("event", "endpoint-update-poll-failed"),
    attribute("stage", "resolve"),
    attribute("cause", cause),
  ];
  const check = (name, attributes, expected, additionalFields = {}) => {
    const value = { ...structuredClone(batch), ...additionalFields, batchId: randomUUID() };
    // Keep the existing unrelated INFO record in each batch.
    records(value)[1].attributes = attributes;
    value.uncompressedPayloadSha256 = createHash("sha256")
      .update(JSON.stringify(value.resourceLogs))
      .digest("base64url");
    value.signature.value = sign("sha256", signedBytes(value), {
      key: privateKey,
      dsaEncoding: "ieee-p1363",
    }).toString("base64url");
    assert.equal(
      strictBatch(value, publicKey),
      true,
      `${name}: invalid fixture signature or digest`,
    );
    assert.equal(validateBatch(value), expected, name);
  };

  check("legacy invalid-response", resolveAttributes("invalid-response"), true);
  check(
    "unrelated dependency-edge cause",
    [
      attribute("component", "daemon"),
      attribute("event", "dependency-edges-publication-failed"),
      attribute("cause", "invalid-report"),
    ],
    true,
  );
  check("unknown resolve cause", resolveAttributes("resolve-unregistered"), false);

  for (const cause of [
    "resolve-content-type",
    "resolve-content-encoding",
    "resolve-cache-control",
    "resolve-wire-contract",
  ]) {
    const attributes = resolveAttributes(cause);
    check(cause, attributes, true);
    check(
      `${cause}: unrelated ERROR event`,
      attributes.with(1, attribute("event", "dependency-edges-publication-failed")),
      false,
    );
  }

  const attributes = resolveAttributes("resolve-content-type");
  check("wrong stage", attributes.with(2, attribute("stage", "staging")), false);
  check("missing stage", attributes.toSpliced(2, 1), false);
  check("wrong component", attributes.with(0, attribute("component", "containment")), false);
  check("extra detail", [...attributes, attribute("disposition", "failed")], false);
  // The server owns the class. An in-band claim is invalid, irrespective of the server config.
  check("endpoint-supplied audit class", attributes, false, { retentionClass: "audit" });
});

test("local command outcomes require the exact terminal record tuple", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const attribute = (key, stringValue) => ({ key: `brewmdm.${key}`, value: { stringValue } });
  const command = (kind) => attribute("local-command", kind);
  const terminal = (kind, disposition) => [
    attribute("component", "containment"),
    attribute("event", "containment-terminal"),
    attribute("disposition", disposition),
    command(kind),
  ];
  const update = terminal("update", "executed-contained");
  const denied = terminal("install", "denied").toSpliced(2, 0, attribute("stage", "admission"));
  const check = (name, attributes, expected, severityNumber = 9, severityText = "INFO") => {
    const value = structuredClone(batch);
    records(value)[1] = { ...records(value)[1], severityNumber, severityText, attributes };
    value.uncompressedPayloadSha256 = createHash("sha256")
      .update(JSON.stringify(value.resourceLogs))
      .digest("base64url");
    value.signature.value = sign("sha256", signedBytes(value), {
      key: privateKey,
      dsaEncoding: "ieee-p1363",
    }).toString("base64url");
    assert.equal(
      strictBatch(value, publicKey),
      true,
      `${name}: invalid fixture signature or digest`,
    );
    assert.equal(validateBatch(value), expected, name);
  };

  check("signed local update outcome must be admitted", update, true);
  check("empty upgrade-all", terminal("upgrade-all", "completed"), true);
  check("fleet denial at admission", denied, true);
  check("target upgrade denied", terminal("upgrade", "target-denied"), true);
  check("uninstall execution failed", terminal("uninstall", "execution-failed-contained"), true);
  check("scheduled terminal without a command", update.slice(0, -1), true);
  check("fleet denial without a command", denied.slice(0, -1), true);

  check("unknown command", update.with(3, command("other")), false);
  check("unrelated event", update.with(1, attribute("event", "containment-started")), false);
  check("wrong component", update.with(0, attribute("component", "daemon")), false);
  check("wrong severity", update, false, 17, "ERROR");
  check("missing disposition", update.toSpliced(2, 1), false);
  check(
    "non-local disposition",
    update.with(2, attribute("disposition", "state-unavailable")),
    false,
  );
  check("completed outside upgrade-all", terminal("update", "completed"), false);
  check("fleet denial without the admission stage", denied.toSpliced(2, 1), false);
  check("fleet denial at the wrong stage", denied.with(2, attribute("stage", "resolve")), false);
  check("stage on a non-denial", update.toSpliced(2, 0, attribute("stage", "admission")), false);
  check("duplicate command", [...update, command("update")], false);
  check("out of order", update.with(2, update[3]).with(3, update[2]), false);
  check("extra output attribute", [...update, attribute("output", "synthetic")], false);
});

test("endpoint log limits remain the only named numeric source", () => {
  assert.deepEqual(Object.keys(limits).sort(), [
    "aggregateJsonNodes",
    "auditRetentionSeconds",
    "batchBytes",
    "batchMaximumAgeSeconds",
    "batchRecords",
    "configurationMaximumLifetimeSeconds",
    "diagnosticRetentionSeconds",
    "digestBytes",
    "formatVersion",
    "frameLengthBytes",
    "lossLedgerEntries",
    "maximumSafeInteger",
    "maximumUInt64Decimal",
    "nestingDepth",
    "outboxBytes",
    "outboxRecords",
    "outerIngressBytes",
    "p1363SignatureBytes",
    "p256PublicKeyBytes",
    "perDeviceRefusedReceipts",
    "perDeviceRefusedReceiptsMaximum",
    "perDeviceRefusedReceiptsMinimum",
    "perDeviceStorageMaximumMiB",
    "perDeviceStorageMiB",
    "perDeviceStorageMinimumMiB",
    "perInstanceRefusedReceipts",
    "perInstanceRefusedReceiptsMaximum",
    "perInstanceRefusedReceiptsMinimum",
    "perInstanceStorageMaximumMiB",
    "perInstanceStorageMiB",
    "perInstanceStorageMinimumMiB",
    "perTenantStorageBytes",
    "queryMaximumWindowSeconds",
    "retryInitialDelaySeconds",
    "retryMaximumDelaySeconds",
    "signedEnvelopeFrames",
    "storageMiBBytes",
    "unsignedIntegerFrameBytes",
  ]);
  assert.equal(limits.retryInitialDelaySeconds < limits.retryMaximumDelaySeconds, true);
  assert.equal(limits.diagnosticRetentionSeconds < limits.auditRetentionSeconds, true);
  assert.equal(limits.perInstanceStorageMiB * limits.storageMiBBytes, limits.perTenantStorageBytes);
  assert.ok(
    limits.perDeviceStorageMinimumMiB * limits.storageMiBBytes >= limits.batchBytes,
    "minimum device storage must fit a full batch",
  );
  assert.ok(
    limits.perDeviceStorageMiB < limits.perInstanceStorageMiB,
    "device storage default must be below the instance default",
  );
  assert.ok(
    limits.perDeviceRefusedReceipts < limits.perInstanceRefusedReceipts,
    "device refused-receipt default must be below the instance default",
  );
  assert.match(batchSchema.$comment, /tenant- and device-scoped/u);
  assert.match(batchSchema.$comment, /metrics labels/u);
  assert.equal(batchSchema.$defs.endpointLogRecord.oneOf.length, 3);
});

test("cryptographic and replay refusals are genuinely evaluated", () => {
  const classifications = new Map(
    invalidBatch.cases.map((item) => [item.name, item.classification]),
  );
  assert.equal(
    classifications.get("cryptographic-signature-failure"),
    "strictDecoderCryptographic",
  );
  assert.equal(
    classifications.get("uncompressed-payload-digest-substitution"),
    "strictDecoderCryptographic",
  );
  assert.equal(classifications.get("partial-receipt"), "strictDecoder");
  assert.equal(classifications.get("mismatched-receipt-batch-id"), "strictDecoder");
  assert.equal(classifications.get("duplicate-delivery-must-be-replayed"), "strictDecoder");
});
