import assert from "node:assert/strict";
import { createHash, generateKeyPairSync, sign } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

import { managedScriptPolicyRefusal } from "./managed-script-policy-validation.mjs";

const read = (file) => JSON.parse(readFileSync(new URL(file, import.meta.url), "utf8"));
const schema = (name) => read(`${name}.schema.json`);
const entryCases = read("../vectors/valid/managed-script-contexts-v2.json");
const previous = read("../vectors/valid/effective-policy-v5.json");
const limits = read("managed-script-limits.v1.json");
const envelope = read("effective-policy-limits.v1.json");
const v4 = schema("effective-policy.v4");
const v5 = schema("effective-policy.v5");
const v6 = schema("effective-policy.v6");
const standalone = schema("custom-attributes.v1");
const ajv = new Ajv2020({ strict: true, allErrors: true })
  .addFormat("uuid", new RegExp(v4.$defs.uuid.pattern, "u"))
  .addFormat("date-time", (value) => Number.isFinite(Date.parse(value)))
  .addSchema([
    v4,
    v5,
    v6,
    standalone,
    limits,
    schema("managed-script.v1"),
    schema("managed-script.v2"),
    schema("managed-script.v3"),
    schema("effective-policy.v9"),
    schema("effective-policy.v10"),
    schema("effective-policy.v11"),
    schema("device-authentication.v2"),
    schema("reader-capability-candidate.v9"),
    read("managed-script-authority-limits.v1.json"),
    schema("managed-script-result.v1"),
  ]);

function policyVector() {
  return {
    ...structuredClone(previous.bundle),
    schemaId: "urn:brewmdm:protocol:effective-policy:v6",
    protocolVersion: 6,
    effectiveRevision: 21,
    payload: {
      ...structuredClone(previous.bundle.payload),
      schemaRevision: "brewmdm.effective-policy/v6",
      managedScripts: Object.values(structuredClone(entryCases)),
    },
  };
}

function canonicalPayload(bundle) {
  const keys = new Set();
  JSON.stringify(bundle.payload, (_key, value) => {
    if (!Array.isArray(value) && value !== null && typeof value === "object") {
      for (const member of Object.keys(value)) keys.add(member);
    }
    return value;
  });
  return Buffer.from(JSON.stringify(bundle.payload, [...keys].sort()), "utf8");
}

function bindPayload(bundle) {
  const payload = canonicalPayload(bundle);
  const digest = createHash("sha256").update(payload).digest();
  bundle.canonicalPayloadLength = payload.length;
  bundle.canonicalPayloadSha256 = digest.toString("base64url");
  return digest;
}

// Only an ephemeral fixture key is used; no publisher, secret material or runner is involved.
function signVector(bundle, privateKey) {
  const digest = bindPayload(bundle);
  const uintHex = (value) => BigInt(value).toString(16).padStart(16, "0");
  const frames = [...previous.signatureFrames];
  frames[1] = bundle.protocolVersion === 11 ? "0b" : "06";
  frames[5] = uintHex(bundle.effectiveRevision);
  frames[8] = digest.toString("hex");
  frames[9] = uintHex(bundle.canonicalPayloadLength);
  const preimage = Buffer.concat(
    frames.map((frame) => {
      const bytes = Buffer.from(frame, "hex");
      return Buffer.concat([Buffer.from([0, bytes.length]), bytes]);
    }),
  );
  const raw = sign("sha256", preimage, { key: privateKey, dsaEncoding: "ieee-p1363" });
  const order = 0xffffffff00000000ffffffffffffffffbce6faada7179e84f3b9cac2fc632551n;
  const half = envelope.signatureBytes / 2;
  const s = BigInt(`0x${raw.subarray(half).toString("hex")}`);
  if (s > order / 2n) {
    raw.set(
      Buffer.from((order - s).toString(16).padStart(envelope.signatureBytes, "0"), "hex"),
      half,
    );
  }
  bundle.signatures = [{ epoch: bundle.signingKeyEpoch, signature: raw.toString("base64url") }];
  return bundle;
}

const acceptPolicy = ajv.getSchema(v6.$id);

test("v11 binds delivery, source revision, exact body, schedule and expiry to one device head", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const fixture = read("../vectors/valid/managed-script-v3.json");
  const bundle = policyVector();
  bundle.schemaId = "urn:brewmdm:protocol:effective-policy:v11";
  bundle.protocolVersion = 11;
  bundle.payload.schemaRevision = "brewmdm.effective-policy/v11";
  bundle.payload.localHomebrewWrites = "deny";
  bundle.payload.managedScripts = fixture.managedScripts;
  assert.equal(bundle.issuedAt, fixture.issuedAt);
  const trust = {
    instanceId: previous.bundle.instanceId,
    deviceId: previous.bundle.deviceId,
    signingKeyEpoch: previous.bundle.signingKeyEpoch,
    publicKey,
    candidate: fixture.candidate,
    now: fixture.issuedAt,
  };
  const authority = {
    validateReader: ajv.getSchema("urn:brewmdm:protocol:reader-capability-candidate:v9"),
    validateLifetime: ajv.getSchema(
      "urn:brewmdm:protocol:managed-script-authority-limits:v1#/$defs/lifetimeSeconds",
    ),
  };
  const check = (value, pinned = trust) =>
    managedScriptPolicyRefusal(value, pinned, {
      validateShape: ajv.getSchema(bundle.schemaId),
      script: limits.$defs,
      envelope,
      authority,
    });
  signVector(bundle, privateKey);
  assert.equal(check(bundle), null);
  assert.equal(check(bundle, { ...trust, now: fixture.issuedAt - 1 }), "script-time");
  assert.equal(
    check(bundle, { ...trust, now: fixture.managedScripts[0].expiresAt }),
    "script-time",
  );
  assert.equal(check(bundle, { ...trust, deviceId: fixture.candidate.keyId }), "pinned-context");
  assert.equal(
    check(bundle, { ...trust, signingKeyEpoch: trust.signingKeyEpoch + 1 }),
    "pinned-context",
  );
  const old = structuredClone(trust.candidate);
  old.readerCapabilities[1] = "managed-scripts-reader/v2";
  const withdrawal = structuredClone(bundle);
  delete withdrawal.payload.managedScripts;
  withdrawal.effectiveRevision++;
  signVector(withdrawal, privateKey);
  assert.equal(check(withdrawal), null);
  assert.equal(check(withdrawal, { ...trust, now: fixture.issuedAt - 1 }), "script-time");
  const combined = structuredClone(bundle);
  const assigned = structuredClone(fixture.managedScripts[0]);
  assigned.scriptId = assigned.sourceId;
  assigned.trigger = "assignment";
  combined.payload.managedScripts.push(assigned);
  assert.equal(check(signVector(combined, privateKey)), null);
  assigned.body = "# different bytes at the same revision";
  assert.equal(check(signVector(combined, privateKey)), "script-source");
  for (const value of [bundle, withdrawal])
    assert.equal(check(value, { ...trust, candidate: old }), "reader-capability");
  const legacy = structuredClone(bundle);
  legacy.schemaId = "urn:brewmdm:protocol:effective-policy:v9";
  legacy.protocolVersion = 9;
  legacy.payload.schemaRevision = "brewmdm.effective-policy/v9";
  assert.equal(ajv.getSchema(legacy.schemaId)(legacy), false);
  for (const row of read("../vectors/invalid/managed-script-v3.json")) {
    const changed = structuredClone(bundle);
    const entry = changed.payload.managedScripts[row.entry];
    if (Object.hasOwn(row, "value")) entry[row.key] = row.value;
    else delete entry[row.key];
    assert.equal(check(signVector(changed, privateKey)), row.reason, row.key);
  }
  const duplicate = structuredClone(bundle);
  duplicate.payload.managedScripts.unshift(fixture.managedScripts[0]);
  assert.equal(check(signVector(duplicate, privateKey)), "script-order");
  const max = read("managed-script-authority-limits.v1.json").$defs.lifetimeSeconds.maximum;
  const boundary = structuredClone(bundle);
  boundary.payload.managedScripts[0].expiresAt = fixture.issuedAt + max;
  assert.equal(check(signVector(boundary, privateKey)), null);
  boundary.payload.managedScripts[0].expiresAt++;
  assert.equal(check(signVector(boundary, privateKey)), "script-time");
  for (const [index, patch] of [
    [0, { scriptRevision: 1 }],
    [0, { sourceId: fixture.candidate.keyId }],
    [0, { trigger: "retry" }],
    [0, { body: "# inert: cafe\u0301\r\n" }],
    [0, { body: "# inert: café\n" }],
    [0, { body: "# inert: café" }],
    [0, { expiresAt: fixture.issuedAt + 1 }],
    [1, { schedule: { kind: "recurring", intervalSeconds: 7200 } }],
  ]) {
    const changed = structuredClone(bundle);
    Object.assign(changed.payload.managedScripts[index], patch);
    assert.equal(check(changed), "payload-binding");
    bindPayload(changed);
    assert.equal(check(changed), "signature");
  }
});

// Changed context must change the signed bytes; it is never an unsigned default.
test("v6 authority binds root and signed-in-user choices to the signature and reader capability", () => {
  const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "prime256v1" });
  const bundle = signVector(policyVector(), privateKey);
  const trust = {
    instanceId: previous.bundle.instanceId,
    deviceId: previous.bundle.deviceId,
    signingKeyEpoch: previous.bundle.signingKeyEpoch,
    publicKey,
    capabilities: ["managed-scripts-reader/v2"],
  };
  const check = (candidate, pinned = trust) =>
    managedScriptPolicyRefusal(candidate, pinned, {
      validateShape: acceptPolicy,
      script: limits.$defs,
      envelope,
    });
  assert.equal(check(bundle), null);
  assert.equal(acceptPolicy(previous.bundle), false, "v5 is not v6 authority");
  const legacyShape = structuredClone(bundle);
  legacyShape.schemaId = v5.$id;
  legacyShape.protocolVersion = 5;
  legacyShape.payload.schemaRevision = "brewmdm.effective-policy/v5";
  assert.equal(ajv.getSchema(v5.$id)(legacyShape), false, "root does not fit legacy authority");

  const oldReader = { ...trust, capabilities: ["managed-scripts-reader/v1"] };
  assert.equal(check(bundle, oldReader), "reader-capability");
  const noScripts = policyVector();
  delete noScripts.payload.managedScripts;
  signVector(noScripts, privateKey);
  assert.equal(check(noScripts), null);
  assert.equal(check(noScripts, oldReader), "reader-capability");

  const candidate = structuredClone(bundle);
  candidate.payload.managedScripts[2].executionContext = "coordinator-root";
  assert.equal(acceptPolicy(candidate), true, JSON.stringify(acceptPolicy.errors));
  assert.equal(check(candidate), "payload-binding");
  bindPayload(candidate);
  assert.equal(check(candidate), "signature", "rehashing cannot change a signed-in-user selection");
});

test("v6 schema refuses any other privilege selection and keeps administrator manifest bounds", () => {
  const vector = policyVector();
  assert.equal(acceptPolicy(vector), true, JSON.stringify(acceptPolicy.errors));
  for (const { id, entry, key, ...change } of read(
    "../vectors/invalid/managed-script-contexts-v2.json",
  )) {
    const candidate = policyVector();
    const target = candidate.payload.managedScripts.find(
      ({ scriptId }) => scriptId === entryCases[entry].scriptId,
    );
    if (Object.hasOwn(change, "value")) target[key] = change.value;
    else delete target[key];
    assert.equal(acceptPolicy(candidate), false, id);
  }

  for (const entry of vector.payload.managedScripts.filter(({ purpose }) => purpose === "admin")) {
    for (const [field, bound] of [
      ["outputBytesPerStream", "adminOutputBytesPerStream"],
      ["timeoutMilliseconds", "adminTimeoutMilliseconds"],
    ]) {
      const { maximum } = limits.$defs[bound];
      entry.runLimits[field] = maximum;
      assert.equal(acceptPolicy(vector), true, JSON.stringify(acceptPolicy.errors));
      entry.runLimits[field] += 1;
      assert.equal(acceptPolicy(vector), false, `${entry.executionContext} cannot bypass ${field}`);
      entry.runLimits[field] = maximum;
    }
  }
});

const acceptResult = ajv.getSchema("urn:brewmdm:protocol:managed-script-result:v1");

// Conformance oracle for already parsed data, using authority from independent inputs.
// A caller must check actual raw ingress before parsing; wireBytes includes JSON overhead.
function resultRefusal(record, wireBytes, authenticated, issued) {
  if (!acceptResult(record)) return "schema";
  for (const key of ["instanceId", "deviceId"]) {
    if (record[key] !== authenticated[key]) return "authenticated-device";
    if (record[key] !== issued[key]) return "issued-policy";
  }
  if (record.effectiveRevision !== issued.effectiveRevision) return "issued-policy";
  const entry = issued.payload.managedScripts.find(({ scriptId }) => scriptId === record.scriptId);
  if (
    !entry ||
    record.scriptRevision !== entry.scriptRevision ||
    record.purpose !== entry.purpose
  ) {
    return "issued-script";
  }
  if (wireBytes > limits.$defs[`${entry.purpose}ResultIngressBytes`].maximum)
    return "ingress-bytes";
  const streamCap = Math.min(
    entry.runLimits.outputBytesPerStream,
    limits.$defs[`${entry.purpose}OutputText`].maxLength,
  );
  for (const stream of [record.stdout, record.stderr]) {
    if (stream === null) continue;
    const text = stream.maskedText;
    if (!text.isWellFormed() || Buffer.byteLength(text, "utf8") > streamCap) {
      return "stream-bytes";
    }
  }
  if (Object.hasOwn(record.attribute ?? {}, "value")) {
    const { definitionId, valueType, value } = record.attribute;
    if (definitionId !== entry.attribute.definitionId || valueType !== entry.attribute.valueType) {
      return "issued-attribute";
    }
    if (
      valueType === "string" &&
      (!value.isWellFormed() ||
        Buffer.byteLength(value, "utf8") > limits.$defs.attributeString.maxLength)
    ) {
      return "attribute-bytes";
    }
  }
  return null;
}

function boundResults(issued) {
  const vectors = read("../vectors/valid/managed-script-result-v1.json");
  for (const record of Object.values(vectors)) {
    record.effectiveRevision = issued.effectiveRevision;
    record.scriptRevision = issued.payload.managedScripts.find(
      ({ scriptId }) => scriptId === record.scriptId,
    ).scriptRevision;
  }
  return {
    ...vectors,
    ...read("../vectors/valid/managed-script-attribute-observations-v1.json"),
  };
}
const wireSize = (record) => Buffer.byteLength(JSON.stringify(record), "utf8");
const authenticated = {
  instanceId: previous.bundle.instanceId,
  deviceId: previous.bundle.deviceId,
};

test("schema-valid result substitutions cannot change the issued script, revision or purpose", () => {
  const issued = policyVector();
  const records = boundResults(issued);
  for (const record of Object.values(records)) {
    assert.equal(resultRefusal(record, wireSize(record), authenticated, issued), null);
  }
  for (const { id, fixture, key, value, refusal } of read(
    "../vectors/invalid/managed-script-result-binding-v1.json",
  )) {
    const candidate = { ...records[fixture], [key]: value };
    assert.equal(acceptResult(candidate), true, `${id}: ${JSON.stringify(acceptResult.errors)}`);
    assert.equal(resultRefusal(candidate, wireSize(candidate), authenticated, issued), refusal, id);
  }
});

test("unavailable authorised contexts can report refusal without output or a fallback context", () => {
  const issued = policyVector();
  const { refused } = boundResults(issued);
  for (const [entry, reason] of [
    [entryCases.adminDefault, "containment-unavailable"],
    [entryCases.adminSignedInUser, "not-authorised"],
  ]) {
    const record = {
      ...refused,
      scriptId: entry.scriptId,
      scriptRevision: entry.scriptRevision,
      outcome: { kind: "refused", reason },
    };
    assert.equal(resultRefusal(record, wireSize(record), authenticated, issued), null);
    assert.equal(acceptResult({ ...record, executionContext: "daemon-non-root" }), false);
    assert.equal(
      acceptResult({ ...record, stdout: { maskedText: "fixture", truncated: false } }),
      false,
    );
  }
});

test("bound results enforce signed UTF-8 stream limits and the issued purpose's ingress budget", () => {
  const issued = policyVector();
  const records = boundResults(issued);
  const glyph = "é";
  const width = Buffer.byteLength(glyph);
  for (const purpose of ["admin", "attribute"]) {
    const record = records[purpose];
    const entry = issued.payload.managedScripts.find(
      ({ scriptId }) => scriptId === record.scriptId,
    );
    const cap = entry.runLimits.outputBytesPerStream;
    const ingress = limits.$defs[`${purpose}ResultIngressBytes`].maximum;
    for (const stream of [record.stdout, record.stderr]) {
      const original = stream.maskedText;
      stream.maskedText = glyph.repeat(Math.floor(cap / width)) + "x".repeat(cap % width);
      assert.equal(resultRefusal(record, wireSize(record), authenticated, issued), null);
      stream.maskedText += "x";
      assert.equal(acceptResult(record), true, "the same text fits the schema's character ceiling");
      assert.equal(resultRefusal(record, wireSize(record), authenticated, issued), "stream-bytes");
      stream.maskedText = original;
    }
    const padded = JSON.stringify(record) + " ".repeat(ingress - wireSize(record));
    assert.equal(resultRefusal(record, Buffer.byteLength(padded), authenticated, issued), null);
    assert.equal(
      resultRefusal(record, Buffer.byteLength(`${padded} `), authenticated, issued),
      "ingress-bytes",
    );
  }
});

test("attribute attempt time is required and stale/error state is not device input", () => {
  const { "attribute-timeout": record } = boundResults(policyVector());
  assert.equal(acceptResult(record), true, JSON.stringify(acceptResult.errors));
  for (const member of ["observedAt", "stale", "lastError"]) {
    assert.equal(acceptResult({ ...record, [member]: true }), false, member);
  }
  const missingTime = { ...record };
  delete missingTime.startedAt;
  assert.equal(acceptResult(missingTime), false);
  assert.equal(acceptResult({ ...record, startedAt: String(record.startedAt) }), false);
});

test("a textual attribute cannot bypass the manifest byte ceiling", () => {
  const issued = policyVector();
  const record = boundResults(issued).attribute;
  const entry = issued.payload.managedScripts.find(({ scriptId }) => scriptId === record.scriptId);
  entry.attribute.valueType = "string";
  record.attribute.valueType = "string";
  const maximum = limits.$defs.attributeString.maxLength;
  const glyph = "é";
  const width = Buffer.byteLength(glyph);
  record.attribute.value = glyph.repeat(Math.floor(maximum / width)) + "x".repeat(maximum % width);
  assert.equal(resultRefusal(record, wireSize(record), authenticated, issued), null);
  record.attribute.value += "x";
  assert.equal(acceptResult(record), true, "the extra byte fits the schema's character ceiling");
  assert.equal(resultRefusal(record, wireSize(record), authenticated, issued), "attribute-bytes");
});

// Publication is separate from retaining a successfully bound historical result.
function currentAttribute(record, currentRevision, definition) {
  const attribute = record.attribute;
  if (
    record.effectiveRevision !== currentRevision ||
    !Object.hasOwn(attribute ?? {}, "value") ||
    attribute.definitionId !== definition?.definitionId ||
    attribute.valueType !== definition.valueType
  )
    return null;
  const { definitionId, valueType, value } = attribute;
  return { definitionId, valueType, value };
}

test("a successful current result supplies only its typed data to the standalone values channel", () => {
  const issued = policyVector();
  const record = boundResults(issued).attribute;
  const { attribute: definition } = entryCases.attribute;
  const validateValues = ajv.getSchema(`${standalone.$id}#/$defs/valuesRecord`);
  assert.equal(resultRefusal(record, wireSize(record), authenticated, issued), null);
  const value = currentAttribute(record, issued.effectiveRevision, definition);
  assert.deepEqual(value, { ...definition, value: false });
  const standaloneValue = read("../vectors/valid/custom-attribute-values-v1.json");
  standaloneValue.values = [value];
  assert.equal(validateValues(standaloneValue), true, JSON.stringify(validateValues.errors));
  assert.equal(
    validateValues({
      ...standaloneValue,
      values: [{ ...value, executionContext: "daemon-non-root" }],
    }),
    false,
  );
  assert.equal(
    validateValues({
      ...standaloneValue,
      values: [{ ...value, value: { body: "inert fixture" } }],
    }),
    false,
  );
  assert.equal(
    validateValues({ ...standaloneValue, values: [{ ...value, value: null }] }),
    true,
    "unknown remains distinct from false",
  );
  assert.equal(
    currentAttribute(record, issued.effectiveRevision + 1, definition),
    null,
    "late evidence is not a current value",
  );
  assert.equal(
    currentAttribute(record, issued.effectiveRevision, { ...definition, valueType: "string" }),
    null,
  );
  assert.equal(
    currentAttribute(
      { ...record, attribute: { unavailableReason: "unparseable" } },
      issued.effectiveRevision,
      definition,
    ),
    null,
  );
});
