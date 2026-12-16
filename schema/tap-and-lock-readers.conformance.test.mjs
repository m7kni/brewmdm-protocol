import assert from "node:assert/strict";
import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (file) => JSON.parse(readFileSync(new URL(file, import.meta.url), "utf8"));
const schema = (name) => read(`${name}.schema.json`);
const vector = (name) => read(`../vectors/${name}.json`);
const ajv = new Ajv2020({ strict: true, allErrors: true })
  .addFormat("date-time", (value) => Number.isFinite(Date.parse(value)))
  .addFormat("uri", { type: "string", validate: (value) => URL.canParse(value) })
  .addFormat("uuid", new RegExp(schema("effective-policy.v4").$defs.uuid.pattern, "u"))
  .addSchema([
    ...[4, 5, 6, 8, 9, 10].map((v) => schema(`effective-policy.v${v}`)),
    ...[2, 3, 4, 5, 6, 7, 8].map((v) => schema(`reader-capability-candidate.v${v}`)),
    schema("device-authentication.v2"),
    schema("custom-attributes.v1"),
    schema("managed-script.v1"),
    schema("managed-script.v2"),
    read("managed-script-limits.v1.json"),
    schema("operation.v1"),
    schema("tap-operation.v1"),
    read("tap-trust-limits.v1.json"),
    schema("tap-trust-application-report.v1"),
    schema("tap-trust-application-report.v2"),
  ]);
const validate = (topic) => ajv.getSchema(`urn:brewmdm:protocol:${topic}`);
const sha = (bytes) => createHash("sha256").update(bytes).digest();
function frame(bytes) {
  const length = Buffer.alloc(2);
  length.writeUInt16BE(bytes.length);
  return Buffer.concat([length, bytes]);
}
function uint(value) {
  const bytes = Buffer.alloc(8);
  bytes.writeBigUInt64BE(BigInt(value));
  return bytes;
}

// Independent fixture checks. Schema success is not strict byte decoding or session admission.
function setDigest(tokens) {
  return sha(
    Buffer.concat(["brewmdm.reader-capabilities/v1", ...tokens].map((s) => frame(Buffer.from(s)))),
  ).toString("hex");
}

test("private tap and group projection candidates have separate closed vocabularies", () => {
  const legacy = vector("forwarded-local-homebrew-writes-v1");
  assert.equal(
    setDigest(JSON.parse(legacy.candidateRaw).readerCapabilities),
    legacy.capabilitySetDigest,
  );
  const limits = read("device-authentication-limits.v2.json");
  assert.equal(
    schema("reader-capability-candidate.v7").properties.readerCapabilities.maxItems,
    limits.maximumReaderCapabilities,
  );
  for (const v of [7, 8]) {
    const accept = validate(`reader-capability-candidate:v${v}`);
    const { cases } = vector(`reader-capability-candidate-v${v}`);
    for (const c of cases) {
      const candidate = JSON.parse(c.rawJson);
      assert.equal(accept(candidate), c.result !== "reject-schema", c.id);
      if (c.result === "reject-schema") continue;
      const tokens = candidate.readerCapabilities;
      const ordered = tokens.every((t, i) => !i || tokens[i - 1] < t);
      assert.equal(ordered, c.result !== "reject-codec", c.id);
      if (!ordered) continue;
      assert.equal(
        v === 8 || tokens.includes("managed-scripts-reader/v2"),
        c.result === "accept",
        c.id,
      );
      if (c.result !== "accept") continue;
      assert.ok(tokens.length <= limits.maximumReaderCapabilities);
      assert.equal(sha(c.rawJson).toString("base64url"), c.bodyDigest);
      assert.equal(setDigest(tokens), c.setDigest);
      assert.equal(accept({ ...candidate, extra: true }), false);
      for (const other of [2, 3, 4, 5, 6, v === 7 ? 8 : 7]) {
        const id = `urn:brewmdm:protocol:reader-capability-candidate:v${other}`;
        assert.equal(ajv.getSchema(id)({ ...candidate, schemaId: id }), false);
      }
    }
    const [exact, spaced] = cases;
    assert.equal(exact.setDigest, spaced.setDigest);
    assert.notEqual(exact.bodyDigest, spaced.bodyDigest);
  }
});

const taps = vector("valid/managed-tap-trust-v1");
test("projection is explicit and only assigned permits and requires an advisory assignment", () => {
  const accept = validate("effective-policy:v10");
  const previous = validate("effective-policy:v9");
  const { cases, instanceId, deviceId, baselineRevision, signingKeyEpoch, issuedAt } =
    vector("effective-policy-v10");
  const { versionLockAssignment } = JSON.parse(cases[0].canonicalPayload);
  for (const c of cases) {
    const { effectiveRevision, canonicalPayload, canonicalPayloadLength, canonicalPayloadSha256 } =
      c;
    const payload = JSON.parse(canonicalPayload);
    assert.equal(Buffer.byteLength(canonicalPayload), canonicalPayloadLength);
    const hash = sha(canonicalPayload);
    assert.equal(hash.toString("base64url"), canonicalPayloadSha256);
    const frames = [
      Buffer.from("brewmdm.effective-policy"),
      Buffer.from([10]),
      ...[instanceId, deviceId].map((id) => Buffer.from(id.replaceAll("-", ""), "hex")),
      ...[baselineRevision, effectiveRevision, signingKeyEpoch, issuedAt].map(uint),
      hash,
      uint(canonicalPayloadLength),
    ];
    assert.equal(Buffer.concat(frames.map(frame)).toString("hex"), c.signedBytesHex);
    // Existing shape-only signature, not an authenticated envelope.
    const signatures = [{ epoch: signingKeyEpoch, signature: taps.policy.signatures[0].signature }];
    const bundle = {
      schemaId: "urn:brewmdm:protocol:effective-policy:v10",
      protocolVersion: 10,
      instanceId,
      deviceId,
      baselineRevision,
      effectiveRevision,
      signingKeyEpoch,
      issuedAt,
      payload,
      canonicalPayloadLength,
      canonicalPayloadSha256,
      signatures,
    };
    assert.equal(accept(bundle), true, JSON.stringify(accept.errors));
    assert.equal(accept({ ...bundle, signatures: [] }), false);
    assert.equal(
      accept({ ...bundle, signatures: [...taps.policy.signatures, ...signatures] }),
      false,
    );
    const { versionLockProjection, ...rest } = payload;
    assert.equal(accept({ ...bundle, payload: rest }), false);
    for (const invalid of [
      null,
      "unknown",
      versionLockProjection === "assigned" ? "none" : "assigned",
    ]) {
      assert.equal(
        accept({ ...bundle, payload: { ...payload, versionLockProjection: invalid } }),
        false,
      );
    }
    if (versionLockProjection === "assigned") {
      assert.equal(payload.versionLockAssignment.effectiveRevision, effectiveRevision);
      assert.equal(Date.parse(payload.versionLockAssignment.issuedAt), issuedAt * 1000);
    } else {
      assert.equal(accept({ ...bundle, payload: { ...payload, versionLockAssignment } }), false);
    }
    const legacy = {
      ...bundle,
      schemaId: "urn:brewmdm:protocol:effective-policy:v9",
      protocolVersion: 9,
      payload: { ...rest, schemaRevision: "brewmdm.effective-policy/v9" },
      signatures: [...taps.policy.signatures, ...signatures],
    };
    assert.equal(previous(legacy), true, JSON.stringify(previous.errors));
    assert.equal(
      previous({ ...legacy, payload: { ...legacy.payload, versionLockProjection } }),
      false,
    );
  }
});

test("projection excludes otherwise valid ceilings and managed scripts", () => {
  const accept = validate("effective-policy:v10");
  const previous = validate("effective-policy:v9");
  const { transport } = vector("effective-policy-v10").cases.find(({ id }) => id === "none");
  const bundle = JSON.parse(transport);
  assert.equal(accept(bundle), true, JSON.stringify(accept.errors));

  const { versionCeilings } = vector("valid/effective-policy-v4").cases[0].bundle.payload;
  const { managedScripts } = vector("valid/effective-policy-v6").bundle.payload;
  const { versionLockProjection: _projection, ...inherited } = bundle.payload;
  // These mutations test transport shape, not cryptographic verification.
  for (const [field, value] of Object.entries({ versionCeilings, managedScripts })) {
    assert.ok(value.length > 0, `expected a populated fixture for ${field}`);
    const legacy = {
      ...bundle,
      schemaId: "urn:brewmdm:protocol:effective-policy:v9",
      protocolVersion: 9,
      payload: { ...inherited, schemaRevision: "brewmdm.effective-policy/v9", [field]: value },
    };
    assert.equal(previous(legacy), true, JSON.stringify(previous.errors));
    assert.equal(accept({ ...bundle, payload: { ...bundle.payload, [field]: value } }), false);
    assert.deepEqual(
      accept.errors.map(({ instancePath }) => instancePath),
      [`/payload/${field}`],
    );
  }
});

test("shared T and P transports carry an active signature and independently valid older controls", () => {
  const publicKey = (text) => {
    const point = Buffer.from(text, "base64url");
    return createPublicKey({
      format: "jwk",
      key: {
        kty: "EC",
        crv: "P-256",
        x: point.subarray(1, 33).toString("base64url"),
        y: point.subarray(33).toString("base64url"),
      },
    });
  };
  for (const version of [8, 10]) {
    const corpus = vector(`effective-policy-v${version}`);
    const isValid = validate(`effective-policy:v${version}`);
    const active = publicKey(corpus.publicKey);
    const older = publicKey(corpus.olderPublicKey);
    const check = (key, bytes, entry) =>
      verify(
        "sha256",
        bytes,
        { key, dsaEncoding: "ieee-p1363" },
        Buffer.from(entry.signature, "base64url"),
      );
    assert.ok(corpus.cases.length > 0);
    for (const row of corpus.cases) {
      const transport = JSON.parse(row.transport);
      const frameBytes = Buffer.from(row.signedBytesHex, "hex");
      assert.equal(isValid(transport), true, JSON.stringify(isValid.errors));
      assert.equal(transport.signatures.length, 1);
      const [entry] = transport.signatures;
      assert.equal(entry.epoch, transport.signingKeyEpoch);
      assert.equal(check(active, frameBytes, entry), true);
      assert.deepEqual(row.policyIdentity, {
        effectiveRevision: transport.effectiveRevision,
        authenticatedEnvelopeDigest: sha(
          Buffer.concat([frameBytes, Buffer.from(JSON.stringify(transport.signatures))]),
        ).toString("base64url"),
      });
      const withOlder = JSON.parse(row.extraOlderTransport);
      const withAltered = JSON.parse(row.alteredOlderTransport);
      const [old, retained] = withOlder.signatures;
      const [altered, stillRetained] = withAltered.signatures;
      assert.deepEqual(retained, entry);
      assert.deepEqual(stillRetained, entry);
      assert.ok(old.epoch < entry.epoch);
      assert.equal(old.epoch, altered.epoch);
      assert.equal(check(older, frameBytes, old), true);
      assert.equal(check(older, frameBytes, altered), false);
      if (version === 10) {
        assert.equal(isValid(withOlder), false);
        assert.equal(isValid(withAltered), false);
      }
    }
  }
});

test("private historical observations use policy-specific keys and never literal identities", () => {
  const accept = validate("tap-trust-application-report:v2");
  const { report } = vector("tap-trust-application-report-v2");
  const digest = Buffer.from(taps.issuedPolicyIdentity.authenticatedEnvelopeDigest, "base64url");
  assert.deepEqual(report.policyIdentity, taps.issuedPolicyIdentity);
  assert.deepEqual(
    report.appliedTaps,
    taps.policy.payload.tapTrust.map(({ identity, remote }) => ({
      repairKey: sha(
        Buffer.concat([
          Buffer.from("brewmdm.tap-trust-repair.v2\0"),
          digest,
          Buffer.from(identity),
        ]),
      ).toString("base64url"),
      remote,
    })),
  );
  assert.equal(accept(report), true, JSON.stringify(accept.errors));
  const { appliedTaps, ...without } = report;
  assert.equal(accept(without), false);
  assert.equal(accept({ ...without, state: "unavailable" }), true);
  assert.equal(accept({ ...report, state: "unavailable" }), false);
  assert.equal(accept({ ...report, appliedTaps: [] }), true);
  assert.equal(accept({ ...report, appliedTaps: appliedTaps.slice(1) }), true);
  assert.equal(accept({ ...report, appliedTaps: [...appliedTaps, appliedTaps[0]] }), false);
  assert.equal(accept({ ...report, appliedTaps: taps.report.appliedTaps }), false);
  assert.equal(accept(taps.report), false);
  assert.equal(validate("tap-trust-application-report:v1")({ ...taps.report, appliedTaps }), false);
});
