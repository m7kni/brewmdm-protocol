import assert from "node:assert/strict";
import { createHash, createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

import { managedScriptPolicyRefusal } from "./managed-script-policy-validation.mjs";

const read = (path) => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));

test("only a tagged v4 candidate admits the managed scripts reader", () => {
  const auth = read("schema/device-authentication.v2.schema.json");
  const v2 = read("schema/reader-capability-candidate.v2.schema.json");
  const v3 = read("schema/reader-capability-candidate.v3.schema.json");
  const v4 = read("schema/reader-capability-candidate.v4.schema.json");
  const limits = read("schema/device-authentication-limits.v2.json");
  const ajv = new Ajv2020({ strict: true, allErrors: true }).addSchema(auth);
  const validators = [
    ajv.compile({ $ref: `${auth.$id}#/$defs/readerCapabilityCandidate` }),
    ajv.compile(v2),
    ajv.compile(v3),
    ajv.compile(v4),
  ];
  const { cases } = read("vectors/reader-capability-candidate-v4.json");
  assert.ok(cases.length > 0, "empty candidate corpus");
  for (const vector of cases) {
    const candidate = JSON.parse(vector.rawJson);
    const version = vector.strictOnlyRefusal ? 4 : vector.readerVersion;
    for (const [i, validate] of validators.entries()) {
      assert.equal(validate(candidate), version === i + 1, `${vector.id} in v${i + 1}`);
    }
  }
  const vocabulary = v4.properties.readerCapabilities;
  assert.equal(vocabulary.maxItems, limits.maximumReaderCapabilities);
  assert.deepEqual(
    vocabulary.items.enum,
    [...v3.properties.readerCapabilities.items.enum, "managed-scripts-reader/v2"].sort(),
  );
});

// The Go binding tests read the same signed vector, so its canonical payload and
// preimage are checked against this oracle on identical bytes.
test("the signed effective-policy v6 vector is v6 authority only for a managed-scripts-reader/v2 session", () => {
  const vector = read("vectors/valid/effective-policy-v6.json");
  const schema = (name) => read(`schema/${name}.schema.json`);
  const v4 = schema("effective-policy.v4");
  const ajv = new Ajv2020({ strict: true, allErrors: true })
    .addFormat("uuid", new RegExp(v4.$defs.uuid.pattern, "u"))
    .addFormat("date-time", (value) => Number.isFinite(Date.parse(value)))
    .addSchema([
      v4,
      schema("effective-policy.v5"),
      schema("effective-policy.v6"),
      schema("custom-attributes.v1"),
      read("schema/managed-script-limits.v1.json"),
      schema("managed-script.v1"),
      schema("managed-script.v2"),
    ]);
  const point = Buffer.from(vector.publicKey, "base64url");
  const publicKey = createPublicKey({
    key: {
      kty: "EC",
      crv: "P-256",
      x: point.subarray(1, 33).toString("base64url"),
      y: point.subarray(33).toString("base64url"),
    },
    format: "jwk",
  });
  const trust = {
    instanceId: vector.bundle.instanceId,
    deviceId: vector.bundle.deviceId,
    signingKeyEpoch: vector.bundle.signingKeyEpoch,
    publicKey,
    capabilities: ["managed-scripts-reader/v2"],
  };
  const options = {
    validateShape: ajv.getSchema("urn:brewmdm:protocol:effective-policy:v6"),
    script: read("schema/managed-script-limits.v1.json").$defs,
    envelope: read("schema/effective-policy-limits.v1.json"),
  };
  assert.equal(managedScriptPolicyRefusal(vector.bundle, trust, options), null);
  assert.equal(
    managedScriptPolicyRefusal(
      vector.bundle,
      { ...trust, capabilities: ["managed-scripts-reader/v1"] },
      options,
    ),
    "reader-capability",
  );
  const payload = Buffer.from(vector.canonicalPayload, "utf8");
  assert.equal(payload.length, vector.bundle.canonicalPayloadLength);
  assert.equal(
    createHash("sha256").update(payload).digest("base64url"),
    vector.bundle.canonicalPayloadSha256,
  );
  assert.deepEqual(JSON.parse(vector.canonicalPayload), vector.bundle.payload);
  const preimage = Buffer.concat(
    vector.signatureFrames.map((frame) => {
      const bytes = Buffer.from(frame, "hex");
      return Buffer.concat([Buffer.from([bytes.length >> 8, bytes.length & 255]), bytes]);
    }),
  );
  assert.equal(preimage.toString("hex"), vector.signedBytesHex);
  assert.equal(vector.signatureFrames[1], "06");
});
