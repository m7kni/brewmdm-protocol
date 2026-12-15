import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));
const schema = (name) => read(`schema/${name}.schema.json`);
const fixture = read("vectors/forwarded-local-homebrew-writes-v1.json");

test("v9 schema admits only a deny or omission and leaves older revisions closed", () => {
  const v4 = schema("effective-policy.v4");
  const v9 = schema("effective-policy.v9");
  const ajv = new Ajv2020({ strict: true, allErrors: true })
    .addFormat("uuid", new RegExp(v4.$defs.uuid.pattern, "u"))
    .addFormat("date-time", (value) => Number.isFinite(Date.parse(value)))
    .addSchema([
      v4,
      v9,
      ...[
        "effective-policy.v2",
        "effective-policy.v3",
        "effective-policy.v5",
        "effective-policy.v6",
        "managed-script.v1",
        "managed-script.v2",
        "custom-attributes.v1",
      ].map(schema),
      read("schema/managed-script-limits.v1.json"),
    ]);
  const validate = ajv.getSchema(v9.$id);
  const { instanceId, deviceId, baselineRevision, effectiveRevision, signingKeyEpoch, issuedAt } =
    fixture;
  const signature = read("vectors/valid/effective-policy-v2.json").bundle.signatures[0].signature;
  for (const vector of fixture.policy) {
    const payload = JSON.parse(vector.canonicalPayload);
    const bundle = {
      schemaId: v9.$id,
      protocolVersion: 9,
      instanceId,
      deviceId,
      baselineRevision,
      effectiveRevision,
      signingKeyEpoch,
      issuedAt,
      payload,
      canonicalPayloadSha256: vector.canonicalPayloadSha256,
      canonicalPayloadLength: Buffer.byteLength(vector.canonicalPayload),
      signatures: [{ epoch: signingKeyEpoch, signature }],
    };
    assert.equal(validate(bundle), true, JSON.stringify(validate.errors));
    for (const member of fixture.invalidPolicyMembers.slice(0, -2)) {
      // Duplicate and escaped member spelling can only be refused at byte ingress.
      const invalid = JSON.parse(`{${member}}`);
      assert.equal(validate({ ...bundle, payload: { ...payload, ...invalid } }), false, member);
    }
    assert.equal(validate({ ...bundle, localHomebrewWrites: "deny" }), false);
    for (const version of [2, 3, 4, 5, 6]) {
      const id = `urn:brewmdm:protocol:effective-policy:v${version}`;
      const previous = ajv.getSchema(id);
      assert.equal(previous(bundle), false);
      assert.equal(
        previous({
          ...bundle,
          schemaId: id,
          protocolVersion: version,
          payload: {
            ...payload,
            schemaRevision: `brewmdm.effective-policy/v${version}`,
            localHomebrewWrites: "deny",
          },
        }),
        false,
      );
    }
  }
});

test("v6 candidate requires the new token without changing prior vocabularies", () => {
  const auth = schema("device-authentication.v2");
  const limits = read("schema/device-authentication-limits.v2.json");
  const current = schema("reader-capability-candidate.v6");
  const ajv = new Ajv2020({ strict: true, allErrors: true }).addSchema(auth);
  const validate = ajv.compile(current);
  const candidate = JSON.parse(fixture.candidateRaw);
  assert.equal(validate(candidate), true, JSON.stringify(validate.errors));
  assert.equal(current.properties.readerCapabilities.maxItems, limits.maximumReaderCapabilities);
  for (const readerCapabilities of fixture.invalidCandidateSets) {
    if (readerCapabilities[0] === "upgrade-safety-reader/v1" && readerCapabilities.length > 1)
      continue;
    // Array ordering is enforced by the byte codecs rather than JSON Schema.
    assert.equal(validate({ ...candidate, readerCapabilities }), false);
  }
  for (const version of [2, 3, 4, 5]) {
    const previous = schema(`reader-capability-candidate.v${version}`);
    const old = ajv.compile(previous);
    assert.equal(old(candidate), false);
    const readerCapabilities =
      version === 5
        ? [...candidate.readerCapabilities, "version-locking-visibility/v1"]
        : candidate.readerCapabilities;
    assert.equal(old({ ...candidate, schemaId: previous.$id, readerCapabilities }), false);
  }
});
