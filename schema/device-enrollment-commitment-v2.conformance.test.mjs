import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const legacy = read("./device-enrollment-commitment.v1.schema.json");
const successor = read("./device-enrollment-commitment.v2.schema.json");
const vectors = read("../vectors/valid/device-enrollment-commitment-v2.json");

function transports({ envelope, signature }) {
  const { instanceId, proofKind, method, registeredRoute, issuedAt, expiresAt, ...common } =
    envelope;
  return [
    { messageType: "enrollment-commitment-challenge", ...envelope },
    { messageType: "enrollment-commitment-submission", ...common, signature },
  ];
}

test("commitment v2 requires a closed platform, custody and prefix row in both records", () => {
  const validate = new Ajv2020({ strict: true }).addSchema(legacy).compile(successor);
  assert.equal(successor.$id, vectors.schemaId);
  for (const [index, item] of vectors.cases.entries()) {
    const crossed = vectors.cases[1 - index].envelope.deviceIdentityCustody;
    for (const value of transports(item)) {
      assert.equal(validate(value), true, JSON.stringify(validate.errors));
      const { deviceIdentityCustody, ...missing } = value;
      for (const invalid of [
        { ...value, deviceIdentityCustody: crossed },
        { ...value, deviceIdentityCustody: "state-file-signer-service/v1" },
        { ...value, deviceIdentityCustody: "unknown" },
        { ...value, deviceIdentityCustody: null },
        { ...value, deviceIdentityCustody: "" },
        { ...value, deviceIdentityCustody: deviceIdentityCustody.toUpperCase() },
        { ...value, homebrewPrefix: "/home/linuxbrew/alternate" },
        { ...value, platform: "unknown" },
        { ...value, protocolVersion: 1 },
        { ...value, deviceIdentityCustodyClass: "software-unattested" },
        missing,
      ])
        assert.equal(validate(invalid), false, JSON.stringify(invalid));
    }
  }
});

test("every custody literal fits the limits file bound and the v2 row set is closed", () => {
  const limits = read("./device-enrollment-commitment-v2-limits.v1.json");
  const rows = successor.$defs.common.oneOf.map(({ properties }) => [
    properties.platform.const,
    properties.deviceIdentityCustody.const,
    properties.homebrewPrefix.const,
  ]);
  assert.deepEqual(rows, [
    ["macos", "system-keychain-root-helper/v1", "/opt/homebrew"],
    ["linux", "root-key-file-root-signer/v1", "/home/linuxbrew/.linuxbrew"],
  ]);
  for (const [, custody] of rows)
    assert.ok(Buffer.byteLength(custody) <= limits.deviceIdentityCustodyUtf8Bytes, custody);
});
