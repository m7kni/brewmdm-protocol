import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const receiptFile = "./device-enrollment-receipt.v2.schema.json";
const bindingFile = "./device-enrollment-binding.v5.schema.json";

function compile(file) {
  assert.ok(existsSync(new URL(file, import.meta.url)), `missing ${file}`);
  const ajv = new Ajv2020({ strict: true });
  for (const dependency of [
    "device-enrollment-commitment.v1",
    "device-enrollment.v2",
    "device-authentication.v2",
    "policy-trust-bootstrap.v2",
  ])
    ajv.addSchema(read(`./${dependency}.schema.json`));
  return ajv.compile(read(file));
}

test("completion receipt v2 is closed, versioned and names its custody", () => {
  const validate = compile(receiptFile);
  const vectors = read("../vectors/valid/device-enrollment-receipt-v2.json");
  assert.equal(vectors.schemaId, read(receiptFile).$id);
  assert.deepEqual(
    vectors.cases.map((item) => item.name),
    ["macos", "linux"],
  );
  for (const item of vectors.cases)
    for (const raw of [item.receipt, item.issued, item.notReissued])
      assert.equal(validate(JSON.parse(raw)), true, JSON.stringify(validate.errors));

  const linux = vectors.cases[1];
  const edit = (raw, { from, to }) => {
    assert.equal(raw.split(from).length, 2, `${from} must match once`);
    return JSON.parse(raw.replace(from, () => to));
  };
  // decoderOnly marks a fault JSON Schema cannot express, which the Go and Swift decoders refuse.
  for (const entry of vectors.receiptRefusals.filter((entry) => !entry.decoderOnly)) {
    assert.equal(validate(edit(linux.receipt, entry)), false, entry.to);
    assert.equal(validate(edit(linux.notReissued, entry)), false, entry.to);
  }
  for (const entry of vectors.completionRefusals.filter((entry) => !entry.decoderOnly))
    assert.equal(validate(edit(linux.issued, entry)), false, entry.to);
  for (const entry of vectors.receiptMismatches)
    assert.equal(validate(edit(linux.receipt, entry)), true, entry.to);

  // The receipt in use today has no version, platform or custody. It is never a v2 receipt.
  const { protocolVersion, platform, deviceIdentityCustody, homebrewPrefix, ...unversioned } =
    JSON.parse(vectors.cases[0].receipt);
  assert.equal(validate(unversioned), false);
  assert.equal(validate({ credentialState: "not-reissued", receipt: unversioned }), false);
});

test("local binding v5 is closed and takes only complete custody rows", () => {
  const validate = compile(bindingFile);
  const vectors = read("../vectors/valid/device-enrollment-binding-v5.json");
  const limits = read("./device-enrollment-binding-limits.v1.json");
  assert.equal(vectors.schemaId, read(bindingFile).$id);
  assert.equal(limits.formatVersion, 1);
  for (const { binding, signedBytesHex } of vectors.cases) {
    assert.equal(validate(binding), true, JSON.stringify(validate.errors));
    assert.ok(signedBytesHex.length / 2 + 64 <= limits.recordBytes);
    assert.equal(limits.signedFrames, Object.keys(binding).length + 1);
    for (const member of Object.keys(binding)) {
      const { [member]: _, ...missing } = binding;
      assert.equal(validate(missing), false, `without ${member}`);
    }
    for (const change of [
      { protocolVersion: 4 },
      { origin: `${binding.origin}/` },
      { origin: "https://mdm.example.test:443" },
      { deviceAuthorityVersion: 0 },
      { approvalSource: "imported" },
      { homebrewPrefix: "/srv/homebrew" },
      { deviceIdentityCustodyClass: "software-unattested" },
    ])
      assert.equal(validate({ ...binding, ...change }), false, JSON.stringify(change));
  }
  const [macos, linux] = vectors.cases.map((item) => item.binding);
  for (const member of ["platform", "deviceIdentityCustody", "homebrewPrefix"])
    assert.equal(validate({ ...linux, [member]: macos[member] }), false, `crossed ${member}`);
});
