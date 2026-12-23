import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));

function compile(file) {
  assert.ok(existsSync(new URL(file, import.meta.url)), `missing ${file}`);
  const ajv = new Ajv2020({ strict: true });
  const legacy = ajv.compile(read("./device-enrollment.v2.schema.json"));
  return { validate: ajv.compile(read(file)), legacy };
}

test("pre-authorised initiation v3 declares a complete platform and custody row", () => {
  const file = "./device-enrollment-preauthorized-initiation.v3.schema.json";
  const { validate, legacy } = compile(file);
  const vectors = read("../vectors/valid/device-enrollment-preauthorized-initiation-v3.json");
  assert.equal(vectors.schemaId, read(file).$id);
  const digest = (text) =>
    createHash("sha256").update(`${vectors.domain}\0${text}`).digest("base64url");
  for (const item of vectors.cases) {
    const value = JSON.parse(item.raw);
    assert.equal(validate(value), true, JSON.stringify(validate.errors));
    assert.equal(legacy(value), false, `${item.name}: v2 must refuse v3`);
    assert.equal(digest(item.canonicalJson), item.bodyDigest);

    // A v2 claim stays valid without a platform, and is refused with one.
    const v2 = JSON.parse(item.v2Raw);
    assert.equal(legacy(v2), true, JSON.stringify(legacy.errors));
    assert.equal(validate(v2), false, `${item.name}: v3 must refuse v2`);
    assert.equal(legacy({ ...v2, platform: "macos" }), false);
    const { platform, deviceIdentityCustody, ...projection } = JSON.parse(item.canonicalJson);
    assert.equal(platform, value.platform);
    assert.equal(deviceIdentityCustody, value.deviceIdentityCustody);
    assert.equal(digest(JSON.stringify(projection)), item.v2BodyDigest);
  }
  const linux = vectors.cases.find((item) => item.name === "linux");
  for (const { from, to, decoderOnly } of vectors.refusals) {
    assert.equal(linux.raw.split(from).length, 2, `${from} must match once`);
    if (!decoderOnly)
      assert.equal(validate(JSON.parse(linux.raw.replace(from, () => to))), false, to);
  }
});

test("Linux signer purposes are closed and take their frame counts from limits files", () => {
  const file = "./linux-signer-purpose.v1.schema.json";
  const { validate } = compile(file);
  const vectors = read("../vectors/valid/linux-signer-purposes-v1.json");
  const schema = read(file);
  assert.equal(vectors.schemaId, schema.$id);
  const rows = schema.oneOf.map((row) =>
    Object.fromEntries(Object.entries(row.properties).map(([key, value]) => [key, value.const])),
  );
  assert.deepEqual(
    rows.map((row) => row.purpose),
    vectors.valid.map((item) => item.purpose),
  );
  for (const [index, row] of rows.entries()) {
    assert.equal(validate(row), true, JSON.stringify(validate.errors));
    const other = rows[(index + 1) % rows.length];
    assert.equal(validate({ ...row, purpose: other.purpose }), false);
    assert.equal(validate({ ...row, firstFrame: other.firstFrame }), false);
    const bytes = Buffer.from(vectors.valid[index].signedBytesHex, "hex");
    const frames = [];
    for (let offset = 0; offset < bytes.length; ) {
      const end = offset + 2 + bytes.readUInt16BE(offset);
      frames.push(bytes.subarray(offset + 2, end));
      offset = end;
    }
    assert.equal(frames[0].toString("utf8"), row.firstFrame);
    assert.equal(frames.length, read(`./${row.limitsFile}`)[row.frameCountMember]);
  }
  for (const purpose of vectors.unlisted)
    assert.equal(validate({ ...rows[0], purpose }), false, purpose);
});
