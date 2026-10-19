import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const root = new URL("../", import.meta.url);
const read = (path) => JSON.parse(readFileSync(new URL(path, root), "utf8"));
const policy = () => {
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  return ajv.compile(read("schema/effective-policy.v4.schema.json"));
};
const envelope = () => {
  const section = { admission: "open", allowed: [], required: [], prohibited: [] };
  return {
    schemaId: "urn:brewmdm:protocol:effective-policy:v4",
    protocolVersion: 4,
    instanceId: "00000000-0000-0000-0000-000000000001",
    deviceId: "00000000-0000-0000-0000-000000000002",
    baselineRevision: 1,
    effectiveRevision: 1,
    signingKeyEpoch: 1,
    issuedAt: 1,
    payload: { schemaRevision: "brewmdm.effective-policy/v4", formulae: section, casks: section },
    canonicalPayloadSha256: "A".repeat(43),
    canonicalPayloadLength: 0,
    signatures: [{ epoch: 1, signature: "A".repeat(86) }],
  };
};
const entry = (kind, maximumVersion) => ({
  package: { kind, identity: "homebrew/core/example" },
  maximumVersion,
});

test("v4 schema validates closed ceilings and enforces registry-derived count/text/revision boundaries", () => {
  const validate = policy();
  const limits = read("schema/package-version-order-limits.v1.json");
  const v = envelope();
  assert.equal(validate(v), true, JSON.stringify(validate.errors));
  const check = (entries, expected) => {
    v.payload.versionCeilings = entries;
    assert.equal(validate(v), expected, JSON.stringify(validate.errors));
  };
  check([entry("formula", "01.2_000")], true);
  check([entry("cask", "01.2.0")], true);
  check(
    Array.from({ length: limits.versionCeilingsEntries }, (_, i) => ({
      ...entry("formula", "1"),
      package: { kind: "formula", identity: `homebrew/core/example${i}` },
    })),
    true,
  );
  check(
    Array.from({ length: limits.versionCeilingsEntries + 1 }, () => entry("formula", "1")),
    false,
  );
  check([entry("formula", "9".repeat(limits.comparisonTextUtf8Bytes))], true);
  check([entry("formula", "9".repeat(limits.comparisonTextUtf8Bytes + 1))], false);
  const maximum = String(limits.maximumFormulaRevision);
  check([entry("formula", `1_000${maximum}`)], true);
  check([entry("formula", `1_${BigInt(maximum) + 1n}`)], false);
  for (const revision of [0n, 1n, 9n, 10n, 99n, 100n, BigInt(maximum) - 1n]) {
    check([entry("formula", `1_000${revision}`)], true);
  }
  check([entry("formula", `1_${"9".repeat(limits.comparisonTextUtf8Bytes - 2)}`)], false);
  for (const bad of [
    "",
    "latest",
    "HEAD",
    "HEAD-main",
    "1..2",
    "1.2-alpha",
    "1+build",
    "1,2",
    " 1",
    "1\n",
    "１",
    "1_1_1",
  ])
    check([entry("formula", bad)], false);
  check([entry("cask", "1_0")], false);
  for (const bad of [
    [],
    null,
    [entry("unknown", "1")],
    [{ ...entry("formula", "1"), extra: true }],
    [{ package: { ...entry("formula", "1").package, alias: true }, maximumVersion: "1" }],
    [{ package: entry("formula", "1").package }],
  ])
    check(bad, false);
});

test("v4 inherits v3 definitions and envelope budgets; old policy schemas refuse v4 and ceilings", () => {
  const v4 = read("schema/effective-policy.v4.schema.json");
  const v3 = read("schema/effective-policy.v3.schema.json");
  for (const [name, def] of Object.entries(v3.$defs)) {
    if (name !== "payload") assert.deepEqual(v4.$defs[name], def);
  }
  for (const key of Object.keys(v3.properties)) {
    if (!["schemaId", "protocolVersion"].includes(key))
      assert.deepEqual(v4.properties[key], v3.properties[key]);
  }
  const ajv = new Ajv2020({ strict: true });
  for (const version of [2, 3]) {
    const old = ajv.compile(read(`schema/effective-policy.v${version}.schema.json`));
    assert.equal(old(envelope()), false);
    const disguised = envelope();
    disguised.schemaId = `urn:brewmdm:protocol:effective-policy:v${version}`;
    disguised.protocolVersion = version;
    disguised.payload.schemaRevision = `brewmdm.effective-policy/v${version}`;
    disguised.payload.versionCeilings = [entry("formula", "1")];
    assert.equal(old(disguised), false);
  }
});

test("tagged candidate v2 is disjoint from legacy candidate and reuses authentication UUID/bounds", () => {
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  const auth = read("schema/device-authentication.v2.schema.json");
  ajv.addSchema(auth);
  const validate = ajv.compile(read("schema/reader-capability-candidate.v2.schema.json"));
  const legacy = ajv.compile({ $ref: `${auth.$id}#/$defs/readerCapabilityCandidate` });
  const caps = ["upgrade-safety-reader/v1", "version-ceilings-enforcement/v1"];
  const v = {
    schemaId: "urn:brewmdm:protocol:reader-capability-candidate:v2",
    deviceId: envelope().deviceId,
    keyId: envelope().instanceId,
  };
  assert.equal(validate(v), true);
  assert.equal(legacy(v), false);
  assert.equal(validate({ ...v, readerCapabilities: caps }), true);
  assert.equal(legacy({ deviceId: v.deviceId, keyId: v.keyId }), true);
  assert.equal(
    legacy({ deviceId: v.deviceId, keyId: v.keyId, readerCapabilities: [caps[1]] }),
    false,
  );
  const { schemaId, ...untagged } = v;
  assert.equal(validate(untagged), false);
  for (const change of [
    { schemaId: null },
    { schemaId: "unknown" },
    { extra: true },
    { deviceId: v.deviceId.toUpperCase().replace("2", "A") },
    { readerCapabilities: [] },
    { readerCapabilities: null },
    { readerCapabilities: ["unknown"] },
    { readerCapabilities: [caps[0], caps[0]] },
    {
      readerCapabilities: Array(
        read("schema/device-authentication-limits.v2.json").maximumReaderCapabilities + 1,
      ).fill(caps[0]),
    },
  ])
    assert.equal(validate({ ...v, ...change }), false);
});

test("generation is reproducible and packaged descriptors are identical authoritative inputs", () => {
  execFileSync(
    process.execPath,
    ["typescript/scripts/generate-package-version-order.mjs", "--check"],
    { cwd: root, stdio: "pipe" },
  );
  for (const name of [
    "package-version-order-v1",
    "package-version-order-bytes-v1",
    "package-version-order-utf16-v1",
  ]) {
    assert.equal(
      readFileSync(new URL(`vectors/comparison/${name}.json`, root), "utf8"),
      readFileSync(new URL(`typescript/vectors/${name}.json`, root), "utf8"),
    );
  }
  const vectors = read("vectors/comparison/package-version-order-v1.json");
  for (const v of vectors.cases) {
    assert.equal(typeof v.id, "string");
    assert.equal(typeof v.left, "string");
    assert.equal(typeof v.right, "string");
    assert.ok(["less", "equal", "greater", "incomparable"].includes(v.relation));
    assert.equal(v.reason === "", v.relation !== "incomparable");
  }
  for (const v of read("vectors/comparison/package-version-order-bytes-v1.json").cases) {
    assert.match(v.leftHex, /^(?:[0-9a-f]{2})*$/);
    assert.match(v.rightHex, /^(?:[0-9a-f]{2})*$/);
  }
});
