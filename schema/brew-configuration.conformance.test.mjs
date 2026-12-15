import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(`../${path}`, import.meta.url), "utf8"));
const corpus = read("vectors/brew-configuration-v2.json");
const limits = read("schema/brew-configuration-v2-limits.v1.json");
const schemaV1 = read("schema/brew-configuration.v1.schema.json");
const schemaV2 = read("schema/brew-configuration.v2.schema.json");
const ajv = new Ajv2020({ strict: true, allErrors: true }).addFormat("date-time", (value) => {
  // The schema pattern handles time and offset syntax. Check the exact written calendar day.
  const [year, month, day] = value.slice(0, 10).split("-").map(Number);
  const date = new Date(0);
  date.setUTCFullYear(year, month - 1, day);
  return (
    date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day
  );
});
const validateV1 = ajv.compile(schemaV1);
const validateV2 = ajv.compile(schemaV2);
const validateV3 = ajv.compile(read("schema/brew-configuration.v3.schema.json"));

test("v2 validates the configured vocabulary and keeps v1 closed", () => {
  for (const [name, raw] of Object.entries(corpus.valid)) {
    const value = JSON.parse(raw);
    assert.equal(validateV2(value), true, `${name}: ${JSON.stringify(validateV2.errors)}`);
    assert.equal(validateV1(value), false, `v1 accepted ${name}`);
  }
  for (const [name, raw] of Object.entries(corpus.invalid)) {
    assert.equal(validateV2(JSON.parse(raw)), false, name);
  }
  assert.equal(validateV1(JSON.parse(corpus.invalid["v1-with-opt-in"])), false);
  const legacy = read("vectors/valid/brew-configuration-v1.json");
  assert.equal(validateV1(legacy), true);
  assert.equal(validateV2(legacy), false);
  const full = JSON.parse(corpus.valid["true-at-capacity"]);
  assert.equal(full.settings.length, limits.maximumSettingRecords);
  assert.equal(full.revision, limits.maximumRevision);
  full.settings.push({ ...full.settings[0], value: false });
  assert.equal(validateV2(full), false);
  assert.ok(validateV2.errors.some(({ keyword }) => keyword === "maxItems"));
});

test("v3 permits only a non-empty public-literal proxy block on the inherited document", () => {
  const v3 = read("vectors/brew-configuration-v3.json");
  for (const [name, raw] of Object.entries(v3.valid)) {
    const value = JSON.parse(raw);
    assert.equal(validateV3(value), true, `${name}: ${JSON.stringify(validateV3.errors)}`);
    assert.equal(validateV2(value), false, `v2 accepted ${name}`);
  }
  for (const [name, raw] of Object.entries(v3.invalid)) {
    assert.equal(validateV3(JSON.parse(raw)), false, name);
  }
  const proxyLimits = read("schema/brew-configuration-v3-limits.v1.json");
  const full = JSON.parse(v3.valid["all-at-capacity"]);
  const v2 = JSON.parse(corpus.valid["true-at-capacity"]);
  assert.deepEqual(full.settings, v2.settings);
  assert.equal(full.revision, v2.revision);
  assert.equal(Buffer.byteLength(full.proxy.no_proxy), proxyLimits.maximumProxyValueBytes);
  assert.ok(Buffer.byteLength(v3.valid["all-at-capacity"]) < limits.outerIngressBytes);
});
