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
