import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";
const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("policy-application-acknowledgement-limits.v1.json");
const schema = read("policy-application-acknowledgement.v1.schema.json");
const valid = [
  "policy-application-acknowledgement-v1.json",
  "policy-application-acknowledgement-refused-v1.json",
  "policy-application-acknowledgement-failed-v1.json",
].map((name) => read(`../vectors/valid/${name}`));
const invalid = read("../vectors/invalid/policy-application-acknowledgement-v1.json");
const rfc3339 =
  /^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?(?:Z|[+-](\d{2}):(\d{2}))$/u;
const validDateTime = (value) => {
  const match = rfc3339.exec(value);
  if (match === null) return false;
  const year = Number(match[1]);
  const month = Number(match[2]);
  const day = Number(match[3]);
  const hour = Number(match[4]);
  const minute = Number(match[5]);
  const second = Number(match[6]);
  const offsetHour = Number(match[7] ?? "0");
  const offsetMinute = Number(match[8] ?? "0");
  const leap = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = [31, leap ? 29 : 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
  return (
    month >= 1 &&
    month <= 12 &&
    day >= 1 &&
    day <= days[month - 1] &&
    hour <= 23 &&
    minute <= 59 &&
    second <= 59 &&
    offsetHour <= 23 &&
    offsetMinute <= 59
  );
};

test("policy application acknowledgement v1 is closed and conditional", () => {
  const validate = new Ajv2020({ strict: true })
    .addFormat("date-time", validDateTime)
    .compile(schema);
  for (const value of valid) assert.equal(validate(value), true, JSON.stringify(validate.errors));
  assert.equal(invalid.cases.length, 10);
  for (const item of invalid.cases) assert.equal(validate(item.value), false, item.name);
  assert.equal(validate({ ...valid[0], occurredAt: "2026-08-12T10:15:30,123Z" }), false);
  assert.equal(validate({ ...valid[0], occurredAt: "2026-02-30T10:15:30Z" }), false);
  assert.equal(validate({ ...valid[0], occurredAt: "not-a-time" }), false);
  assert.equal(schema.$id, "urn:brewmdm:protocol:policy-application-acknowledgement:v1");
  assert.equal(schema.$defs.safeInteger.maximum, limits.maximumSafeInteger);
  assert.equal(limits.reasonUTF8Bytes, 4096);
});
