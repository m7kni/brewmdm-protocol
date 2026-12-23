import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";

import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const schema = read("operation-output-summary.v1.schema.json");
const vector = JSON.parse(
  readFileSync(
    new URL("../vectors/valid/operation-output-summary-v1.json", import.meta.url),
    "utf8",
  ),
);

function canonicalJson(value) {
  if (
    value === null ||
    typeof value === "boolean" ||
    typeof value === "number" ||
    typeof value === "string"
  ) {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map(canonicalJson).join(",")}]`;
  const entries = Object.entries(value).sort(([left], [right]) =>
    left < right ? -1 : left > right ? 1 : 0,
  );
  return `{${entries
    .map(([key, child]) => `${JSON.stringify(key)}:${canonicalJson(child)}`)
    .join(",")}}`;
}

function isLexicographicallySorted(categories) {
  return categories.every((category, index) => index === 0 || categories[index - 1] < category);
}

function validateSummary(validate, value) {
  return (
    validate(value) &&
    isLexicographicallySorted(value.stdoutCategories) &&
    isLexicographicallySorted(value.stderrCategories)
  );
}

test("OperationOutputSummaryV1 is closed, categorised, and canonically chunked", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);

  assert.equal(validateSummary(validate, vector.summary), true, JSON.stringify(validate.errors));
  assert.equal(canonicalJson(vector.summary), vector.canonicalPayload);
  assert.equal(
    Buffer.from(vector.canonicalPayload, "utf8").toString("utf8"),
    vector.canonicalPayload,
  );

  assert.equal(validateSummary(validate, { ...vector.summary, unexpected: true }), false);
  assert.equal(
    validateSummary(validate, {
      ...vector.summary,
      stdoutCategories: ["warning", "progress-download"],
    }),
    false,
    "summary categories must be lexicographically sorted",
  );
  assert.equal(
    validateSummary(validate, { ...vector.summary, stderrCategories: ["warning", "warning"] }),
    false,
    "summary categories must be unique",
  );
  assert.equal(
    validateSummary(validate, { ...vector.summary, termination: "interrupted" }),
    false,
    "termination must remain closed",
  );
});

test("a missing bottle has its own failure category", () => {
  const validate = new Ajv2020({ allErrors: true, strict: true }).compile(schema);

  assert.equal(
    validateSummary(validate, { ...vector.summary, stderrCategories: ["failure-missing-bottle"] }),
    true,
    JSON.stringify(validate.errors),
  );
});
