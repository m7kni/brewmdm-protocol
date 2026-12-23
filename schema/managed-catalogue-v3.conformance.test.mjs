import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("catalogue-limits.v1.json");
const vectors = read("../vectors/managed-catalogue-v3.json");
const v1Vectors = read("../vectors/managed-catalogue-v1.json");
const v2Vectors = read("../vectors/managed-catalogue-v2.json");

function validators() {
  const schemas = [1, 2, 3].map((version) => read(`managed-catalogue.v${version}.schema.json`));
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  ajv.addSchema(read("catalogue-request.v1.schema.json"));
  for (const schema of schemas) ajv.addSchema(schema);
  const [v1, v2, v3] = schemas.map(
    (schema) => (record, value) => ajv.compile({ $ref: `${schema.$id}#/$defs/${record}` })(value),
  );
  return { v1, v2, v3 };
}

function withinLimits(value) {
  const bytes = (text) => Buffer.byteLength(text ?? "", "utf8");
  return (
    bytes(value.appStoreId) <= limits.managedAppStoreIdUtf8BytesMaximum &&
    bytes(value.reason) <= limits.rejectionReasonUtf8BytesMaximum
  );
}

test("managed catalogue v3 records are distinct from v1 and v2", () => {
  const { v1, v2, v3 } = validators();
  for (const record of [
    "queryRequest",
    "queryResponse",
    "storeSelectionRequest",
    "storeSelectionResult",
  ]) {
    assert.equal(v3(record, vectors[record]), true, record);
  }
  for (const record of ["queryRequest", "queryResponse"]) {
    assert.equal(v1(record, vectors[record]), false, `v3 ${record} as v1`);
    assert.equal(v2(record, vectors[record]), false, `v3 ${record} as v2`);
    assert.equal(v3(record, v2Vectors[record]), false, `v2 ${record} as v3`);
  }
});

test("signed packages keep their v2 item and v1 selection", () => {
  const { v1, v2, v3 } = validators();
  assert.deepEqual(vectors.queryResponse.items, v2Vectors.queryResponse.items);
  for (const item of vectors.queryResponse.items) {
    assert.equal(v2("item", item), true);
    assert.equal(v3("storeItem", item), false);
  }
  assert.equal(v1("selectionRequest", v1Vectors.selectionRequest), true);
  assert.equal(v3("storeSelectionRequest", v1Vectors.selectionRequest), false);
  assert.equal(v1("selectionRequest", vectors.storeSelectionRequest), false);
  assert.equal(
    v1("selectionRequest", { ...v1Vectors.selectionRequest, source: "licensed-store" }),
    false,
  );
  // An older agent's page can never carry a store item in either form.
  const [storeItem] = vectors.queryResponse.storeItems;
  const page = v2Vectors.queryResponse;
  assert.equal(v2("queryResponse", { ...page, items: [storeItem] }), false);
  assert.equal(v2("queryResponse", { ...page, storeItems: [] }), false);
});

test("managed catalogue v3 cases match the schema and the limits manifest", () => {
  const { v3 } = validators();
  const names = new Set();
  for (const { name, record, value, outcome, refusedBy } of vectors.cases) {
    assert.ok(!names.has(name), `duplicate case ${name}`);
    names.add(name);
    assert.ok(["accept", "refuse"].includes(outcome), name);
    assert.equal(outcome === "refuse", ["schema", "limits"].includes(refusedBy), name);
    const structural = v3(record, value);
    assert.equal(structural, refusedBy !== "schema", `${name}: schema`);
    if (structural) assert.equal(withinLimits(value), outcome === "accept", `${name}: limits`);
  }
  const lengths = (outcome) =>
    vectors.cases
      .filter((entry) => entry.outcome === outcome && entry.refusedBy !== "schema")
      .map(({ value }) => Buffer.byteLength(value.appStoreId ?? "", "utf8"));
  assert.ok(lengths("accept").includes(limits.managedAppStoreIdUtf8BytesMaximum));
  assert.ok(lengths("refuse").includes(limits.managedAppStoreIdUtf8BytesMaximum + 1));
});

test("the largest managed catalogue v3 page fits its raw response frame with escaped text", () => {
  const { v3 } = validators();
  const text = (bytes) => "<".repeat(bytes);
  const timestamp = "2026-01-01T12:30:00.123456789Z";
  const presentation = {
    description: text(limits.managedDescriptionUtf8BytesMaximum),
    category: text(limits.managedCategoryUtf8BytesMaximum),
    iconPng: "A".repeat(Math.ceil(limits.managedIconPngBytesMaximum / 3) * 4),
  };
  const reason = text(limits.rejectionReasonUtf8BytesMaximum);
  const appStoreId = "9".repeat(limits.managedAppStoreIdUtf8BytesMaximum);
  const version = text(limits.managedTextUtf8BytesMaximum);
  const name = { displayName: text(limits.managedTextUtf8BytesMaximum), requestAvailable: false };
  const [item] = vectors.queryResponse.items;
  const [storeItem] = vectors.queryResponse.storeItems;
  const times = { requestedAt: timestamp, stateAt: timestamp, reason };
  const largestItem = {
    ...item,
    ...name,
    ...presentation,
    approval: "not-required",
    targetVersion: version,
    request: { ...item.request, ...times, targetVersion: version, state: "rejected" },
  };
  const largestStoreItem = {
    ...storeItem,
    ...name,
    ...presentation,
    appStoreId,
    request: { ...storeItem.request, ...times, appStoreId, state: "on-hold" },
  };
  // Go's JSON encoder can use a six-byte escape for each byte of admitted text.
  const frame = (value) => `${JSON.stringify(value).replaceAll("<", "\\u003c")}\n`;
  const size = (value) => Buffer.byteLength(frame(value), "utf8");
  const full = (row) => Array.from({ length: limits.managedPageSizeMaximum }, () => row);
  for (const page of [
    { ...vectors.queryResponse, items: full(largestItem), storeItems: [] },
    { ...vectors.queryResponse, items: [], storeItems: full(largestStoreItem) },
  ]) {
    assert.equal(v3("queryResponse", JSON.parse(frame(page))), true);
    assert.ok(size(page) <= limits.managedPageV3ResponseBytesMaximum, `${size(page)} bytes`);
  }
  // So no mixed page is larger than a page of packages.
  assert.ok(size(largestStoreItem) < size(largestItem));
});
