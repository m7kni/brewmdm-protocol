import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("catalogue-limits.v1.json");
const vectors = read("../vectors/managed-catalogue-v4.json");
const v3Vectors = read("../vectors/managed-catalogue-v3.json");

function validators() {
  const schemas = [1, 2, 3, 4].map((version) => read(`managed-catalogue.v${version}.schema.json`));
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  ajv.addSchema(read("catalogue-request.v1.schema.json"));
  for (const schema of schemas) ajv.addSchema(schema);
  const [, , v3, v4] = schemas.map(
    (schema) => (record, value) => ajv.compile({ $ref: `${schema.$id}#/$defs/${record}` })(value),
  );
  return { v3, v4 };
}

// What a v3 reader is given for the same row.
function withoutInstallState({ installState: _state, installedVersion: _version, ...row }) {
  return row;
}

test("managed catalogue v4 records are distinct from v3", () => {
  const { v3, v4 } = validators();
  for (const record of ["queryRequest", "queryResponse"]) {
    assert.equal(v4(record, vectors[record]), true, record);
    assert.equal(v3(record, vectors[record]), false, `v4 ${record} as v3`);
    assert.equal(v4(record, v3Vectors[record]), false, `v3 ${record} as v4`);
  }
});

test("a v4 item adds only its install state to the v3 item", () => {
  const { v3, v4 } = validators();
  const { items, storeItems } = vectors.queryResponse;
  for (const [record, rows] of [
    ["item", items],
    ["storeItem", storeItems],
  ]) {
    for (const row of rows) {
      assert.equal(v4(record, row), true, row.itemId);
      // An older agent's page can never carry the new members.
      assert.equal(v3(record, row), false, row.itemId);
      assert.equal(v3(record, withoutInstallState(row)), true, row.itemId);
    }
  }
});

test("managed catalogue v4 cases match the schema and the limits manifest", () => {
  const { v4 } = validators();
  const versionBytes = (value) => Buffer.byteLength(value.installedVersion ?? "", "utf8");
  const names = new Set();
  for (const { name, record, value, outcome, refusedBy } of vectors.cases) {
    assert.ok(!names.has(name), `duplicate case ${name}`);
    names.add(name);
    assert.ok(["accept", "refuse"].includes(outcome), name);
    assert.equal(outcome === "refuse", ["schema", "limits"].includes(refusedBy), name);
    const structural = v4(record, value);
    assert.equal(structural, refusedBy !== "schema", `${name}: schema`);
    if (structural) {
      const fits = versionBytes(value) <= limits.managedTextUtf8BytesMaximum;
      assert.equal(fits, outcome === "accept", `${name}: limits`);
    }
  }
  const lengths = (outcome) =>
    vectors.cases
      .filter((entry) => entry.outcome === outcome && entry.refusedBy !== "schema")
      .map(({ value }) => versionBytes(value));
  assert.ok(lengths("accept").includes(limits.managedTextUtf8BytesMaximum));
  assert.ok(lengths("refuse").includes(limits.managedTextUtf8BytesMaximum + 1));
});

test("the largest managed catalogue v4 page fits its raw response frame with escaped text", () => {
  const { v4 } = validators();
  const text = (bytes) => "<".repeat(bytes);
  const timestamp = "2026-01-01T12:30:00.123456789Z";
  const version = text(limits.managedTextUtf8BytesMaximum);
  const reason = text(limits.rejectionReasonUtf8BytesMaximum);
  const appStoreId = "9".repeat(limits.managedAppStoreIdUtf8BytesMaximum);
  const largest = {
    displayName: version,
    installState: "update-available",
    installedVersion: version,
    requestAvailable: false,
    description: text(limits.managedDescriptionUtf8BytesMaximum),
    category: text(limits.managedCategoryUtf8BytesMaximum),
    iconPng: "A".repeat(Math.ceil(limits.managedIconPngBytesMaximum / 3) * 4),
  };
  const times = { requestedAt: timestamp, stateAt: timestamp, reason };
  const [item] = vectors.queryResponse.items;
  const [storeItem] = vectors.queryResponse.storeItems;
  const largestItem = {
    ...item,
    ...largest,
    approval: "not-required",
    targetVersion: version,
    request: { ...item.request, ...times, targetVersion: version, state: "rejected" },
  };
  const largestStoreItem = {
    ...storeItem,
    ...largest,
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
    assert.equal(v4("queryResponse", JSON.parse(frame(page))), true);
    assert.ok(size(page) <= limits.managedPageV4ResponseBytesMaximum, `${size(page)} bytes`);
  }
  // So no mixed page is larger than a page of packages.
  assert.ok(size(largestStoreItem) < size(largestItem));
});
