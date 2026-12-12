import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("catalogue-limits.v1.json");
const vectors = read("../vectors/managed-catalogue-v2.json");
const v1Vectors = read("../vectors/managed-catalogue-v1.json");
const presentation = ["description", "category", "iconPng"];
const pngSignature = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

function validators() {
  const v1 = read("managed-catalogue.v1.schema.json");
  const v2 = read("managed-catalogue.v2.schema.json");
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  ajv.addSchema(read("catalogue-request.v1.schema.json"));
  ajv.addSchema(v1);
  ajv.addSchema(v2);
  const compile = (schema, packet) => ajv.compile({ $ref: `${schema.$id}#/$defs/${packet}` });
  const packets = ["queryRequest", "queryResponse", "item"];
  return {
    v1: Object.fromEntries(packets.map((packet) => [packet, compile(v1, packet)])),
    v2: Object.fromEntries(packets.map((packet) => [packet, compile(v2, packet)])),
  };
}

function accepts(validate, value) {
  assert.equal(validate(value), true, JSON.stringify(validate.errors));
}

// The limits a strict decoder applies after the structural schema. Every bound comes from
// catalogue-limits.v1.json, so a vector that drifts from the manifest fails here.
function presentationVerdict(value) {
  for (const [key, limit] of [
    ["description", limits.managedDescriptionUtf8BytesMaximum],
    ["category", limits.managedCategoryUtf8BytesMaximum],
  ]) {
    if (key in value && Buffer.byteLength(value[key], "utf8") > limit) return "limits";
  }
  if (!("iconPng" in value)) return "accept";
  const png = Buffer.from(value.iconPng, "base64");
  if (png.length > limits.managedIconPngBytesMaximum) return "limits";
  if (png.length < 24 || !png.subarray(0, 8).equals(pngSignature)) return "content";
  if (png.toString("latin1", 12, 16) !== "IHDR") return "content";
  const [width, height] = [png.readUInt32BE(16), png.readUInt32BE(20)];
  if (width === 0 || height === 0) return "content";
  const dimension = limits.managedIconDimensionPixelsMaximum;
  return width > dimension || height > dimension ? "limits" : "accept";
}

test("managed catalogue v2 query records are distinct from v1 by schema version", () => {
  const { v1, v2 } = validators();
  for (const packet of ["queryRequest", "queryResponse"]) {
    accepts(v2[packet], vectors[packet]);
    assert.equal(v1[packet](vectors[packet]), false, `v2 ${packet} as v1`);
    assert.equal(v2[packet](v1Vectors[packet]), false, `v1 ${packet} as v2`);
    assert.equal(v2[packet]({ ...vectors[packet], schemaVersion: 1 }), false, packet);
  }
  assert.equal(v2.queryRequest(vectors.queryResponse), false);
  assert.equal(v2.queryResponse(vectors.queryRequest), false);
});

test("managed catalogue v1 stays closed to presentation and category", () => {
  const { v1 } = validators();
  const [row] = vectors.queryResponse.items;
  for (const key of presentation) {
    const item = { ...v1Vectors.queryResponse.items[0], [key]: row[key] };
    assert.equal(v1.item(item), false, key);
    assert.equal(v1.queryResponse({ ...v1Vectors.queryResponse, items: [item] }), false, key);
  }
  const category = { ...v1Vectors.queryRequest, category: vectors.queryRequest.category };
  assert.equal(v1.queryRequest(category), false);
});

test("managed catalogue v2 vectors cover present and absent presentation", () => {
  const { v2 } = validators();
  const [present, absent] = vectors.queryResponse.items;
  for (const key of presentation) {
    assert.equal(typeof present[key], "string", key);
    assert.equal(key in absent, false, key);
  }
  assert.equal(presentationVerdict(present), "accept");
  assert.equal(presentationVerdict(absent), "accept");
  const { schemaVersion, localUser } = vectors.queryRequest;
  accepts(v2.queryRequest, { schemaVersion, localUser });
  accepts(v2.queryResponse, { schemaVersion, items: [], nextCursor: null });
  assert.equal(v2.queryResponse({ schemaVersion, items: [] }), false);
  // The v1 request summary and its rules carry over unchanged.
  const rejected = { ...present.request, state: "rejected" };
  assert.equal(v2.item({ ...present, request: rejected }), false);
  accepts(v2.item, { ...present, request: { ...rejected, reason: "Not approved" } });
});

test("managed catalogue v2 cases match the schema and the limits manifest", () => {
  const { v2 } = validators();
  const names = new Set();
  for (const { name, record, value, outcome, refusedBy } of vectors.cases) {
    assert.ok(!names.has(name), `duplicate case ${name}`);
    names.add(name);
    assert.ok(["accept", "refuse"].includes(outcome), name);
    assert.equal(outcome === "refuse", ["schema", "limits", "content"].includes(refusedBy), name);
    const structural = v2[record](value);
    assert.equal(structural, outcome === "accept" || refusedBy !== "schema", `${name}: schema`);
    if (structural) {
      assert.equal(presentationVerdict(value), outcome === "accept" ? "accept" : refusedBy, name);
    }
  }
});

test("managed catalogue v2 cases sit on each bound and one past it", () => {
  const bounded = vectors.cases.filter(
    ({ outcome, refusedBy }) => outcome === "accept" || refusedBy === "limits",
  );
  const members = (record, key, outcome) =>
    bounded
      .filter((entry) => entry.record === record && entry.outcome === outcome && key in entry.value)
      .map(({ value }) => value[key]);
  for (const [record, key, limit] of [
    ["queryRequest", "category", limits.managedCategoryUtf8BytesMaximum],
    ["item", "category", limits.managedCategoryUtf8BytesMaximum],
    ["item", "description", limits.managedDescriptionUtf8BytesMaximum],
  ]) {
    const bytes = (outcome) =>
      members(record, key, outcome).map((value) => Buffer.byteLength(value, "utf8"));
    assert.ok(bytes("accept").includes(limit), `${record}.${key} at the limit`);
    assert.ok(bytes("refuse").includes(limit + 1), `${record}.${key} over the limit`);
  }
  const icons = (outcome) =>
    members("item", "iconPng", outcome).map((value) => Buffer.from(value, "base64"));
  const sizes = (outcome) => icons(outcome).map((png) => png.length);
  const sides = (outcome) =>
    icons(outcome).map((png) => Math.max(png.readUInt32BE(16), png.readUInt32BE(20)));
  assert.ok(sizes("accept").includes(limits.managedIconPngBytesMaximum));
  assert.ok(sizes("refuse").includes(limits.managedIconPngBytesMaximum + 1));
  assert.ok(sides("accept").includes(limits.managedIconDimensionPixelsMaximum));
  assert.ok(sides("refuse").includes(limits.managedIconDimensionPixelsMaximum + 1));
  // One byte over the PNG limit encodes to the same base64 length as the limit itself, so an
  // encoded-length check alone cannot enforce the bound.
  const encodedLength = (outcome, size) =>
    members("item", "iconPng", outcome).find(
      (value) => Buffer.from(value, "base64").length === size,
    ).length;
  assert.equal(
    encodedLength("refuse", limits.managedIconPngBytesMaximum + 1),
    encodedLength("accept", limits.managedIconPngBytesMaximum),
  );
});

test("maximum managed catalogue v2 page fits its raw response frame with escaped text", () => {
  const { v2 } = validators();
  const text = (bytes) => "<".repeat(bytes);
  const timestamp = "2026-01-01T12:30:00.123456789Z";
  const icon = "A".repeat(Math.ceil(limits.managedIconPngBytesMaximum / 3) * 4);
  const row = vectors.queryResponse.items[0];
  const page = {
    ...vectors.queryResponse,
    items: Array.from({ length: limits.managedPageSizeMaximum }, (_, index) => {
      const itemId = `11111111-1111-4111-8111-${String(index).padStart(12, "0")}`;
      return {
        ...row,
        itemId,
        displayName: text(limits.managedTextUtf8BytesMaximum),
        targetVersion: text(limits.managedTextUtf8BytesMaximum),
        approval: "not-required",
        description: text(limits.managedDescriptionUtf8BytesMaximum),
        category: text(limits.managedCategoryUtf8BytesMaximum),
        iconPng: icon,
        request: {
          ...row.request,
          itemId,
          targetVersion: text(limits.managedTextUtf8BytesMaximum),
          state: "rejected",
          reason: text(limits.rejectionReasonUtf8BytesMaximum),
          requestedAt: timestamp,
          stateAt: timestamp,
        },
      };
    }),
  };
  // Go's JSON encoder can use a six-byte escape for each byte of admitted text.
  const frame = `${JSON.stringify(page).replaceAll("<", "\\u003c")}\n`;
  accepts(v2.queryResponse, JSON.parse(frame));
  const bytes = Buffer.byteLength(frame, "utf8");
  assert.ok(bytes <= limits.managedPageV2ResponseBytesMaximum, `${bytes} bytes`);
  assert.ok(bytes > limits.managedPageResponseBytesMaximum, "the v1 frame bound would not fit");
});
