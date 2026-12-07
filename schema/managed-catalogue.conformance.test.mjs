import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import Ajv2020 from "ajv/dist/2020.js";

const read = (path) => JSON.parse(readFileSync(new URL(path, import.meta.url), "utf8"));
const limits = read("catalogue-limits.v1.json");
const vectors = read("../vectors/managed-catalogue-v1.json");

function validators() {
  const schema = read("managed-catalogue.v1.schema.json");
  const ajv = new Ajv2020({ strict: true, allErrors: true });
  ajv.addSchema(read("catalogue-request.v1.schema.json"));
  ajv.addSchema(schema);
  return Object.fromEntries(
    Object.keys(vectors).map((packet) => [
      packet,
      ajv.compile({ $ref: `${schema.$id}#/$defs/${packet}` }),
    ]),
  );
}

function accepts(validate, value) {
  assert.equal(validate(value), true, JSON.stringify(validate.errors));
}

test("managed catalogue records are distinct by route and direction", () => {
  const validate = validators();
  for (const [packet, sample] of Object.entries(vectors)) {
    for (const [direction, check] of Object.entries(validate)) {
      assert.equal(check(sample), direction === packet, `${packet} as ${direction}`);
    }
  }
  const { itemId, offerId, revisionId } = vectors.queryResponse.items[0];
  assert.deepEqual(
    { itemId, offerId, revisionId },
    Object.fromEntries(
      ["itemId", "offerId", "revisionId"].map((key) => [key, vectors.selectionRequest[key]]),
    ),
  );
  assert.deepEqual(vectors.queryResponse.items[0].request, vectors.selectionResult.request);
});

test("managed catalogue distinguishes omitted query fields from null response fields", () => {
  const { queryRequest, queryResponse, selectionRequest, selectionResult } = validators();
  const { schemaVersion, localUser } = vectors.queryRequest;
  accepts(queryRequest, { schemaVersion, localUser });
  accepts(queryRequest, { schemaVersion, localUser, search: "   " });
  const cursor = vectors.queryResponse.nextCursor;
  assert.equal(Buffer.byteLength(cursor, "utf8"), limits.managedCursorUtf8Bytes);
  accepts(queryRequest, { ...vectors.queryRequest, cursor });
  for (const invalid of ["", null, "+/==", `${cursor}\n`]) {
    assert.equal(queryRequest({ ...vectors.queryRequest, cursor: invalid }), false);
  }
  assert.equal(queryRequest({ ...vectors.queryRequest, search: null }), false);
  assert.equal(queryRequest({ ...vectors.queryRequest, pageSize: 1 }), false);
  assert.equal(queryRequest({ ...vectors.queryRequest, schemaVersion: 0 }), false);
  accepts(queryResponse, { schemaVersion, items: [], nextCursor: null });
  assert.equal(queryResponse({ schemaVersion, items: [] }), false);
  assert.equal(queryResponse({ schemaVersion, items: null, nextCursor: null }), false);
  const withoutRequest = structuredClone(vectors.queryResponse);
  delete withoutRequest.items[0].request;
  assert.equal(queryResponse(withoutRequest), false);
  const withoutRevision = { ...vectors.selectionRequest };
  delete withoutRevision.revisionId;
  assert.equal(selectionRequest(withoutRevision), false);
  assert.equal(selectionResult({ ...vectors.selectionResult, request: null }), false);
  const rejected = { ...vectors.selectionResult.request, state: "rejected" };
  assert.equal(selectionResult({ schemaVersion, request: rejected }), false);
  assert.equal(
    selectionResult({ schemaVersion, request: { ...rejected, reason: "Not approved\n" } }),
    false,
  );
  accepts(selectionResult, { schemaVersion, request: { ...rejected, reason: "Not approved" } });
});

test("managed catalogue responses exclude private correlation data", () => {
  const { queryResponse, selectionResult } = validators();
  const page = vectors.queryResponse;
  const [row] = page.items;
  for (const key of [
    "localUser",
    "localUid",
    "ownerId",
    "deviceId",
    "enrolmentId",
    "deliveryId",
    "decidedByUserId",
    "correlationAuthor",
  ]) {
    assert.equal(queryResponse({ ...page, items: [{ ...row, [key]: null }] }), false, key);
    assert.equal(
      queryResponse({ ...page, items: [{ ...row, request: { ...row.request, [key]: null } }] }),
      false,
      key,
    );
    assert.equal(
      selectionResult({ ...vectors.selectionResult, request: { ...row.request, [key]: null } }),
      false,
      key,
    );
  }
});

test("maximum managed catalogue page fits the raw response frame with escaped text", () => {
  const { queryResponse } = validators();
  const text = "<".repeat(limits.managedTextUtf8BytesMaximum);
  const reason = "<".repeat(limits.rejectionReasonUtf8BytesMaximum);
  const timestamp = "2026-01-01T12:30:00.123456789Z";
  const page = {
    ...vectors.queryResponse,
    items: Array.from({ length: limits.managedPageSizeMaximum }, (_, index) => {
      const row = vectors.queryResponse.items[0];
      const itemId = `11111111-1111-4111-8111-${String(index).padStart(12, "0")}`;
      return {
        ...row,
        itemId,
        displayName: text,
        targetVersion: text,
        approval: "not-required",
        request: {
          ...row.request,
          itemId,
          targetVersion: text,
          state: "rejected",
          reason,
          requestedAt: timestamp,
          stateAt: timestamp,
        },
      };
    }),
  };
  // Go's JSON encoder can use a six-byte escape for each byte of admitted text.
  const frame = `${JSON.stringify(page).replaceAll("<", "\\u003c")}\n`;
  accepts(queryResponse, JSON.parse(frame));
  assert.ok(Buffer.byteLength(frame, "utf8") <= limits.managedPageResponseBytesMaximum);
});
