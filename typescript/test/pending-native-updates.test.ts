import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { expect, test } from "vitest";

import { catalogueLimitsV1 } from "../src/catalogue-generated.js";
import { companionNoticesLimitsV1 } from "../src/companion-notices-generated.js";
import {
  decodeCompanionNoticesQueryRequestV1,
  decodeCompanionNoticesQueryResponseV1,
  decodeCompanionNoticesReceiptRequestV1,
  decodeCompanionNoticesReceiptResponseV1,
  decodePendingNativeUpdatesResponseV1,
} from "../src/index.js";

const read = (name: string): unknown =>
  JSON.parse(readFileSync(new URL(`../../vectors/${name}.json`, import.meta.url), "utf8"));
const vectors = read("pending-native-updates-v1") as {
  valid: Record<"known" | "prefix" | "knownEmpty" | "incompleteEmpty", string>;
  invalid: { id: string; anchor: string; replacement?: string; withHex?: string }[];
};
const notices = read("companion-notices-v1") as { valid: Record<string, unknown> };
const legacy = {
  queryRequest: decodeCompanionNoticesQueryRequestV1,
  queryResponse: decodeCompanionNoticesQueryResponseV1,
  receiptRequest: decodeCompanionNoticesReceiptRequestV1,
  receiptResponse: decodeCompanionNoticesReceiptResponseV1,
};
const utf8 = (raw: string) => Buffer.from(raw, "utf8");
const decode = decodePendingNativeUpdatesResponseV1;

test("accepts the exact packet only when the pending native updates reader is selected", () => {
  for (const [name, raw] of Object.entries(vectors.valid)) {
    expect(decode(utf8(raw)), name).toStrictEqual(JSON.parse(raw));
    for (const [direction, readPacket] of Object.entries(legacy)) {
      expect(() => readPacket(utf8(raw)), `${name} as ${direction}`).toThrow();
    }
  }
  for (const [direction, readPacket] of Object.entries(legacy)) {
    const bytes = utf8(JSON.stringify(notices.valid[direction]));
    expect(() => readPacket(bytes), direction).not.toThrow();
    expect(() => decode(bytes), direction).toThrow();
  }
  const complete = decode(utf8(vectors.valid.known));
  const prefix = decode(utf8(vectors.valid.prefix));
  expect(complete.state).toBe("known");
  expect(prefix.state).toBe("incomplete");
  expect(prefix.updates).toStrictEqual(complete.updates.slice(0, 1));
  expect(complete.updates[0]?.title).toBe("Synthetic <App> 😀 e\u0301");
  expect(decode(utf8(vectors.valid.knownEmpty))).toMatchObject({ state: "known", updates: [] });
  expect(decode(utf8(vectors.valid.incompleteEmpty))).toMatchObject({
    state: "incomplete",
    updates: [],
  });
});

test("refuses shared original byte mutations without repairing them", () => {
  const raw = utf8(vectors.valid.known);
  for (const sample of vectors.invalid) {
    const anchor = utf8(sample.anchor);
    const offset = raw.indexOf(anchor);
    expect(offset, sample.id).toBeGreaterThanOrEqual(0);
    expect(raw.indexOf(anchor, offset + anchor.length), sample.id).toBe(-1);
    const replacement =
      sample.withHex === undefined
        ? utf8(sample.replacement ?? "")
        : Buffer.from(sample.withHex, "hex");
    expect(replacement.equals(anchor), sample.id).toBe(false);
    const bytes = Buffer.concat([
      raw.subarray(0, offset),
      replacement,
      raw.subarray(offset + anchor.length),
    ]);
    expect(() => decode(bytes), sample.id).toThrow();
  }
});

test("reuses the existing row, response and catalogue UTF-8 byte bounds", () => {
  const raw = vectors.valid.prefix;
  const bounded = raw.padEnd(companionNoticesLimitsV1.responseBytes, " ");
  expect(() => decode(utf8(bounded))).not.toThrow();
  expect(() => decode(utf8(`${bounded}\n`))).toThrow();
  const cap = catalogueLimitsV1.managedTextUtf8BytesMaximum;
  const text = "é".repeat(Math.floor(cap / 2)) + "a".repeat(cap % 2);
  for (const anchor of [String.raw`Synthetic <App> \ud83d\ude00 e\u0301`, "2.0 (candidate 1)"]) {
    expect(raw.includes(anchor)).toBe(true);
    expect(() => decode(utf8(raw.replace(anchor, text)))).not.toThrow();
    expect(() => decode(utf8(raw.replace(anchor, `${text}a`)))).toThrow();
  }
  const packet = decode(utf8(raw));
  const maximum = companionNoticesLimitsV1.deviceChanges;
  const rows = Array.from({ length: maximum + 1 }, (_, i) => ({
    ...packet.updates[0],
    itemId: `11111111-1111-4111-8111-${String(i).padStart(12, "0")}`,
  }));
  expect(() =>
    decode(utf8(JSON.stringify({ ...packet, updates: rows.slice(0, maximum) }))),
  ).not.toThrow();
  expect(() => decode(utf8(JSON.stringify({ ...packet, updates: rows })))).toThrow();
});
