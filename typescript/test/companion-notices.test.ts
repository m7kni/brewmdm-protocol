import { Buffer } from "node:buffer";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { catalogueLimitsV1 } from "../src/catalogue-generated.js";
import {
  decodeCompanionNoticesQueryRequestV1,
  decodeCompanionNoticesQueryResponseV1,
  decodeCompanionNoticesReceiptRequestV1,
  decodeCompanionNoticesReceiptResponseV1,
} from "../src/companion-notices.js";
import {
  type CompanionNoticesQueryRequestV1,
  type CompanionNoticesQueryResponseV1,
  type CompanionNoticesReceiptRequestV1,
  type CompanionNoticesReceiptResponseV1,
  companionNoticesLimitsV1 as limits,
} from "../src/companion-notices-generated.js";
import { deviceAuthenticationLimitsV2 } from "../src/device-authentication-v2-generated.js";
import { commandLimitsV1 } from "../src/operation-generated.js";

type Packets = {
  queryRequest: CompanionNoticesQueryRequestV1;
  queryResponse: CompanionNoticesQueryResponseV1;
  receiptRequest: CompanionNoticesReceiptRequestV1;
  receiptResponse: CompanionNoticesReceiptResponseV1;
};
type Packet = keyof Packets;
type Case = { id: string; packet: Packet };
type MemberCase = Case & { path: (string | number)[]; value?: unknown };
type RawCase = Case & ({ raw: string } | { replaceUtf8: string; withHex: string });

const vectors = JSON.parse(
  readFileSync(new URL("../vectors/companion-notices-v1.json", import.meta.url), "utf8"),
) as {
  valid: Packets;
  invalidMembers: MemberCase[];
  invalidSemantics: MemberCase[];
  invalidRaw: RawCase[];
};
const decode = {
  queryRequest: decodeCompanionNoticesQueryRequestV1,
  queryResponse: decodeCompanionNoticesQueryResponseV1,
  receiptRequest: decodeCompanionNoticesReceiptRequestV1,
  receiptResponse: decodeCompanionNoticesReceiptResponseV1,
};
const { queryRequest, queryResponse, receiptRequest, receiptResponse } = vectors.valid;
const { pendingChanges } = queryResponse;
const message = fixture(queryResponse.messages[0]);
const osUpdate = fixture(pendingChanges.osUpdates[0]);
const operation = fixture(pendingChanges.operations[0]);
const scheduled = fixture(pendingChanges.operations[1]);
const json = (value: unknown) => Buffer.from(JSON.stringify(value));
const queryWith = (change: Partial<typeof pendingChanges>) =>
  json({ ...queryResponse, pendingChanges: { ...pendingChanges, ...change } });
const id = (index: number) => `44444444-4444-4444-8444-${index.toString(16).padStart(12, "0")}`;

function fixture<T>(value: T | undefined): T {
  if (value === undefined) throw new Error("missing companion notices fixture value");
  return value;
}

function mutateMember(entry: MemberCase): unknown {
  const packet = structuredClone(vectors.valid[entry.packet]);
  type Branch = Record<string | number, unknown>;
  const parent = entry.path
    .slice(0, -1)
    .reduce<Branch>((node, key) => node[key] as Branch, packet as unknown as Branch);
  const key = fixture(entry.path.at(-1));
  if (Object.hasOwn(entry, "value")) parent[key] = entry.value;
  else delete parent[key];
  return packet;
}

function rawBytes(entry: RawCase): Uint8Array {
  if ("raw" in entry) return Buffer.from(entry.raw);
  const bytes = json(vectors.valid[entry.packet]);
  const needle = Buffer.from(entry.replaceUtf8);
  const offset = bytes.indexOf(needle);
  expect(offset).toBeGreaterThanOrEqual(0);
  expect(bytes.lastIndexOf(needle)).toBe(offset);
  return Buffer.concat([
    bytes.subarray(0, offset),
    Buffer.from(entry.withHex, "hex"),
    bytes.subarray(offset + needle.length),
  ]);
}

describe("companion notices v1 raw packets", () => {
  const packets = Object.keys(decode) as Packet[];
  it.each(packets)("accepts %s only in its own route and direction", (packet) => {
    const bytes = json(vectors.valid[packet]);
    expect(decode[packet](bytes)).toEqual(vectors.valid[packet]);
    for (const other of packets.filter((other) => other !== packet)) {
      expect(() => decode[other](bytes), other).toThrow();
    }
  });

  it.each([...vectors.invalidMembers, ...vectors.invalidSemantics])("rejects $id", (entry) => {
    expect(() => decode[entry.packet](json(mutateMember(entry)))).toThrow();
  });

  it.each([
    ["queryRequest", []],
    ["queryRequest", ["localUser"]],
    ["queryResponse", []],
    ["queryResponse", ["messages", 0]],
    ["queryResponse", ["pendingChanges"]],
    ["queryResponse", ["pendingChanges", "osUpdates", 0]],
    ["queryResponse", ["pendingChanges", "operations", 0]],
    ["receiptRequest", []],
    ["receiptRequest", ["localUser"]],
    ["receiptResponse", []],
    ["receiptResponse", ["receipt"]],
  ] satisfies [Packet, (string | number)[]][])(
    "rejects an extra member in %s at %j",
    (packet, path) => {
      const sample = mutateMember({
        id: "extra-member",
        packet,
        path: [...path, "extra"],
        value: false,
      });
      expect(() => decode[packet](json(sample))).toThrow();
    },
  );

  it.each(vectors.invalidRaw)("rejects raw $id", (entry) => {
    const bytes = rawBytes(entry);
    expect(() => decode[entry.packet](bytes)).toThrow();
  });

  it.each(packets)("rejects a byte order mark in %s", (packet) => {
    const bytes = Buffer.concat([Buffer.from("efbbbf", "hex"), json(vectors.valid[packet])]);
    expect(() => decode[packet](bytes)).toThrow();
  });

  it.each(["-0", "0.0", "0e0", "00", "+0", '"0"'])(
    "rejects a non-unsigned-integer audit session token %s in either request",
    (token) => {
      for (const [packet, sample] of [
        ["queryRequest", queryRequest],
        ["receiptRequest", receiptRequest],
      ] as const) {
        const valid = { ...sample, localUser: { ...sample.localUser, auditSessionId: 0 } };
        expect(decode[packet](json(valid))).toEqual(valid);
        const bytes = Buffer.from(
          JSON.stringify(valid).replace('"auditSessionId":0', `"auditSessionId":${token}`),
        );
        expect(() => decode[packet](bytes), packet).toThrow();
      }
    },
  );

  it.each([
    ["uid", catalogueLimitsV1.localUserUIDMinimum, catalogueLimitsV1.localUserUIDMaximum],
    [
      "auditSessionId",
      catalogueLimitsV1.localUserAuditSessionIDMinimum,
      catalogueLimitsV1.localUserAuditSessionIDMaximum,
    ],
  ] as const)("enforces both ends of the local-user %s range", (field, min, max) => {
    for (const [packet, sample] of [
      ["queryRequest", queryRequest],
      ["receiptRequest", receiptRequest],
    ] as const) {
      const withValue = (value: number) => ({
        ...sample,
        localUser: { ...sample.localUser, [field]: value },
      });
      expect(decode[packet](json(withValue(min)))).toEqual(withValue(min));
      expect(decode[packet](json(withValue(max)))).toEqual(withValue(max));
      expect(() => decode[packet](json(withValue(min - 1)))).toThrow();
      expect(() => decode[packet](json(withValue(max + 1)))).toThrow();
    }
  });

  it.each(packets)("counts every success or ingress byte including framing in %s", (packet) => {
    const sample = vectors.valid[packet];
    const bytes = json(sample);
    const cap = packet.endsWith("Request")
      ? deviceAuthenticationLimitsV2.authenticationIngressBytes
      : limits.responseBytes;
    const exact = Buffer.concat([
      bytes,
      Buffer.alloc(cap - bytes.length - 1, " "),
      Buffer.from("\n"),
    ]);
    expect(exact.length).toBe(cap);
    expect(decode[packet](exact)).toEqual(sample);
    expect(() => decode[packet](Buffer.concat([exact, Buffer.from(" ")]))).toThrow();
  });

  it.each([
    ["title", limits.titleMaximumCharacters],
    ["body", limits.bodyMaximumCharacters],
    ["deadlineText", limits.deadlineTextMaximumCharacters],
  ] as const)("counts Unicode scalars without normalization in %s", (field, cap) => {
    const withText = (text: string) => ({
      ...queryResponse,
      messages: [{ ...message, [field]: text }],
    });
    const astral = "😀".repeat(cap);
    const decomposed = `${"😀".repeat(cap - 2)}e\u0301`;
    for (const text of [astral, decomposed]) {
      expect(decode.queryResponse(json(withText(text)))).toEqual(withText(text));
      expect(() => decode.queryResponse(json(withText(`${text}\u0301`)))).toThrow();
    }
    // FEFF is not Unicode White_Space. Preserve it and literal markup without interpretation.
    const literal = withText("\uFEFF <b>x</b>");
    expect(decode.queryResponse(json(literal))).toEqual(literal);
    expect(decode.queryResponse(json(withText("\uFEFF")))).toEqual(withText("\uFEFF"));
  });

  it("bounds all three lists independently, including each list at its cap together", () => {
    const messages = Array.from({ length: limits.deviceMessages + 1 }, (_, i) => ({
      ...message,
      id: id(i),
    }));
    const osUpdates = Array.from({ length: limits.deviceChanges + 1 }, (_, i) => ({
      ...osUpdate,
      targetOsVersion: `99.${i}`,
    }));
    const operations = Array.from({ length: limits.deviceChanges + 1 }, (_, i) => ({
      ...operation,
      id: id(i),
      packageIdentity: `example/fixtures/sample-${i}`,
    }));
    const full = {
      ...queryResponse,
      messages: messages.slice(0, limits.deviceMessages),
      pendingChanges: {
        ...pendingChanges,
        osUpdates: osUpdates.slice(0, limits.deviceChanges),
        operations: operations.slice(0, limits.deviceChanges),
      },
    };
    expect(decode.queryResponse(json(full))).toEqual(full);
    for (const sample of [
      { ...full, messages },
      { ...full, pendingChanges: { ...full.pendingChanges, osUpdates } },
      { ...full, pendingChanges: { ...full.pendingChanges, operations } },
    ]) {
      expect(() => decode.queryResponse(json(sample))).toThrow();
    }
  });

  it("requires a qualified package identity within the command byte limit", () => {
    // The prefix uses the catalogue grammar's owner and tap widths, leaving room
    // in the leaf for the byte-cap-only failure.
    const prefix = `${"a".repeat(39)}/${"b".repeat(99)}/`;
    const identity = prefix + "c".repeat(commandLimitsV1.packageIdentityUtf8Bytes - prefix.length);
    expect(
      decode.queryResponse(queryWith({ operations: [{ ...operation, packageIdentity: identity }] }))
        .pendingChanges.operations[0]?.packageIdentity,
    ).toBe(identity);
    for (const packageIdentity of [
      `${identity}c`,
      "example/sample",
      "example/fixtures/☃",
      "example/fixtures/sample\n",
    ]) {
      expect(() =>
        decode.queryResponse(queryWith({ operations: [{ ...operation, packageIdentity }] })),
      ).toThrow();
    }
  });

  it("orders OS deadlines and deduplicates numeric target versions per build", () => {
    const sameTarget = { ...osUpdate, targetOsVersion: `${osUpdate.targetOsVersion}.0.0` };
    const otherBuild = { ...sameTarget, targetBuildVersion: "99A99" };
    const accepted = [osUpdate, otherBuild];
    expect(
      decode.queryResponse(queryWith({ osUpdateState: "unknown", osUpdates: accepted }))
        .pendingChanges.osUpdates,
    ).toEqual(accepted);
    for (const rejected of [
      [osUpdate, sameTarget],
      [...pendingChanges.osUpdates].reverse(),
      [{ ...osUpdate, targetOsVersion: "99.01" }],
      [{ ...osUpdate, targetBuildVersion: "99a99" }],
    ]) {
      expect(() => decode.queryResponse(queryWith({ osUpdates: rejected }))).toThrow();
    }
  });

  it("applies the response budget, not a separate width cap or number conversion, to OS targets", () => {
    const seed = "99.900719925474099";
    const suffix = ".0".repeat(Math.floor(limits.responseBytes / 4));
    const osUpdates = [
      { ...osUpdate, targetOsVersion: `${seed}2${suffix}` },
      { ...osUpdate, targetOsVersion: `${seed}3` },
    ];
    expect(decode.queryResponse(queryWith({ osUpdates })).pendingChanges.osUpdates).toEqual(
      osUpdates,
    );
    expect(() =>
      decode.queryResponse(
        queryWith({ osUpdates: [...osUpdates, { ...osUpdate, targetOsVersion: `${seed}2` }] }),
      ),
    ).toThrow();
  });

  it("compares unequal fraction widths without rounding and rejects invalid Gregorian times", () => {
    const displayedAt = "2032-02-29T12:00:00.1Z";
    const withReceiptTime = (acknowledgedAt: string | null) => ({
      ...receiptResponse,
      receipt: { ...receiptResponse.receipt, displayedAt, acknowledgedAt },
    });
    for (const timestamp of [
      null,
      "2032-02-29T12:00:00.100000000Z",
      "2032-02-29T12:00:00.100000001Z",
    ]) {
      expect(decode.receiptResponse(json(withReceiptTime(timestamp)))).toEqual(
        withReceiptTime(timestamp),
      );
    }
    for (const timestamp of [
      "2032-02-29T12:00:00.099999999Z",
      "2032-02-29T12:00:00.1000000000Z",
      "2032-02-29T12:00:60Z",
      "2032-02-29T12:00:00+00:00",
    ]) {
      expect(() => decode.receiptResponse(json(withReceiptTime(timestamp)))).toThrow();
    }
    for (const deadlineLocal of [
      "0000-02-29T12:00:00",
      "2100-02-29T12:00:00",
      "2032-04-31T12:00:00",
      "2032-02-29T24:00:00",
    ]) {
      expect(() =>
        decode.queryResponse(queryWith({ osUpdates: [{ ...osUpdate, deadlineLocal }] })),
      ).toThrow();
    }
    expect(() =>
      decode.queryResponse(
        queryWith({ operations: [{ ...scheduled, expiresAt: "2032-02-29T12:00:00.000000001Z" }] }),
      ),
    ).toThrow();
  });

  it("keeps an empty unenrolled response separate from malformed or unavailable data", () => {
    const empty = {
      ...queryResponse,
      messages: [],
      pendingChanges: {
        osUpdateState: "not-enrolled",
        osUpdates: [],
        operations: [],
        operationsTruncated: false,
      },
    };
    expect(decode.queryResponse(json(empty))).toEqual(empty);
    expect(() => decode.queryResponse(json(null))).toThrow();
  });
});
