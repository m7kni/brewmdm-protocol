import { createHash, createPublicKey, verify } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  buildEffectivePolicySignedBytesV6,
  canonicalizeEffectivePolicyPayloadV6,
  decodeEffectivePolicyTransportV6,
  decodeManagedScriptResultV1,
  type EffectivePolicyBundleV6,
  encodeEffectivePolicyTransportV6,
  encodeManagedScriptResultV1,
  type ManagedScriptV2,
  managedScriptLimitsV1 as limits,
  validateManagedScriptsV2,
  verifyEffectivePolicySignatureV6,
  verifyManagedScriptResultBindingV1,
} from "../src/managed-script.js";

type Path = readonly (string | number)[];
interface PolicyVector {
  publicKey: string;
  bundle: EffectivePolicyBundleV6;
  canonicalPayload: string;
  signatureFrames: string[];
  signedBytesHex: string;
}
interface ContextCase {
  id: string;
  entry: string;
  key: string;
  value?: unknown;
}
interface PolicyCase {
  id: string;
  path: Path;
  value?: unknown;
}
interface ResultCase {
  id: string;
  fixture: string;
  path: Path;
  value?: unknown;
}
interface BindingCase {
  id: string;
  fixture: string;
  key: string;
  value: unknown;
  refusal: string;
}
type Record_ = Record<string, unknown>;

const read = <T>(path: string): T =>
  JSON.parse(readFileSync(new URL("../../" + path, import.meta.url), "utf8")) as T;
const vector = read<PolicyVector>("vectors/valid/effective-policy-v6.json");
const entries = read<Record<string, { scriptId: string }>>(
  "vectors/valid/managed-script-contexts-v2.json",
);
const contextCases = read<ContextCase[]>("vectors/invalid/managed-script-contexts-v2.json");
interface WireCase {
  id: string;
  target: "policy" | "result";
  fixture?: string;
  from: string;
  to: string;
}
const invalidCorpus = read<{ policy: PolicyCase[]; result: ResultCase[]; wire: WireCase[] }>(
  "vectors/invalid/managed-script-v1.json",
);
const bindingCases = read<BindingCase[]>("vectors/invalid/managed-script-result-binding-v1.json");
const resultFixtures = () =>
  read<Record<string, Record_>>("vectors/valid/managed-script-result-v1.json");
const reader = ["managed-scripts-reader/v2"];
const bytes = (value: unknown): Uint8Array => Buffer.from(JSON.stringify(value));
const hex = (value: Uint8Array): string => Buffer.from(value).toString("hex");
const accepts = (action: () => unknown): boolean => {
  try {
    action();
    return true;
  } catch {
    return false;
  }
};

const sorted = (value: unknown): string => {
  if (Array.isArray(value)) return "[" + value.map(sorted).join(",") + "]";
  if (value !== null && typeof value === "object") {
    const record = value as Record_;
    return (
      "{" +
      Object.keys(record)
        .sort()
        .map((key) => JSON.stringify(key) + ":" + sorted(record[key]))
        .join(",") +
      "}"
    );
  }
  return JSON.stringify(value);
};
// Recomputes the payload binding independently, so a refusal cannot come from a stale digest.
function rebind(bundle: Record_): Uint8Array {
  const payload = Buffer.from(sorted(bundle.payload));
  bundle.canonicalPayloadSha256 = createHash("sha256").update(payload).digest("base64url");
  bundle.canonicalPayloadLength = payload.length;
  return bytes(bundle);
}
function setPath(root: unknown, path: Path, value: unknown, remove: boolean): void {
  let node = root as Record_;
  for (const step of path.slice(0, -1)) node = node[step as string] as Record_;
  const last = path[path.length - 1] as string;
  if (remove) delete node[last];
  else node[last] = value;
}
const freshBundle = (): Record_ => structuredClone(vector.bundle) as unknown as Record_;
const scriptsOf = (bundle: Record_): Record_[] =>
  (bundle.payload as { managedScripts: Record_[] }).managedScripts;
const issued = decodeEffectivePolicyTransportV6(bytes(vector.bundle), reader);
const filler = (size: number): string => "é".repeat(Math.floor(size / 2)) + "x".repeat(size % 2);

// A result with the issued revisions, as the device would report them.
function results(): Record<string, Record_> {
  const records = resultFixtures();
  for (const record of Object.values(records)) {
    record.effectiveRevision = issued.effectiveRevision;
    for (const entry of issued.payload.managedScripts ?? [])
      if (entry.scriptId === record.scriptId) record.scriptRevision = entry.scriptRevision;
  }
  return {
    ...records,
    ...read<Record<string, Record_>>("vectors/valid/managed-script-attribute-observations-v1.json"),
  };
}
const decodeResult = (record: unknown) => decodeManagedScriptResultV1(bytes(record));
const binds = (record: unknown, bundle = issued): boolean =>
  accepts(() =>
    verifyManagedScriptResultBindingV1(
      decodeResult(record),
      bundle.instanceId,
      bundle.deviceId,
      bundle,
    ),
  );
const rec = (value: unknown): Record_ => value as Record_;
const required = <T>(value: T | undefined): T => {
  if (value === undefined) throw new Error("missing fixture");
  return value;
};

describe("managed script limits", () => {
  it("comes only from the limits file", () => {
    const defs = read<{ $defs: Record<string, Record<string, number>> }>(
      "schema/managed-script-limits.v1.json",
    ).$defs;
    const pairs: [number, string, string][] = [
      [limits.adminScriptsPerPolicy, "adminCount", "maxContains"],
      [limits.attributeScriptsPerPolicy, "attributeCount", "maxContains"],
      [limits.adminBodyMinimumBytes, "adminBody", "minLength"],
      [limits.adminBodyUTF8Bytes, "adminBody", "maxLength"],
      [limits.attributeBodyMinimumBytes, "attributeBody", "minLength"],
      [limits.attributeBodyUTF8Bytes, "attributeBody", "maxLength"],
      [limits.adminTimeoutMillisecondsMinimum, "adminTimeoutMilliseconds", "minimum"],
      [limits.adminTimeoutMillisecondsMaximum, "adminTimeoutMilliseconds", "maximum"],
      [limits.attributeTimeoutMillisecondsMinimum, "attributeTimeoutMilliseconds", "minimum"],
      [limits.attributeTimeoutMillisecondsMaximum, "attributeTimeoutMilliseconds", "maximum"],
      [limits.adminOutputBytesPerStreamMinimum, "adminOutputBytesPerStream", "minimum"],
      [limits.adminOutputBytesPerStreamMaximum, "adminOutputBytesPerStream", "maximum"],
      [limits.attributeOutputBytesPerStreamMinimum, "attributeOutputBytesPerStream", "minimum"],
      [limits.attributeOutputBytesPerStreamMaximum, "attributeOutputBytesPerStream", "maximum"],
      [limits.adminOutputTextUTF8Bytes, "adminOutputText", "maxLength"],
      [limits.attributeOutputTextUTF8Bytes, "attributeOutputText", "maxLength"],
      [limits.adminIntervalSecondsMinimum, "adminIntervalSeconds", "minimum"],
      [limits.adminIntervalSecondsMaximum, "adminIntervalSeconds", "maximum"],
      [limits.attributeIntervalSecondsMinimum, "attributeIntervalSeconds", "minimum"],
      [limits.attributeIntervalSecondsMaximum, "attributeIntervalSeconds", "maximum"],
      [limits.adminResultIngressBytes, "adminResultIngressBytes", "maximum"],
      [limits.attributeResultIngressBytes, "attributeResultIngressBytes", "maximum"],
      [limits.durationMillisecondsMinimum, "durationMilliseconds", "minimum"],
      [limits.durationMillisecondsMaximum, "durationMilliseconds", "maximum"],
      [limits.exitCodeMinimum, "exitCode", "minimum"],
      [limits.exitCodeMaximum, "exitCode", "maximum"],
      [limits.signalMinimum, "signal", "minimum"],
      [limits.signalMaximum, "signal", "maximum"],
      [limits.attributeStringUTF8Bytes, "attributeString", "maxLength"],
      [limits.attributeIntegerMinimum, "attributeInteger", "minimum"],
      [limits.attributeIntegerMaximum, "attributeInteger", "maximum"],
    ];
    for (const [bound, definition, word] of pairs)
      expect(bound, definition + "." + word).toBe(required(defs[definition])[word]);
  });
});

describe("effective policy v6 shared signed vector", () => {
  it("canonicalises, frames, verifies and round trips", () => {
    expect(issued.payload.managedScripts).toHaveLength(3);
    expect(issued.payload.managedScripts?.[2]?.executionContext).toBe("signed-in-user");
    expect(Buffer.from(canonicalizeEffectivePolicyPayloadV6(issued.payload)).toString()).toBe(
      vector.canonicalPayload,
    );
    const signed = buildEffectivePolicySignedBytesV6(issued, reader);
    expect(hex(signed)).toBe(vector.signedBytesHex);
    const frames: string[] = [];
    for (let at = 0; at < signed.length; ) {
      const length = Buffer.from(signed).readUInt16BE(at);
      frames.push(hex(signed.subarray(at + 2, at + 2 + length)));
      at += 2 + length;
    }
    expect(frames).toEqual(vector.signatureFrames);
    const signature = required(issued.signatures[0]).signature;
    expect(verifyEffectivePolicySignatureV6(vector.publicKey, signature, issued, reader)).toBe(
      true,
    );
    // A separate verification keeps the builder and verifier from agreeing on a wrong preimage.
    const point = Buffer.from(vector.publicKey, "base64url");
    const key = createPublicKey({
      format: "jwk",
      key: {
        kty: "EC",
        crv: "P-256",
        x: point.subarray(1, 33).toString("base64url"),
        y: point.subarray(33).toString("base64url"),
      },
    });
    expect(
      verify(
        "sha256",
        signed,
        { key, dsaEncoding: "ieee-p1363" },
        Buffer.from(signature, "base64url"),
      ),
    ).toBe(true);
    const encoded = encodeEffectivePolicyTransportV6(issued, reader);
    expect(Buffer.from(encoded).toString()).toContain(vector.canonicalPayload);
    expect(decodeEffectivePolicyTransportV6(encoded, reader)).toEqual(issued);
  });

  it("needs the managed scripts v2 reader capability", () => {
    for (const capabilities of [
      [],
      ["managed-scripts-reader/v1"],
      ["managed-tap-trust-reader/v1", "version-ceilings-enforcement/v1"],
    ]) {
      expect(
        accepts(() => decodeEffectivePolicyTransportV6(bytes(vector.bundle), capabilities)),
      ).toBe(false);
      expect(accepts(() => buildEffectivePolicySignedBytesV6(issued, capabilities))).toBe(false);
    }
  });

  it("binds the context to the digest, then to the signature", () => {
    const control = decodeEffectivePolicyTransportV6(rebind(freshBundle()), reader);
    const signature = required(control.signatures[0]).signature;
    expect(verifyEffectivePolicySignatureV6(vector.publicKey, signature, control, reader)).toBe(
      true,
    );
    const changed = freshBundle();
    required(scriptsOf(changed)[2]).executionContext = "coordinator-root";
    expect(accepts(() => decodeEffectivePolicyTransportV6(bytes(changed), reader))).toBe(false);
    const rehashed = decodeEffectivePolicyTransportV6(rebind(changed), reader);
    expect(verifyEffectivePolicySignatureV6(vector.publicKey, signature, rehashed, reader)).toBe(
      false,
    );
  });

  it("refuses every shared invalid entry", () => {
    expect(contextCases.length).toBeGreaterThan(0);
    expect(invalidCorpus.policy.length).toBeGreaterThan(0);
    for (const c of contextCases) {
      const bundle = freshBundle();
      const target = scriptsOf(bundle).find(
        (entry) => entry.scriptId === required(entries[c.entry]).scriptId,
      );
      setPath(required(target), [c.key], c.value, !("value" in c));
      expect(
        accepts(() => decodeEffectivePolicyTransportV6(rebind(bundle), reader)),
        c.id,
      ).toBe(false);
    }
    for (const c of invalidCorpus.policy) {
      const bundle = freshBundle();
      setPath(bundle, c.path, c.value, !("value" in c));
      expect(
        accepts(() => decodeEffectivePolicyTransportV6(rebind(bundle), reader)),
        c.id,
      ).toBe(false);
    }
  });
});

describe("managed scripts v2 apply the limits file bounds", () => {
  const base = (): ManagedScriptV2[] =>
    structuredClone(issued.payload.managedScripts) as ManagedScriptV2[];
  const check = (name: string, accept: boolean, change: (list: ManagedScriptV2[]) => unknown) => {
    const list = base();
    const changed = (change(list) ?? list) as ManagedScriptV2[];
    expect(
      accepts(() => validateManagedScriptsV2(changed)),
      name,
    ).toBe(accept);
  };
  const edit = (index: number, change: (entry: Record_) => void) => (list: ManagedScriptV2[]) => {
    change(required(list[index]) as unknown as Record_);
  };

  it("accepts the shared control", () => {
    expect(accepts(() => validateManagedScriptsV2(base()))).toBe(true);
  });

  it("holds each purpose to its own byte, timeout, output and interval bounds", () => {
    const cases = [
      {
        index: 0,
        purpose: "admin",
        body: limits.adminBodyUTF8Bytes,
        timeout: [limits.adminTimeoutMillisecondsMinimum, limits.adminTimeoutMillisecondsMaximum],
        output: [limits.adminOutputBytesPerStreamMinimum, limits.adminOutputBytesPerStreamMaximum],
        interval: [limits.adminIntervalSecondsMinimum, limits.adminIntervalSecondsMaximum],
      },
      {
        index: 1,
        purpose: "attribute",
        body: limits.attributeBodyUTF8Bytes,
        timeout: [
          limits.attributeTimeoutMillisecondsMinimum,
          limits.attributeTimeoutMillisecondsMaximum,
        ],
        output: [
          limits.attributeOutputBytesPerStreamMinimum,
          limits.attributeOutputBytesPerStreamMaximum,
        ],
        interval: [limits.attributeIntervalSecondsMinimum, limits.attributeIntervalSecondsMaximum],
      },
    ] as const;
    for (const c of cases) {
      const at = c.index;
      const body = (text: string) => edit(at, (entry) => (entry.body = text));
      check(c.purpose + " body at byte limit", true, body(filler(c.body)));
      check(c.purpose + " body over byte limit", false, body(filler(c.body) + "x"));
      check(c.purpose + " empty body", false, body(""));
      check(c.purpose + " body with NUL", false, body("a\u{0}b"));
      check(c.purpose + " body with a lone surrogate", false, body("a\u{d800}b"));
      for (const [name, key, [minimum, maximum]] of [
        ["timeout", "timeoutMilliseconds", c.timeout],
        ["output", "outputBytesPerStream", c.output],
      ] as const) {
        const limit = (value: number) =>
          edit(at, (entry) => ((entry.runLimits as Record_)[key] = value));
        check(c.purpose + " " + name + " minimum", true, limit(minimum));
        check(c.purpose + " " + name + " maximum", true, limit(maximum));
        check(c.purpose + " " + name + " under minimum", false, limit(minimum - 1));
        check(c.purpose + " " + name + " over maximum", false, limit(maximum + 1));
      }
      const recurring = (interval: number) =>
        edit(at, (entry) => (entry.schedule = { kind: "recurring", intervalSeconds: interval }));
      check(c.purpose + " interval minimum", true, recurring(c.interval[0]));
      check(c.purpose + " interval maximum", true, recurring(c.interval[1]));
      check(c.purpose + " interval under minimum", false, recurring(c.interval[0] - 1));
      check(c.purpose + " interval over maximum", false, recurring(c.interval[1] + 1));
      check(
        c.purpose + " recurring without interval",
        false,
        edit(at, (entry) => (entry.schedule = { kind: "recurring" })),
      );
      check(
        c.purpose + " once with interval",
        false,
        edit(at, (entry) => (entry.schedule = { kind: "once", intervalSeconds: c.interval[0] })),
      );
      check(
        c.purpose + " unknown interpreter",
        false,
        edit(at, (entry) => (entry.interpreter = "/fixture/interpreter")),
      );
      check(
        c.purpose + " zero revision",
        false,
        edit(at, (entry) => (entry.scriptRevision = 0)),
      );
      check(c.purpose + " lowercase hex script ID", true, (list) => {
        rec(required(list[at])).scriptId = "1000000a-0000-4000-8000-000000000001";
        return [required(list[at])];
      });
      check(c.purpose + " uppercase script ID", false, (list) => {
        rec(required(list[at])).scriptId = "1000000A-0000-4000-8000-000000000001";
        return [required(list[at])];
      });
    }
  });

  it("fixes each purpose to its own contexts and members", () => {
    check(
      "attribute entry with coordinator-root",
      false,
      edit(1, (entry) => (entry.executionContext = "coordinator-root")),
    );
    check(
      "administrator entry with the service account",
      false,
      edit(0, (entry) => (entry.executionContext = "daemon-non-root")),
    );
    check("administrator entry with an attribute", false, (list) => {
      rec(required(list[0])).attribute = required(list[1]).attribute;
    });
    check(
      "attribute entry without its attribute",
      false,
      edit(1, (entry) => delete entry.attribute),
    );
    check(
      "attribute entry with an unknown value type",
      false,
      edit(1, (entry) => ((entry.attribute as Record_).valueType = "number")),
    );
    check("unsorted", false, (list) => [required(list[1]), required(list[0])]);
    check("duplicate script ID", false, (list) => {
      rec(required(list[1])).scriptId = required(list[0]).scriptId;
    });
    check("empty list", false, () => []);
  });

  it("holds the per-policy counts", () => {
    for (const [template, limit] of [
      [0, limits.adminScriptsPerPolicy],
      [1, limits.attributeScriptsPerPolicy],
    ] as const) {
      const list = (count: number) => (all: ManagedScriptV2[]) =>
        Array.from({ length: count }, (_, n) => ({
          ...structuredClone(required(all[template])),
          scriptId: "50000000-0000-4000-8000-0000000000" + n.toString(16).padStart(2, "0"),
        }));
      const purpose = required(base()[template]).purpose;
      check(purpose + " count at limit", true, list(limit));
      check(purpose + " count over limit", false, list(limit + 1));
    }
  });
});

describe("managed script result v1", () => {
  it("decodes, binds and round trips the shared fixtures", () => {
    const records = results();
    expect(Object.keys(records)).toHaveLength(6);
    for (const [name, record] of Object.entries(records)) {
      const result = decodeResult(record);
      expect(result, name).toEqual(record);
      expect(() =>
        verifyManagedScriptResultBindingV1(result, issued.instanceId, issued.deviceId, issued),
      ).not.toThrow();
      const encoded = encodeManagedScriptResultV1(result);
      expect(decodeManagedScriptResultV1(encoded), name).toEqual(result);
      if (name === "refused")
        expect(Buffer.from(encoded).toString()).toContain('"stdout":null,"stderr":null');
    }
  });

  it("refuses a schema-valid substitution at binding", () => {
    expect(bindingCases.length).toBeGreaterThan(0);
    for (const c of bindingCases) {
      const record = required(results()[c.fixture]);
      record[c.key] = c.value;
      expect(
        accepts(() => decodeResult(record)),
        c.id + " decodes",
      ).toBe(true);
      expect(binds(record), c.id + " binds, want " + c.refusal + " refusal").toBe(false);
    }
    const admin = decodeResult(required(results().admin));
    expect(() =>
      verifyManagedScriptResultBindingV1(
        admin,
        issued.instanceId,
        "30000000-0000-4000-8000-000000000003",
        issued,
      ),
    ).toThrow();
    expect(() =>
      verifyManagedScriptResultBindingV1(admin, issued.instanceId, issued.deviceId, {
        ...issued,
        effectiveRevision: issued.effectiveRevision + 1,
      }),
    ).toThrow();
  });

  it("lets both administrator contexts report their own refusal and no selection", () => {
    for (const entry of issued.payload.managedScripts ?? []) {
      if (entry.purpose !== "admin") continue;
      const reason =
        entry.executionContext === "signed-in-user" ? "not-authorised" : "containment-unavailable";
      const record = required(results().refused);
      record.scriptId = entry.scriptId;
      record.scriptRevision = entry.scriptRevision;
      record.outcome = { kind: "refused", reason };
      expect(binds(record), reason).toBe(true);
      record.executionContext = "daemon-non-root";
      expect(
        accepts(() => decodeResult(record)),
        "result selected a context",
      ).toBe(false);
    }
  });

  it("refuses every shared invalid wire spelling", () => {
    expect(invalidCorpus.wire.length).toBeGreaterThan(0);
    for (const c of invalidCorpus.wire) {
      const control =
        c.target === "policy" ? bytes(freshBundle()) : bytes(required(results()[c.fixture ?? ""]));
      const decode = (raw: Uint8Array) =>
        c.target === "policy"
          ? decodeEffectivePolicyTransportV6(raw, reader)
          : decodeManagedScriptResultV1(raw);
      const text = Buffer.from(control).toString("utf8");
      expect(
        accepts(() => decode(control)),
        `${c.id} control`,
      ).toBe(true);
      expect(text.split(c.from).length - 1, `${c.id} anchor`).toBe(1);
      expect(
        accepts(() => decode(Buffer.from(text.replace(c.from, () => c.to)))),
        `${c.target} ${c.id}`,
      ).toBe(false);
    }
  });

  it("refuses every shared invalid record", () => {
    expect(invalidCorpus.result.length).toBeGreaterThan(0);
    for (const c of invalidCorpus.result) {
      const record = required(results()[c.fixture]);
      expect(
        accepts(() => decodeResult(record)),
        c.id + " control",
      ).toBe(true);
      setPath(record, c.path, c.value, !("value" in c));
      expect(
        accepts(() => decodeResult(record)),
        c.id,
      ).toBe(false);
    }
  });

  it("applies the stream caps on decode and the signed cap at binding", () => {
    for (const [fixture, cap] of [
      ["admin", limits.adminOutputTextUTF8Bytes],
      ["attribute", limits.attributeOutputTextUTF8Bytes],
    ] as const) {
      const signed = required(
        issued.payload.managedScripts?.find(
          (entry) => entry.scriptId === required(results()[fixture]).scriptId,
        ),
      ).runLimits.outputBytesPerStream;
      for (const stream of ["stdout", "stderr"]) {
        const record = required(results()[fixture]);
        delete record.attribute;
        const set = (size: number) =>
          (record[stream] = { maskedText: filler(size), truncated: true });
        set(cap);
        expect(
          accepts(() => decodeResult(record)),
          fixture + " " + stream + " at cap",
        ).toBe(true);
        set(cap + 1);
        expect(
          accepts(() => decodeResult(record)),
          fixture + " " + stream + " over cap",
        ).toBe(false);
        set(signed);
        expect(binds(record), fixture + " " + stream + " at signed cap").toBe(true);
        set(signed + 1);
        expect(accepts(() => decodeResult(record))).toBe(true);
        expect(binds(record), fixture + " " + stream + " over signed cap").toBe(false);
      }
    }
  });

  it("budgets the original bytes by purpose", () => {
    for (const [fixture, ingress] of [
      ["admin", limits.adminResultIngressBytes],
      ["attribute", limits.attributeResultIngressBytes],
    ] as const) {
      const raw = bytes(required(results()[fixture]));
      const exact = Buffer.concat([raw, Buffer.alloc(ingress - raw.length, 0x20)]);
      expect(
        accepts(() => decodeManagedScriptResultV1(exact)),
        fixture + " at budget",
      ).toBe(true);
      expect(
        accepts(() => decodeManagedScriptResultV1(Buffer.concat([exact, Buffer.from(" ")]))),
        fixture + " over budget",
      ).toBe(false);
    }
  });

  it("keeps the outcome forms closed", () => {
    const text = (mutate: (record: Record_) => void, rawReplace?: [string, string]) => {
      const record = required(results().admin);
      mutate(record);
      const json = JSON.stringify(record);
      return Buffer.from(rawReplace ? json.replace(rawReplace[0], rawReplace[1]) : json);
    };
    const outcome = (value: unknown) => (record: Record_) => {
      record.outcome = value;
    };
    const nothing = () => undefined;
    const cases: [string, boolean, () => Buffer][] = [
      [
        "duration at maximum",
        true,
        () => text((r) => (r.durationMilliseconds = limits.durationMillisecondsMaximum)),
      ],
      [
        "duration over maximum",
        false,
        () => text((r) => (r.durationMilliseconds = limits.durationMillisecondsMaximum + 1)),
      ],
      [
        "exit code at maximum",
        true,
        () => text(outcome({ kind: "exited", exitCode: limits.exitCodeMaximum })),
      ],
      [
        "exit code over maximum",
        false,
        () => text(outcome({ kind: "exited", exitCode: limits.exitCodeMaximum + 1 })),
      ],
      [
        "signal at minimum",
        true,
        () => text(outcome({ kind: "signalled", signal: limits.signalMinimum })),
      ],
      [
        "signal at maximum",
        true,
        () => text(outcome({ kind: "signalled", signal: limits.signalMaximum })),
      ],
      [
        "signal under minimum",
        false,
        () => text(outcome({ kind: "signalled", signal: limits.signalMinimum - 1 })),
      ],
      [
        "signal over maximum",
        false,
        () => text(outcome({ kind: "signalled", signal: limits.signalMaximum + 1 })),
      ],
      ["timed out", true, () => text(outcome({ kind: "timed-out" }))],
      [
        "empty reason on an exit",
        false,
        () => text(outcome({ kind: "exited", exitCode: 0, reason: "" })),
      ],
      [
        "exit code on a signal",
        false,
        () => text(outcome({ kind: "signalled", signal: 9, exitCode: 0 })),
      ],
      ["fractional exit code", false, () => text(nothing, ['"exitCode":0', '"exitCode":0.0'])],
      ["exponent exit code", false, () => text(nothing, ['"exitCode":0', '"exitCode":0e0'])],
      ["negative exit code", false, () => text(nothing, ['"exitCode":0', '"exitCode":-1'])],
      [
        "output unavailable with streams",
        false,
        () => text(outcome({ kind: "output-unavailable" })),
      ],
      ["missing stream", false, () => text((r) => (r.stderr = null))],
      [
        "attribute on an administrator result",
        false,
        () => text((r) => (r.attribute = { unavailableReason: "unparseable" })),
      ],
      [
        "differently cased member",
        false,
        () =>
          text((r) => {
            r.RunId = r.runId;
            delete r.runId;
          }),
      ],
      [
        "duplicate member",
        false,
        () => text(nothing, ['"runId"', '"runId":"40000000-0000-4000-8000-000000000001","runId"']),
      ],
    ];
    for (const [name, accept, build] of cases)
      expect(
        accepts(() => decodeManagedScriptResultV1(build())),
        name,
      ).toBe(accept);
  });

  it("accepts only typed attribute values in their plain spelling", () => {
    const stringIssued: EffectivePolicyBundleV6 = structuredClone(issued);
    const scripts = required(stringIssued.payload.managedScripts) as unknown as Record_[];
    (required(scripts[1]).attribute as Record_).valueType = "string";
    const marker = "__RAW__";
    const decodeAttribute = (valueType: string, value: unknown, raw?: string) => {
      const record = required(results().attribute);
      record.attribute = {
        definitionId: "20000000-0000-4000-8000-000000000001",
        valueType,
        value: raw === undefined ? value : marker,
      };
      const json = JSON.stringify(record);
      return decodeManagedScriptResultV1(
        Buffer.from(raw === undefined ? json : json.replace('"' + marker + '"', raw)),
      );
    };
    const cases: [string, string, unknown, boolean, string?][] = [
      ["boolean", "boolean", true, true],
      ["boolean as text", "boolean", "true", false],
      ["null value", "boolean", null, false],
      ["integer minimum", "integer", 0, true, "-9007199254740991"],
      ["integer maximum", "integer", 0, true, "9007199254740991"],
      ["integer under minimum", "integer", 0, false, "-9007199254740992"],
      ["integer over maximum", "integer", 0, false, "9007199254740992"],
      ["integer fraction", "integer", 0, false, "1.0"],
      ["integer exponent", "integer", 0, false, "1e3"],
      ["integer leading zero", "integer", 0, false, "01"],
      ["negative zero", "integer", 0, false, "-0"],
      ["date-time", "date-time", "2026-12-12T00:00:00Z", true],
      ["date-time with offset", "date-time", "2026-12-12T00:00:00+00:00", false],
      ["date-time out of range", "date-time", "2026-99-99T99:99:99Z", false],
      ["date-time impossible day", "date-time", "2026-02-30T00:00:00Z", false],
      ["date-time leap day", "date-time", "2028-02-29T23:59:59Z", true],
      ["string at byte limit", "string", filler(limits.attributeStringUTF8Bytes), true],
      ["string over byte limit", "string", filler(limits.attributeStringUTF8Bytes) + "x", false],
      ["string with tab and newline", "string", "a\tb\nc", true],
      ["string with control character", "string", "a\u{1}b", false],
      ["string with replacement character", "string", "a\u{fffd}b", false],
      ["string with C1 control", "string", "a\u{85}b", false],
      ["object value", "string", { body: "inert fixture" }, false],
    ];
    for (const [name, valueType, value, accept, raw] of cases) {
      let result: ReturnType<typeof decodeManagedScriptResultV1> | undefined;
      try {
        result = decodeAttribute(valueType, value, raw);
      } catch {
        result = undefined;
      }
      expect(result !== undefined, name).toBe(accept);
      if (result && valueType === "string")
        expect(() =>
          verifyManagedScriptResultBindingV1(
            result,
            issued.instanceId,
            issued.deviceId,
            stringIssued,
          ),
        ).not.toThrow();
    }
    const unavailable = required(results().attribute);
    unavailable.attribute = { unavailableReason: "dropped-for-size" };
    expect(binds(unavailable)).toBe(true);
    unavailable.attribute = { unavailableReason: "dropped-for-size", definitionId: "" };
    expect(accepts(() => decodeResult(unavailable))).toBe(false);
  });
});
