import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import { brewConfigurationLimitsV1, decodeBrewConfigurationV1 } from "../src/brew-configuration.js";
import {
  BrewConfigurationProtocolError,
  type BrewConfigurationV2,
  brewConfigurationLimitsV2,
  brewConfigurationLimitsV3,
  decodeBrewConfigurationV2,
  decodeBrewConfigurationV3,
  encodeBrewConfigurationV2,
  encodeBrewConfigurationV3,
  validBrewConfigurationV3,
} from "../src/index.js";

const root = resolve(import.meta.dirname, "../..");
const read = (path: string) => new Uint8Array(readFileSync(resolve(root, path)));
const corpus = JSON.parse(new TextDecoder().decode(read("vectors/brew-configuration-v2.json"))) as {
  valid: Record<"true-at-capacity" | "false" | "absent", string>;
  invalid: Record<string, string> & { "v1-with-opt-in": string };
  rawInvalid: Record<string, string>;
};
const bytes = (text: string) => new TextEncoder().encode(text);

describe("brew configuration v2", () => {
  it.each([
    ["true-at-capacity", true],
    ["false", false],
    ["absent", undefined],
  ] as const)("preserves %s", (key, expected) => {
    const raw = bytes(corpus.valid[key]);
    const decoded = decodeBrewConfigurationV2(raw);
    expect(decoded.settings.find((s) => s.name === "HOMEBREW_VERIFY_ATTESTATIONS")?.value).toBe(
      expected,
    );
    expect(decodeBrewConfigurationV2(encodeBrewConfigurationV2(decoded))).toEqual(decoded);
    expect(() => decodeBrewConfigurationV1(raw)).toThrow();
  });

  it("keeps explicit false distinct from absence even with inherited serializers", () => {
    class Configuration {
      constructor(
        readonly hashRevision: BrewConfigurationV2["hashRevision"],
        readonly revision: number,
        readonly issuedAt: string,
        readonly settings: BrewConfigurationV2["settings"],
      ) {}

      toJSON() {
        return { ...this, settings: this.settings.filter((setting) => setting.value !== false) };
      }
    }

    const off = decodeBrewConfigurationV2(bytes(corpus.valid.false));
    const absent = decodeBrewConfigurationV2(bytes(corpus.valid.absent));
    const input = new Configuration(off.hashRevision, off.revision, off.issuedAt, off.settings);
    expect(decodeBrewConfigurationV2(encodeBrewConfigurationV2(input)).settings).toEqual(
      off.settings,
    );
    expect(decodeBrewConfigurationV2(encodeBrewConfigurationV2(absent)).settings).toEqual(
      absent.settings,
    );
  });

  it("refuses a setting whose value can change between reads", () => {
    const off = decodeBrewConfigurationV2(bytes(corpus.valid.false));
    let current = false;
    const setting = {
      name: "HOMEBREW_VERIFY_ATTESTATIONS",
      get value() {
        const previous = current;
        current = true;
        return previous;
      },
    } as const;
    expect(() => encodeBrewConfigurationV2({ ...off, settings: [setting] })).toThrow(
      BrewConfigurationProtocolError,
    );
    expect(current).toBe(false);
  });

  it("reads a full document but refuses more than the setting or byte limits", () => {
    const raw = corpus.valid["true-at-capacity"];
    expect(decodeBrewConfigurationV2(bytes(raw)).settings).toHaveLength(
      brewConfigurationLimitsV2.maximumSettingRecords,
    );
    const over = raw.replace("]}", ',{"name":"HOMEBREW_VERIFY_ATTESTATIONS","value":false}]}');
    expect(() => decodeBrewConfigurationV2(bytes(over))).toThrow();
    const padded = raw.padEnd(brewConfigurationLimitsV2.outerIngressBytes);
    expect(decodeBrewConfigurationV2(bytes(padded))).toEqual(decodeBrewConfigurationV2(bytes(raw)));
    expect(() => decodeBrewConfigurationV2(bytes(`${padded} `))).toThrow();
  });

  it.each(Object.entries({ ...corpus.invalid, ...corpus.rawInvalid }))("refuses %s", (_, raw) => {
    expect(() => decodeBrewConfigurationV2(bytes(raw))).toThrow();
  });

  it("does not accept a v2 name in v1 or a valid v1 document in v2", () => {
    const disguised = corpus.invalid["v1-with-opt-in"];
    expect(disguised).toBeTypeOf("string");
    expect(() => decodeBrewConfigurationV1(bytes(disguised))).toThrow();
    expect(() =>
      decodeBrewConfigurationV2(read("vectors/valid/brew-configuration-v1.json")),
    ).toThrow();
  });
});

describe("brew configuration v3", () => {
  const v3 = JSON.parse(new TextDecoder().decode(read("vectors/brew-configuration-v3.json"))) as {
    valid: Record<string, string> & { "all-at-capacity": string; "empty-bypass": string };
    invalid: Record<string, string>;
    strictInvalid: Record<string, string>;
  };

  it.each(Object.entries(v3.valid))("preserves %s", (_, raw) => {
    const decoded = decodeBrewConfigurationV3(bytes(raw));
    expect(decoded).toEqual(JSON.parse(raw));
    expect(decodeBrewConfigurationV3(encodeBrewConfigurationV3(decoded))).toEqual(decoded);
    expect(() => decodeBrewConfigurationV2(bytes(raw))).toThrow(BrewConfigurationProtocolError);
  });

  it.each(Object.entries({ ...v3.invalid, ...v3.strictInvalid }))("refuses %s", (_, raw) => {
    expect(() => decodeBrewConfigurationV3(bytes(raw))).toThrow(BrewConfigurationProtocolError);
  });

  it("preserves the inherited byte boundary with all proxy and legacy fields present", () => {
    const raw = v3.valid["all-at-capacity"];
    const padded = raw.padEnd(brewConfigurationLimitsV3.outerIngressBytes);
    expect(decodeBrewConfigurationV3(bytes(padded))).toEqual(JSON.parse(raw));
    expect(() => decodeBrewConfigurationV3(bytes(`${padded} `))).toThrow(
      BrewConfigurationProtocolError,
    );
  });

  it("refuses empty userinfo and getters at the typed write boundary", () => {
    const doc = decodeBrewConfigurationV3(bytes(v3.valid["empty-bypass"]));
    const invalid = { ...doc, proxy: { ...doc.proxy, https_proxy: "https://@proxy.example:443" } };
    expect(validBrewConfigurationV3(invalid)).toBe(false);
    expect(() => encodeBrewConfigurationV3(invalid)).toThrow(BrewConfigurationProtocolError);
    let called = false;
    const accessor = {
      ...doc,
      proxy: {
        get no_proxy() {
          called = true;
          return "";
        },
      },
    };
    expect(() => encodeBrewConfigurationV3(accessor)).toThrow(BrewConfigurationProtocolError);
    expect(called).toBe(false);
  });
});

describe("brew configuration v1", () => {
  it("accepts the mixed and empty vectors", () => {
    for (const name of ["brew-configuration-v1.json", "brew-configuration-empty-v1.json"])
      expect(() => decodeBrewConfigurationV1(read(`vectors/valid/${name}`))).not.toThrow();
  });
  it("refuses every configuration refusal vector", () => {
    for (const name of [
      "brew-configuration-duplicate-name-v1.json",
      "brew-configuration-bool-for-integer-v1.json",
      "brew-configuration-out-of-bound-v1.json",
      "brew-configuration-unknown-name-v1.json",
      "brew-configuration-too-many-v1.json",
    ])
      expect(() => decodeBrewConfigurationV1(read(`vectors/invalid/${name}`))).toThrow();
  });
  it("refuses duplicate keys and structural-limit violations before typed decoding", () => {
    const valid = new TextDecoder().decode(read("vectors/valid/brew-configuration-v1.json"));
    expect(() =>
      decodeBrewConfigurationV1(
        new TextEncoder().encode(valid.replace('"revision": 1', '"revision": 1,"revision": 2')),
      ),
    ).toThrow();
    const nested = `{"hashRevision":"brewmdm.brew-configuration/v1","revision":1,"issuedAt":"2026-08-10T12:00:00Z","settings":[${"[".repeat(brewConfigurationLimitsV1.nestingDepth)}null${"]".repeat(brewConfigurationLimitsV1.nestingDepth)}]}`;
    expect(() => decodeBrewConfigurationV1(new TextEncoder().encode(nested))).toThrow();
  });
});
