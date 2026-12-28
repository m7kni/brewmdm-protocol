import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
  decodeCustomAttributeDefinitionsV1,
  decodeCustomAttributeValuesV1,
  decodeDeviceFactsV1,
  decodeDeviceFactsV2,
  decodeDeviceFactsV3,
  decodeDeviceFactsV4,
  decodeDeviceFactsV5,
  encodeDeviceFactsV5,
  deviceFactsLimitsV5,
  decodeHomebrewDependencyEdgesV1,
  encodeDeviceFactsV4,
} from "../src/device-inventory.js";
import { deviceFactsLimitsV1, deviceFactsLimitsV3 } from "../src/device-inventory-generated.js";

const vector = (name: string) =>
  new Uint8Array(readFileSync(new URL(`../../vectors/valid/${name}`, import.meta.url)));
describe("device inventory strict decoders", () => {
  test("decode the frozen vectors", () => {
    expect(decodeDeviceFactsV1(vector("device-facts-v1.json")).hardware.serialNumber).toBe(
      "C02EXAMPLE01",
    );
    expect(
      decodeCustomAttributeDefinitionsV1(vector("custom-attribute-definitions-v1.json"))
        .definitions,
    ).toHaveLength(1);
    expect(
      decodeCustomAttributeValuesV1(vector("custom-attribute-values-v1.json")).values,
    ).toHaveLength(1);
    expect(
      decodeHomebrewDependencyEdgesV1(vector("homebrew-dependency-edges-v1.json")).packages,
    ).toHaveLength(1);
  });
  test("decode the legacy device facts vector with both optional members absent", () => {
    const facts = decodeDeviceFactsV1(vector("device-facts-v1.json"));
    expect(facts.configurationProfiles).toBeUndefined();
    expect(facts.security.daemonPrivacyGrants).toBeUndefined();
  });
  test("decode the extended device facts vector", () => {
    const facts = decodeDeviceFactsV1(vector("device-facts-extended-v1.json"));
    expect(facts.security.daemonPrivacyGrants).toEqual({
      fullDiskAccess: "denied",
      appManagement: "undetermined",
    });
    expect(facts.configurationProfiles).toHaveLength(2);
    expect(facts.configurationProfiles?.[1]?.scope).toBe("user");
  });
  test("refuse explicit null, unknown grant state and duplicate profile pairs", () => {
    const load = () =>
      JSON.parse(new TextDecoder().decode(vector("device-facts-extended-v1.json")));
    const encode = (value: unknown) => new TextEncoder().encode(JSON.stringify(value));
    let value = load();
    value.configurationProfiles = null;
    expect(() => decodeDeviceFactsV1(encode(value))).toThrow();
    value = load();
    value.security.daemonPrivacyGrants = null;
    expect(() => decodeDeviceFactsV1(encode(value))).toThrow();
    value = load();
    value.security.daemonPrivacyGrants.fullDiskAccess = "maybe";
    expect(() => decodeDeviceFactsV1(encode(value))).toThrow();
    value = load();
    value.configurationProfiles[1].scope = "device";
    value.configurationProfiles[1].uuid = value.configurationProfiles[0].uuid;
    expect(() => decodeDeviceFactsV1(encode(value))).toThrow();
    value = load();
    value.configurationProfiles[0].installedAt = "2026-09-07T00:00:00Z";
    expect(() => decodeDeviceFactsV1(encode(value))).toThrow();
    value = load();
    value.configurationProfiles = [];
    expect(decodeDeviceFactsV1(encode(value)).configurationProfiles).toEqual([]);
  });
  test("reject unknown members", () => {
    const raw = vector("device-facts-v1.json");
    const value = JSON.parse(new TextDecoder().decode(raw));
    value.hostname = "not-admitted";
    expect(() => decodeDeviceFactsV1(new TextEncoder().encode(JSON.stringify(value)))).toThrow();
  });
  test("enforce value type and UTF-8 bounds", () => {
    const value = JSON.parse(new TextDecoder().decode(vector("custom-attribute-values-v1.json")));
    value.values[0].valueType = "boolean";
    expect(() =>
      decodeCustomAttributeValuesV1(new TextEncoder().encode(JSON.stringify(value))),
    ).toThrow();
    value.values[0].valueType = "string";
    value.values[0].value = "x".repeat(16385);
    expect(() =>
      decodeCustomAttributeValuesV1(new TextEncoder().encode(JSON.stringify(value))),
    ).toThrow();
  });
});
describe("parallel macOS facts V2", () => {
  const raw = () => vector("device-facts-prefix-observations-v2.json");
  const load = () => JSON.parse(new TextDecoder().decode(raw()));
  const encode = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
  test("revision matrix and independent observations preserve required nulls", () => {
    const old = vector("device-facts-extended-v1.json");
    expect(decodeDeviceFactsV1(old).hashRevision).toBe("brewmdm.device-facts/v1");
    expect(() => decodeDeviceFactsV2(old)).toThrow();
    expect(() => decodeDeviceFactsV1(raw())).toThrow();
    const v = load();
    for (const pair of [
      undefined,
      { optHomebrew: "present", usrLocal: "undetermined" },
      { optHomebrew: "absent", usrLocal: "present" },
      { optHomebrew: "present", usrLocal: "present" },
    ]) {
      if (pair === undefined) delete v.homebrewPrefixObservations;
      else v.homebrewPrefixObservations = pair;
      const facts = decodeDeviceFactsV2(encode(v));
      expect(facts.hashRevision).toBe("brewmdm.device-facts/v2");
      expect(facts.homebrewPrefixObservations).toEqual(pair);
      expect(facts.configurationProfiles?.[1]?.displayName).toBeNull();
      expect(facts.security.daemonPrivacyGrants?.fullDiskAccess).toBe("denied");
      expect(decodeDeviceFactsV2(encode(facts))).toEqual(facts);
    }
    v.hashRevision = "brewmdm.device-facts/v1";
    expect(() => decodeDeviceFactsV1(encode(v))).toThrow();
    expect(() => decodeDeviceFactsV2(encode(v))).toThrow();
    const nullable = load();
    for (const [group, except] of [
      ["hardware", "architecture"],
      ["runtime", ""],
      ["security", "daemonPrivacyGrants"],
    ] as const) {
      for (const key of Object.keys(nullable[group]))
        if (key !== except) nullable[group][key] = null;
    }
    delete nullable.security.daemonPrivacyGrants;
    const facts = decodeDeviceFactsV2(encode(nullable));
    expect(JSON.parse(JSON.stringify(facts))).toEqual(nullable);
    delete nullable.hardware.serialNumber;
    expect(() => decodeDeviceFactsV2(encode(nullable))).toThrow();
  });
  test("closed pair and strict raw keys cannot bypass V2 validation", () => {
    for (const pair of [
      null,
      {},
      { optHomebrew: "present" },
      { optHomebrew: null, usrLocal: "absent" },
      { optHomebrew: "maybe", usrLocal: "absent" },
      { optHomebrew: "present", usrLocal: "absent", extra: true },
      [],
      "present",
    ]) {
      const v = load();
      v.homebrewPrefixObservations = pair;
      expect(() => decodeDeviceFactsV2(encode(v))).toThrow();
    }
    const text = new TextDecoder().decode(raw());
    for (const bad of [
      text.replace('"hashRevision":', '"hashRevision":"brewmdm.device-facts/v1","hashRevision":'),
      text.replace(
        '"hashRevision":',
        '"hashRev\\u0069sion":"brewmdm.device-facts/v2","hashRevision":',
      ),
      text.replace('"optHomebrew":', '"optHomebrew":"absent","optHomebrew":'),
      text.replace('"usrLocal":', '"usrLoc\\u0061l":"absent","usrLocal":'),
      text.replace('"5301"', '"\\ud800"'),
      `\uFEFF${text}`,
    ])
      expect(() => decodeDeviceFactsV2(new TextEncoder().encode(bad))).toThrow();
    const malformed = raw();
    malformed[new TextDecoder().decode(malformed).indexOf("5301")] = 0xff;
    expect(() => decodeDeviceFactsV2(malformed)).toThrow();
  });
  test("shared limits apply to supported V2 including the pair", () => {
    const v = load();
    v.operatingSystem.version = "x".repeat(deviceFactsLimitsV1.osVersionUtf8Bytes);
    expect(decodeDeviceFactsV2(encode(v)).operatingSystem.version).toBe(v.operatingSystem.version);
    v.operatingSystem.version += "x";
    expect(() => decodeDeviceFactsV2(encode(v))).toThrow();
    const numeric = load();
    numeric.hardware.physicalMemoryBytes = deviceFactsLimitsV1.maximumByteQuantity;
    expect(decodeDeviceFactsV2(encode(numeric)).hardware.physicalMemoryBytes).toBe(
      deviceFactsLimitsV1.maximumByteQuantity,
    );
    numeric.hardware.physicalMemoryBytes++;
    expect(() => decodeDeviceFactsV2(encode(numeric))).toThrow();
    const profileScalar = load();
    profileScalar.configurationProfiles[0].identifier = "x".repeat(
      deviceFactsLimitsV1.profileIdentifierUtf8Bytes,
    );
    expect(decodeDeviceFactsV2(encode(profileScalar)).configurationProfiles?.[0]?.identifier).toBe(
      profileScalar.configurationProfiles[0].identifier,
    );
    profileScalar.configurationProfiles[0].identifier += "x";
    expect(() => decodeDeviceFactsV2(encode(profileScalar))).toThrow();
    const profiles = load();
    profiles.configurationProfiles = Array.from(
      { length: deviceFactsLimitsV1.maximumConfigurationProfiles },
      (_, i) => ({
        identifier: "app.brewmdm.test",
        uuid: `profile-${i}`,
        displayName: null,
        organization: null,
        installedAt: null,
        scope: "device",
      }),
    );
    expect(decodeDeviceFactsV2(encode(profiles)).configurationProfiles).toHaveLength(
      deviceFactsLimitsV1.maximumConfigurationProfiles,
    );
    profiles.configurationProfiles.push({ ...profiles.configurationProfiles[0], uuid: "overflow" });
    expect(() => decodeDeviceFactsV2(encode(profiles))).toThrow();
    const bounded = raw();
    const atLimit = new Uint8Array(deviceFactsLimitsV1.outerIngressBytes).fill(0x20);
    atLimit.set(bounded);
    expect(decodeDeviceFactsV2(atLimit).homebrewPrefixObservations?.usrLocal).toBe("undetermined");
    expect(() => decodeDeviceFactsV2(new Uint8Array([...atLimit, 0x20]))).toThrow();
    const depth = load();
    let nested: unknown = "present";
    for (let i = 0; i < deviceFactsLimitsV1.nestingDepth; i++) nested = [nested];
    depth.homebrewPrefixObservations.optHomebrew = nested;
    expect(() => decodeDeviceFactsV2(encode(depth))).toThrow();
    const nodes = load();
    nodes.homebrewPrefixObservations.optHomebrew = Array(
      deviceFactsLimitsV1.aggregateJsonNodes,
    ).fill(null);
    expect(() => decodeDeviceFactsV2(encode(nodes))).toThrow();
  });
});
describe("device facts limits", () => {
  test("generated future-skew bound equals the authoritative limits file", () => {
    const source = JSON.parse(
      readFileSync(new URL("../../schema/device-facts-limits.v1.json", import.meta.url), "utf8"),
    ) as Record<string, number>;
    expect(source.maximumFutureSkewSeconds).toBeTypeOf("number");
    expect(deviceFactsLimitsV1.maximumFutureSkewSeconds).toBe(source.maximumFutureSkewSeconds);
  });
});
interface FactsV3Change {
  readonly path: readonly string[];
  readonly value?: unknown;
  readonly remove?: true;
}
interface FactsV3Case {
  readonly id: string;
  readonly base: "linux" | "macos";
  readonly changes: readonly FactsV3Change[];
}
const canonical = (v: unknown): string => {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return `[${v.map(canonical).join(",")}]`;
  return `{${Object.entries(v)
    .sort(([a], [b]) => (a < b ? -1 : 1))
    .map(([key, child]) => `${JSON.stringify(key)}:${canonical(child)}`)
    .join(",")}}`;
};

describe("platform-keyed facts V3", () => {
  const readJson = (path: string) =>
    JSON.parse(readFileSync(new URL(`../../${path}`, import.meta.url), "utf8"));
  const encode = (v: unknown) => new TextEncoder().encode(JSON.stringify(v));
  const record = (base: string) => readJson(`vectors/valid/device-facts-${base}-v3.json`);
  const apply = (testCase: FactsV3Case): Uint8Array => {
    const value = record(testCase.base);
    for (const change of testCase.changes) {
      const parents = [...change.path];
      const key = parents.pop() as string;
      let target = value;
      for (const name of parents) target = target[name];
      if (change.remove) {
        expect(Object.hasOwn(target, key), testCase.id).toBe(true);
        delete target[key];
      } else target[key] = change.value;
    }
    return encode(value);
  };
  const valid = readJson("vectors/valid/device-facts-cases-v3.json");
  const invalid = readJson("vectors/invalid/device-facts-v3.json");
  test("one record for each platform keeps its canonical bytes and digest", () => {
    expect(valid.records.map(({ id }: { id: string }) => id)).toEqual(["macos", "linux"]);
    for (const { id, file, canonical: bytes, sha256Hex } of valid.records) {
      const facts = decodeDeviceFactsV3(vector(file));
      expect(facts.platform).toBe(id);
      expect(canonical(facts)).toBe(bytes);
      expect(createHash("sha256").update(canonical(facts)).digest("hex")).toBe(sha256Hex);
      expect(decodeDeviceFactsV3(encode(facts))).toEqual(facts);
    }
  });
  test("legacy readers preserve their canonical digests", () => {
    expect(valid.legacyRecords).toHaveLength(3);
    for (const { file, revision, sha256Hex } of valid.legacyRecords) {
      expect([1, 2]).toContain(revision);
      const read = revision === 1 ? decodeDeviceFactsV1 : decodeDeviceFactsV2;
      expect(
        createHash("sha256")
          .update(canonical(read(vector(file))))
          .digest("hex"),
      ).toBe(sha256Hex);
    }
  });
  test("every valid case decodes on its own branch", () => {
    for (const testCase of valid.cases as FactsV3Case[])
      expect(decodeDeviceFactsV3(apply(testCase)).platform, testCase.id).toBe(testCase.base);
  });
  test("every invalid case is refused", () => {
    expect(invalid.cases.length).toBeGreaterThan(0);
    for (const testCase of invalid.cases as FactsV3Case[])
      expect(() => decodeDeviceFactsV3(apply(testCase)), testCase.id).toThrow();
  });
  test("no revision reads another", () => {
    for (const name of ["device-facts-macos-v3.json", "device-facts-linux-v3.json"]) {
      expect(() => decodeDeviceFactsV1(vector(name))).toThrow();
      expect(() => decodeDeviceFactsV2(vector(name))).toThrow();
    }
    for (const name of [
      "device-facts-v1.json",
      "device-facts-extended-v1.json",
      "device-facts-prefix-observations-v2.json",
    ])
      expect(() => decodeDeviceFactsV3(vector(name))).toThrow();
  });
  test("the platform narrows the type to its own security members", () => {
    const facts = decodeDeviceFactsV3(vector("device-facts-linux-v3.json"));
    if (facts.platform !== "linux") throw new Error("the Linux record selected another branch");
    expect(facts.security.rootVolumeEncryption).toBe("dm-crypt");
    // @ts-expect-error a macOS-only member does not exist on a Linux record
    expect(facts.security.fileVaultEnabled).toBeUndefined();
  });
  test("raw strictness and the shared ingress bound", () => {
    const raw = vector("device-facts-linux-v3.json");
    const text = new TextDecoder().decode(raw);
    for (const [from, to] of [
      ['"platform":', '"platform":"macos","platform":'],
      ['"platform":', '"pl\\u0061tform":"macos","platform":'],
      ['"platform":', '"Platform":'],
      ['"selinux":', '"selinux":"enforcing","selinux":'],
      ['"en_GB"', '"\\ud800"'],
    ] as const) {
      const changed = text.replace(from, to);
      expect(changed).not.toBe(text);
      expect(() => decodeDeviceFactsV3(new TextEncoder().encode(changed)), to).toThrow();
    }
    for (const bad of [`${text}{}`, "null", `[${text}]`])
      expect(() => decodeDeviceFactsV3(new TextEncoder().encode(bad))).toThrow();
    const invalidUtf8 = raw.slice();
    const locale = text.indexOf('"en_GB"');
    expect(locale).toBeGreaterThan(0);
    invalidUtf8[locale + 1] = 0xff;
    expect(() => decodeDeviceFactsV3(invalidUtf8)).toThrow();
    expect(() => decodeDeviceFactsV3(new Uint8Array([0xef, 0xbb, 0xbf, ...raw]))).toThrow();
    const padded = (length: number) => new TextEncoder().encode(text.padEnd(length, " "));
    expect(raw.length).toBe(text.length);
    expect(decodeDeviceFactsV3(padded(deviceFactsLimitsV1.outerIngressBytes)).platform).toBe(
      "linux",
    );
    expect(() => decodeDeviceFactsV3(padded(deviceFactsLimitsV1.outerIngressBytes + 1))).toThrow();
  });
  test("the decoder applies the authoritative V3 limits", () => {
    const limits = readJson("schema/device-facts-v3-limits.v1.json");
    expect(deviceFactsLimitsV3).toEqual(limits);
    for (const [member, bound] of [
      ["distributionId", limits.distributionIdUtf8Bytes],
      ["kernelRelease", limits.kernelReleaseUtf8Bytes],
    ]) {
      const value = record("linux");
      value.operatingSystem[member] =
        member === "kernelRelease"
          ? "é".repeat(Math.floor(bound / 2)) + "a".repeat(bound % 2)
          : "a".repeat(bound);
      expect(decodeDeviceFactsV3(encode(value)).platform).toBe("linux");
      value.operatingSystem[member] += "a";
      expect(() => decodeDeviceFactsV3(encode(value))).toThrow();
    }
  });
});

interface FactsV4Corpus {
  canonicalSha256: string;
  canonicalLfSha256: string;
  cases: { id: string; accept: boolean; changes: FactsV3Change[] }[];
  rawCases: { id: string; find: string; replace: string }[];
}

describe("closed Mac facts V4", () => {
  const raw = vector("device-facts-macos-v4.json");
  const text = new TextDecoder().decode(raw);
  const encode = (value: string) => new TextEncoder().encode(value);
  const readJson = (path: string) =>
    JSON.parse(readFileSync(new URL(`../../${path}`, import.meta.url), "utf8"));
  const corpus = readJson("vectors/device-facts-v4-cases.json") as FactsV4Corpus;

  test("preserves canonical facts and refuses every invalid shape", () => {
    expect(corpus.cases.length).toBeGreaterThan(0);
    for (const { id, accept, changes } of corpus.cases) {
      const value = JSON.parse(text);
      for (const { path, remove, value: changed } of changes) {
        let target = value;
        for (const name of path.slice(0, -1)) target = target[name];
        const key = path.at(-1) as string;
        if (remove) {
          expect(Object.hasOwn(target, key), id).toBe(true);
          delete target[key];
        } else target[key] = changed;
      }
      const input = encode(JSON.stringify(value));
      if (!accept) {
        expect(() => decodeDeviceFactsV4(input), id).toThrow();
        continue;
      }
      const facts = decodeDeviceFactsV4(input);
      const output = encodeDeviceFactsV4(facts);
      expect(JSON.parse(new TextDecoder().decode(output)), id).toEqual(value);
      expect(decodeDeviceFactsV4(output), id).toEqual(facts);
      if (changes.length === 0) {
        const sorted = canonical(facts);
        expect(createHash("sha256").update(sorted).digest("hex")).toBe(corpus.canonicalSha256);
        expect(createHash("sha256").update(`${sorted}\n`).digest("hex")).toBe(
          corpus.canonicalLfSha256,
        );
      }
    }
  });

  test("reads original bytes and does not fall back to another revision", () => {
    expect(decodeDeviceFactsV4(raw).platform).toBe("macos");
    expect(corpus.rawCases.length).toBeGreaterThan(0);
    for (const { id, find, replace } of corpus.rawCases) {
      const changed = text.replace(find, replace);
      expect(changed, id).not.toBe(text);
      expect(() => decodeDeviceFactsV4(encode(changed)), id).toThrow();
    }
    for (const bad of [`\uFEFF${text}`, `${text}{}`])
      expect(() => decodeDeviceFactsV4(encode(bad))).toThrow();
    const malformed = raw.slice();
    const model = text.indexOf("VirtualMac2,1");
    expect(model).toBeGreaterThan(0);
    malformed[model] = 0xff;
    expect(() => decodeDeviceFactsV4(malformed)).toThrow();
    for (const read of [decodeDeviceFactsV1, decodeDeviceFactsV2, decodeDeviceFactsV3])
      expect(() => read(raw)).toThrow();
    expect(() =>
      decodeDeviceFactsV3(
        encode(text.replace("brewmdm.device-facts/v4", "brewmdm.device-facts/v3")),
      ),
    ).toThrow();
    for (const name of [
      "device-facts-v1.json",
      "device-facts-extended-v1.json",
      "device-facts-prefix-observations-v2.json",
      "device-facts-macos-v3.json",
      "device-facts-linux-v3.json",
    ]) {
      expect(() => decodeDeviceFactsV4(vector(name)), name).toThrow();
      if (name.endsWith("-v3.json"))
        expect(() => decodeDeviceFactsV3(vector(name)), name).not.toThrow();
    }
  });

  test("applies the authoritative version and common ingress limits", () => {
    const { commandLineToolsVersionUtf8Bytes: bound } = readJson(
      "schema/device-facts-v4-limits.v1.json",
    );
    expect(bound).toBeGreaterThan(0);
    const version = "9".repeat(bound);
    const at = text.replace("27.0.0.0.1.1000000000", version);
    const above = text.replace("27.0.0.0.1.1000000000", `${version}9`);
    expect(decodeDeviceFactsV4(encode(at)).commandLineTools.version).toBe(version);
    expect(() => decodeDeviceFactsV4(encode(above))).toThrow();
    const padded = (length: number) => encode(text.padEnd(length, " "));
    expect(raw.length).toBe(text.length);
    expect(() => decodeDeviceFactsV4(padded(deviceFactsLimitsV1.outerIngressBytes))).not.toThrow();
    expect(() => decodeDeviceFactsV4(padded(deviceFactsLimitsV1.outerIngressBytes + 1))).toThrow();
    const facts = decodeDeviceFactsV4(raw);
    expect(() =>
      encodeDeviceFactsV4({
        ...facts,
        commandLineTools: { ...facts.commandLineTools, path: null },
      }),
    ).toThrow();
  });
});

describe("Ubuntu device facts V5", () => {
  test("all shared valid and invalid wire records, including duplicate members", () => {
    const corpus = JSON.parse(
      readFileSync(new URL("../../vectors/device-facts-v5-cases.json", import.meta.url), "utf8"),
    );
    for (const { id, accept, raw } of corpus.cases) {
      const bytes = new TextEncoder().encode(raw);
      if (!accept) {
        expect(() => decodeDeviceFactsV5(bytes), id).toThrow();
        continue;
      }
      const facts = decodeDeviceFactsV5(bytes);
      expect(decodeDeviceFactsV5(encodeDeviceFactsV5(facts)), id).toEqual(JSON.parse(raw));
      expect(() => decodeDeviceFactsV3(bytes), id).toThrow();
    }
    expect(() => decodeDeviceFactsV5(vector("device-facts-linux-v3.json"))).toThrow();
  });
  test("row and ASCII bounds are inclusive and a large list is never truncated", () => {
    const facts = JSON.parse(new TextDecoder().decode(vector("device-facts-linux-v5.json")));
    const row = facts.ubuntuSecurityUpdates.updates[0];
    for (const [field, limit] of [
      ["name", deviceFactsLimitsV5.packageNameUtf8Bytes],
      ["architecture", deviceFactsLimitsV5.packageArchitectureUtf8Bytes],
      ["installed", deviceFactsLimitsV5.packageVersionUtf8Bytes],
    ] as const) {
      const original = row[field];
      row[field] = "a".repeat(limit);
      expect(() => encodeDeviceFactsV5(facts)).not.toThrow();
      row[field] += "z";
      expect(() => encodeDeviceFactsV5(facts)).toThrow();
      row[field] = original;
    }
    const rows = Array.from({ length: deviceFactsLimitsV5.maximumUpdates }, (_, i) => ({
      ...row,
      name: `package${i}`,
    }));
    facts.ubuntuSecurityUpdates.updates = rows;
    expect(() => encodeDeviceFactsV5(facts)).not.toThrow();
    rows.push({ ...row, name: "extra" });
    expect(() => encodeDeviceFactsV5(facts)).toThrow();
  });
});
