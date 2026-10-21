import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
  decodeCustomAttributeDefinitionsV1,
  decodeCustomAttributeValuesV1,
  decodeDeviceFactsV1,
  decodeDeviceFactsV2,
  decodeHomebrewDependencyEdgesV1,
} from "../src/device-inventory.js";
import { deviceFactsLimitsV1 } from "../src/device-inventory-generated.js";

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
