import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
  decodeCustomAttributeDefinitionsV1,
  decodeCustomAttributeValuesV1,
  decodeDeviceFactsV1,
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
describe("device facts limits", () => {
  test("generated future-skew bound equals the authoritative limits file", () => {
    const source = JSON.parse(
      readFileSync(new URL("../../schema/device-facts-limits.v1.json", import.meta.url), "utf8"),
    ) as Record<string, number>;
    expect(source.maximumFutureSkewSeconds).toBeTypeOf("number");
    expect(deviceFactsLimitsV1.maximumFutureSkewSeconds).toBe(source.maximumFutureSkewSeconds);
  });
});
