import { readFileSync } from "node:fs";
import { describe, expect, test } from "vitest";
import {
  decodeCustomAttributeDefinitionsV1,
  decodeCustomAttributeValuesV1,
  decodeDeviceFactsV1,
  decodeHomebrewDependencyEdgesV1,
} from "../src/device-inventory.js";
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
