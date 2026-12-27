import { readFileSync } from "node:fs";
import { expect, test } from "vitest";
import {
  decodeCustomAttributeDefinitionsV1,
  decodeCustomAttributeValuesV1,
  decodeDeviceFactsV4,
  decodeHomebrewDependencyEdgesV1,
} from "../src/device-inventory.js";
import { verifyHomebrewInventorySnapshotV2 } from "../src/homebrew-inventory-v2.js";

type JsonObject = Record<string, unknown>;
const corpus: {
  base: Record<string, JsonObject>;
  cases: { name: string; record: string; valid: boolean; overrides: JsonObject }[];
} = JSON.parse(
  readFileSync(new URL("../../vectors/inventory-codec-parity.json", import.meta.url), "utf8"),
);

const object = (value: unknown): value is JsonObject =>
  value !== null && typeof value === "object" && !Array.isArray(value);

// Objects merge; arrays and all other JSON values replace the base value.
function applying(overrides: JsonObject, base: JsonObject): JsonObject {
  return {
    ...base,
    ...Object.fromEntries(
      Object.entries(overrides).map(([key, value]) => {
        const old = base[key];
        return [key, object(old) && object(value) ? applying(value, old) : value];
      }),
    ),
  };
}

test.each(corpus.cases)("inventory codec: $name", async ({ record, valid, overrides }) => {
  const base = corpus.base[record];
  if (base === undefined) throw new Error(`missing base record ${record}`);
  const payload = applying(overrides, base);
  const wire = new TextEncoder().encode(JSON.stringify(payload));
  if (record === "homebrew-snapshot") {
    const verification = verifyHomebrewInventorySnapshotV2(payload);
    if (valid)
      await expect(verification).resolves.toMatchObject({ contentHash: payload.contentHash });
    else await expect(verification).rejects.toMatchObject({ code: "invalid-content" });
    return;
  }

  const readers: Record<string, (data: Uint8Array) => unknown> = {
    "device-facts": decodeDeviceFactsV4,
    definitions: decodeCustomAttributeDefinitionsV1,
    values: decodeCustomAttributeValuesV1,
    "dependency-edges": decodeHomebrewDependencyEdgesV1,
  };
  const read = readers[record];
  if (read === undefined) throw new Error(`unknown record ${record}`);
  if (valid) expect(() => read(wire)).not.toThrow();
  else expect(() => read(wire)).toThrow();
});
