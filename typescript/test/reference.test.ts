import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";

const minimalContent = {
  hashRevision: "brewmdm.homebrew-inventory-content/v1.2",
  sourceFormat: "homebrew-info-json-v2",
  formulae: [
    {
      identity: { kind: "formula", tap: null, token: "brewmdm" },
      installed: [{ version: "1.0", installedOnRequest: true }],
      linkedVersion: "1.0",
      kegOnly: false,
      license: "MIT",
      licenseTruncated: false,
      pinned: false,
      outdated: false,
    },
  ],
  casks: [],
} as const;

describe("TypeScript protocol reference", () => {
  it("validates parsed content and emits fixed RFC 8785 subset bytes and digest", async () => {
    const protocol = await import("../src/index.js");
    const parsed = protocol.parseHomebrewInventoryContentV1(minimalContent);
    const canonical = protocol.canonicalizeHomebrewInventoryContentV1(parsed);
    const expected =
      '{"casks":[],"formulae":[{"identity":{"kind":"formula","tap":null,"token":"brewmdm"},"installed":[{"installedOnRequest":true,"version":"1.0"}],"kegOnly":false,"license":"MIT","licenseTruncated":false,"linkedVersion":"1.0","outdated":false,"pinned":false}],"hashRevision":"brewmdm.homebrew-inventory-content/v1.2","sourceFormat":"homebrew-info-json-v2"}';

    expect(canonical).toBe(expected);
    expect(await protocol.hashHomebrewInventoryContentV1(parsed)).toBe(
      createHash("sha256").update(expected, "utf8").digest("base64url"),
    );
  });
});
