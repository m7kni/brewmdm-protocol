import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { emailMagicLinkLimitsV1, invitationLimitsV1, oidcLimitsV1 } from "../src/index.js";

describe("Wave 4 auth generated limits", () => {
  for (const [name, sourceFilename, generated] of [
    ["email magic link", "email-magic-link-limits.v1.json", emailMagicLinkLimitsV1],
    ["invitation", "invitation-limits.v1.json", invitationLimitsV1],
    ["OIDC", "oidc-limits.v1.json", oidcLimitsV1],
  ] as const) {
    it(`matches the authoritative ${name} JSON`, () => {
      const source = JSON.parse(
        readFileSync(new URL(`../../schema/${sourceFilename}`, import.meta.url), "utf8"),
      ) as unknown;
      expect(generated).toEqual(source);
    });
  }
});
