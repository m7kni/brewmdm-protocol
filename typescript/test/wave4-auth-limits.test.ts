import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  emailLimitsV1,
  emailMagicLinkLimitsV1,
  emailMagicLinkV2LimitsV1,
  invitationLimitsV1,
  oidcLimitsV1,
  retentionMaintenanceLimitsV1,
} from "../src/index.js";

describe("Wave 4 auth generated limits", () => {
  for (const [name, sourceFilename, generated] of [
    ["email", "email-limits.v1.json", emailLimitsV1],
    ["email magic link", "email-magic-link-limits.v1.json", emailMagicLinkLimitsV1],
    ["email magic link v2", "email-magic-link-v2-limits.v1.json", emailMagicLinkV2LimitsV1],
    ["invitation", "invitation-limits.v1.json", invitationLimitsV1],
    ["OIDC", "oidc-limits.v1.json", oidcLimitsV1],
    ["retention maintenance", "retention-maintenance-limits.v1.json", retentionMaintenanceLimitsV1],
  ] as const) {
    it(`matches the authoritative ${name} JSON`, () => {
      const source = JSON.parse(
        readFileSync(new URL(`../../schema/${sourceFilename}`, import.meta.url), "utf8"),
      ) as unknown;
      expect(generated).toEqual(source);
    });
  }
});
