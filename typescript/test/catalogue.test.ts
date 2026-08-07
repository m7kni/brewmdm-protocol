import { describe, expect, it } from "vitest";
import {
  catalogueEntrySchemaIdV1,
  catalogueLimitsV1,
  catalogueRequestSchemaIdV1,
  reportLimitsV1,
  validateCatalogueEntryV1,
  validateCatalogueRequestV1,
} from "../src/index.js";

const userID = "11111111-1111-4111-8111-111111111111";
const requestID = "22222222-2222-4222-8222-222222222222";
const policyRevisionID = "33333333-3333-4333-8333-333333333333";
const deviceID = "44444444-4444-4444-8444-444444444444";

const entry = {
  schemaId: catalogueEntrySchemaIdV1,
  protocolVersion: 1,
  identity: "homebrew/core/ripgrep",
  kind: "formula",
  displayName: "ripgrep",
  description: null,
  homepage: null,
  availableVersion: null,
  required: false,
  selfInstallable: true,
  selfInstallUnavailableReason: null,
} as const;

const request = {
  schemaId: catalogueRequestSchemaIdV1,
  protocolVersion: 1,
  requestId: requestID,
  kind: "formula",
  identity: entry.identity,
  creator: { kind: "console-user", userId: userID },
  justification: "Needed for repository searches.",
  state: "pending",
  createdAt: 1_700_000_000,
  stateChangedAt: 1_700_000_000,
  stateChangedByUserId: null,
  rejectionReason: null,
  proposedPolicyRevisionId: null,
} as const;

describe("catalogue v1 generated validators", () => {
  it("rejects a cask self-install and UTF-8 byte-bound text", () => {
    expect(validateCatalogueEntryV1(entry)).toBe(true);
    expect(
      validateCatalogueEntryV1({
        ...entry,
        kind: "cask",
        selfInstallUnavailableReason: null,
      }),
    ).toBe(false);
    expect(
      validateCatalogueEntryV1({
        ...entry,
        displayName: "é".repeat(catalogueLimitsV1.displayNameUtf8BytesMaximum),
      }),
    ).toBe(false);
  });

  it("requires each request lifecycle shape and bounded device-local creator", () => {
    expect(validateCatalogueRequestV1(request)).toBe(true);
    expect(
      validateCatalogueRequestV1({
        ...request,
        state: "approved",
        stateChangedByUserId: userID,
        proposedPolicyRevisionId: policyRevisionID,
      }),
    ).toBe(true);
    expect(
      validateCatalogueRequestV1({
        ...request,
        state: "approved",
      }),
    ).toBe(false);
    expect(
      validateCatalogueRequestV1({
        ...request,
        state: "rejected",
        stateChangedByUserId: userID,
        rejectionReason: null,
      }),
    ).toBe(false);
    expect(
      validateCatalogueRequestV1({
        ...request,
        creator: {
          kind: "device-self-service",
          deviceId: deviceID,
          localUser: { kind: "local-macos-user", uid: 0, auditSessionId: 1 },
        },
      }),
    ).toBe(false);
    expect(
      validateCatalogueRequestV1({
        ...request,
        creator: {
          kind: "device-self-service",
          deviceId: deviceID,
          localUser: {
            kind: "local-macos-user",
            uid: 501,
            auditSessionId: catalogueLimitsV1.localUserAuditSessionIDMaximum + 1,
          },
        },
      }),
    ).toBe(false);
  });

  it("keeps report defaults within their published bounds", () => {
    expect(reportLimitsV1.maximumWindowSeconds).toBeGreaterThan(0);
    expect(reportLimitsV1.maximumWindowSeconds).toBeGreaterThanOrEqual(
      reportLimitsV1.defaultWindowSeconds,
    );
    expect(reportLimitsV1.defaultScheduleCadenceSeconds).toBeGreaterThanOrEqual(
      reportLimitsV1.scheduleCadenceMinimumSeconds,
    );
  });
});
