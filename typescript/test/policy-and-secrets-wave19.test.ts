import { describe, expect, it } from "vitest";
import { readFileSync } from "node:fs";
import {
  agentDiagnosticsLevelsOrderedV1,
  agentDiagnosticsLimitsV1,
  decodeAgentDiagnosticsConfigurationV1,
  decodeEffectivePolicyPayloadV2,
  decodeEndpointSecretDeliveryV1,
  decodeEndpointSecretReceiptV1,
  decodeInstallCandidateLicenceEvidenceV1,
} from "../src/index.js";

describe("Wave 19 strict decoder contracts", () => {
  it("accepts every Wave 19 repository vector", () => {
    const vector = (name: string) =>
      readFileSync(new URL(`../../vectors/valid/${name}`, import.meta.url));
    expect(
      decodeEndpointSecretDeliveryV1(vector("endpoint-secret-delivery-v1.json")),
    ).toBeDefined();
    expect(
      decodeInstallCandidateLicenceEvidenceV1(vector("install-candidate-licence-evidence-v1.json")),
    ).toBeDefined();
    expect(
      decodeEffectivePolicyPayloadV2(vector("effective-policy-policy-terms-v2.json")),
    ).toBeDefined();
    expect(
      decodeAgentDiagnosticsConfigurationV1(vector("agent-diagnostics-level-v1.json")),
    ).toBeDefined();
  });
  it("refuses every shared administrator-contact invalid payload", () => {
    const corpus = JSON.parse(
      readFileSync(
        new URL("../../vectors/invalid/effective-policy-v2.json", import.meta.url),
        "utf8",
      ),
    ) as {
      cases: readonly { readonly id: string; readonly payload?: string }[];
      payloads: Record<string, unknown>;
    };
    const names = corpus.cases
      .filter((entry) => entry.id.startsWith("administrator-contact-"))
      .map((entry) => entry.payload as string);
    expect(names.length).toBe(6);
    for (const name of names) {
      expect(() =>
        decodeEffectivePolicyPayloadV2(Buffer.from(JSON.stringify(corpus.payloads[name]))),
      ).toThrow();
    }
  });
  it("refuses an administrator contact carrying an unknown member", () => {
    const payload = {
      schemaRevision: "brewmdm.effective-policy/v2",
      formulae: { admission: "open", allowed: [], required: [], prohibited: [] },
      casks: { admission: "open", allowed: [], required: [], prohibited: [] },
      administratorContact: { email: "it-support@example.com", displayName: "IT" },
    };
    expect(() => decodeEffectivePolicyPayloadV2(Buffer.from(JSON.stringify(payload)))).toThrow();
  });
  it("makes endpoint filesystem locations and receipt values unrepresentable", () => {
    const base = {
      protocolVersion: 1,
      operationId: "11111111-1111-4111-8111-111111111111",
      deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
      offerDigest: "A".repeat(43),
      deliveryId: "33333333-3333-4333-8333-333333333333",
    };
    expect(() =>
      decodeEndpointSecretDeliveryV1(
        Buffer.from(
          JSON.stringify({
            ...base,
            schemaId: "urn:brewmdm:protocol:endpoint-secret-delivery:v1",
            bindings: [
              {
                secretId: "44444444-4444-4444-8444-444444444444",
                revisionId: "55555555-5555-4555-8555-555555555555",
                environmentVariableName: "BREWMDM_TEST_MARKER",
                wrappedValue: "synthetic-marker",
                path: "/tmp/value",
              },
            ],
          }),
        ),
      ),
    ).toThrow("invalid endpoint secret protocol");
    expect(() =>
      decodeEndpointSecretReceiptV1(
        Buffer.from(
          JSON.stringify({
            ...base,
            schemaId: "urn:brewmdm:protocol:endpoint-secret-receipt:v1",
            bindings: [
              {
                secretId: "44444444-4444-4444-8444-444444444444",
                revisionId: "55555555-5555-4555-8555-555555555555",
                environmentVariableName: "BREWMDM_TEST_MARKER",
                wrappedValue: "synthetic-marker",
              },
            ],
            acceptedAt: 1786489200,
          }),
        ),
      ),
    ).toThrow("invalid endpoint secret protocol");
  });

  it("rejects contradictory candidate evidence", () => {
    expect(() =>
      decodeInstallCandidateLicenceEvidenceV1(
        Buffer.from(
          JSON.stringify({
            schemaId: "urn:brewmdm:protocol:install-candidate-licence-evidence:v1",
            protocolVersion: 1,
            observationId: "11111111-1111-4111-8111-111111111111",
            collectedAt: "2026-08-11T22:00:00.000Z",
            candidate: { kind: "formula", identity: "homebrew/core/example-formula" },
            closureComplete: true,
            packages: [
              {
                package: { kind: "formula", identity: "homebrew/core/example-formula" },
                direct: true,
                closureDepth: 1,
                licenceExpression: "Apache-2.0",
              },
            ],
          }),
        ),
      ),
    ).toThrow("invalid install candidate licence evidence");
  });

  it("rejects malformed policy terms", () => {
    const base = {
      schemaRevision: "brewmdm.effective-policy/v2",
      formulae: { admission: "open", allowed: [], required: [], prohibited: [] },
      casks: { admission: "open", allowed: [], required: [], prohibited: [] },
    };
    expect(() =>
      decodeEffectivePolicyPayloadV2(
        Buffer.from(JSON.stringify({ ...base, allowedTaps: ["z/repo", "a/repo"] })),
      ),
    ).toThrow("invalid-payload");
    expect(() =>
      decodeEffectivePolicyPayloadV2(
        Buffer.from(JSON.stringify({ ...base, forbiddenLicences: ["Apache-2.0 OR GPL-3.0-only"] })),
      ),
    ).toThrow("invalid-payload");
  });

  it("keeps diagnostics vocabulary bounded and record content closed", () => {
    expect(agentDiagnosticsLevelsOrderedV1).toHaveLength(
      agentDiagnosticsLimitsV1.maximumDiagnosticsLevelVocabularyEntries,
    );
    expect(() =>
      decodeAgentDiagnosticsConfigurationV1(
        Buffer.from(
          JSON.stringify({
            schemaId: "urn:brewmdm:protocol:agent-diagnostics-configuration:v1",
            protocolVersion: 1,
            levels: {
              daemon: "debug",
              containment: "info",
              rootHelper: "error",
              content: "richer",
            },
            issuedAt: 1786365086,
            expiresAt: 1786365146,
          }),
        ),
      ),
    ).toThrow();
  });
});
