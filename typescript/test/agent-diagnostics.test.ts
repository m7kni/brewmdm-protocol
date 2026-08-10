import { describe, expect, it } from "vitest";
import {
  type AgentDiagnosticsConfigurationV1,
  agentDiagnosticsConfigurationExpiredV1,
  agentDiagnosticsConfigurationSchemaIdV1,
  agentDiagnosticsDefaultLevelV1,
  agentDiagnosticsLevelsOrderedV1,
  agentDiagnosticsLimitsV1,
  decodeAgentDiagnosticsConfigurationV1,
  defaultAgentDiagnosticsLevelsV1,
  encodeAgentDiagnosticsConfigurationV1,
} from "../src/index.js";

const issuedAt = 1786365086;

function configuration(
  overrides: Partial<AgentDiagnosticsConfigurationV1> = {},
): AgentDiagnosticsConfigurationV1 {
  return {
    schemaId: agentDiagnosticsConfigurationSchemaIdV1,
    protocolVersion: 1,
    levels: { daemon: "debug", containment: "info", rootHelper: "error" },
    issuedAt,
    expiresAt: issuedAt + agentDiagnosticsLimitsV1.maximumRaisedLevelSeconds,
    ...overrides,
  } as AgentDiagnosticsConfigurationV1;
}

describe("agent diagnostics configuration v1", () => {
  it("round-trips a live configuration", () => {
    const value = configuration();
    expect(
      decodeAgentDiagnosticsConfigurationV1(encodeAgentDiagnosticsConfigurationV1(value)),
    ).toEqual(value);
  });

  it("is exactly the three levels BrewMDMEndpointLogLevel has", () => {
    // No `warn`: a level no record can ever be emitted at would be a
    // vocabulary value that lies about the system.
    expect([...agentDiagnosticsLevelsOrderedV1]).toEqual(["error", "info", "debug"]);
    expect(agentDiagnosticsDefaultLevelV1).toBe("info");
    expect(defaultAgentDiagnosticsLevelsV1()).toEqual({
      daemon: "info",
      containment: "info",
      rootHelper: "info",
    });
    expect(() =>
      decodeAgentDiagnosticsConfigurationV1(
        Buffer.from(
          JSON.stringify(
            configuration({
              levels: { daemon: "warn", containment: "info", rootHelper: "info" } as never,
            }),
          ),
        ),
      ),
    ).toThrow("invalid-envelope");
  });

  it("always expires, and never beyond the ceiling", () => {
    // A document with no upper bound on its validity is how a Mac someone
    // forgot about stays at debug forever.
    const beyond = configuration({
      expiresAt: issuedAt + agentDiagnosticsLimitsV1.maximumRaisedLevelSeconds + 1,
    });
    expect(() => encodeAgentDiagnosticsConfigurationV1(beyond)).toThrow("invalid-envelope");
    expect(() =>
      encodeAgentDiagnosticsConfigurationV1(configuration({ expiresAt: issuedAt })),
    ).toThrow("invalid-envelope");
    const value = configuration();
    expect(agentDiagnosticsConfigurationExpiredV1(value, value.expiresAt - 1)).toBe(false);
    expect(agentDiagnosticsConfigurationExpiredV1(value, value.expiresAt)).toBe(true);
  });

  it("refuses anything the closed shape does not name", () => {
    for (const raw of [
      JSON.stringify({ ...configuration(), administratorContact: "it@example.test" }),
      JSON.stringify({ ...configuration(), schemaId: "urn:brewmdm:protocol:other:v1" }),
      JSON.stringify({ ...configuration(), protocolVersion: 2 }),
      JSON.stringify({ ...configuration(), levels: { daemon: "info", containment: "info" } }),
      JSON.stringify({ ...configuration(), issuedAt: -1 }),
      '{"schemaId":"urn:brewmdm:protocol:agent-diagnostics-configuration:v1"}',
      "not json",
    ]) {
      expect(() => decodeAgentDiagnosticsConfigurationV1(Buffer.from(raw)), raw).toThrow(
        /invalid-(envelope|transport)/u,
      );
    }
  });

  it("refuses a body over the ingress ceiling", () => {
    const oversized = Buffer.alloc(agentDiagnosticsLimitsV1.outerIngressBytes + 1, 0x20);
    expect(() => decodeAgentDiagnosticsConfigurationV1(oversized)).toThrow("invalid-transport");
  });
});
