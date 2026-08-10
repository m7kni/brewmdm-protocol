import {
  agentDiagnosticsConfigurationSchemaIdV1,
  agentDiagnosticsDefaultLevelV1,
  agentDiagnosticsLevelsOrderedV1,
  agentDiagnosticsLimitsV1,
  type AgentDiagnosticsConfigurationV1,
  type AgentDiagnosticsLevelsV1,
  type AgentDiagnosticsLevelV1,
} from "./agent-diagnostics-generated.js";

export type {
  AgentDiagnosticsConfigurationV1,
  AgentDiagnosticsLevelsV1,
  AgentDiagnosticsLevelV1,
} from "./agent-diagnostics-generated.js";
export {
  agentDiagnosticsConfigurationSchemaIdV1,
  agentDiagnosticsDefaultLevelV1,
  agentDiagnosticsLevelsOrderedV1,
  agentDiagnosticsLimitsV1,
} from "./agent-diagnostics-generated.js";

export class AgentDiagnosticsProtocolError extends Error {
  constructor(readonly code: "invalid-transport" | "invalid-envelope") {
    super(code);
    this.name = "AgentDiagnosticsProtocolError";
  }
}

const components = ["daemon", "containment", "rootHelper"] as const;

function fail(code: "invalid-transport" | "invalid-envelope"): never {
  throw new AgentDiagnosticsProtocolError(code);
}

function object(value: unknown, fields: readonly string[]): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

export function validAgentDiagnosticsLevelV1(value: unknown): value is AgentDiagnosticsLevelV1 {
  return (
    typeof value === "string" &&
    (agentDiagnosticsLevelsOrderedV1 as readonly string[]).includes(value)
  );
}

function safeInteger(value: unknown): value is number {
  return (
    typeof value === "number" &&
    Number.isSafeInteger(value) &&
    value >= 0 &&
    value <= agentDiagnosticsLimitsV1.maximumSafeInteger
  );
}

function validLevels(value: unknown): value is AgentDiagnosticsLevelsV1 {
  if (!object(value, components)) return false;
  const levels = value as Record<string, unknown>;
  return components.every((component) => validAgentDiagnosticsLevelV1(levels[component]));
}

/**
 * The two rules JSON Schema cannot express, because they are arithmetic. Both
 * matter: a document with no upper bound on its validity is how a Mac someone
 * forgot about stays at `debug` forever, and the endpoint is the authority on
 * expiry precisely so a control plane that goes away cannot leave one there.
 */
export function validAgentDiagnosticsConfigurationV1(
  value: unknown,
): value is AgentDiagnosticsConfigurationV1 {
  if (!object(value, ["schemaId", "protocolVersion", "levels", "issuedAt", "expiresAt"]))
    return false;
  const configuration = value as Record<string, unknown>;
  if (
    configuration.schemaId !== agentDiagnosticsConfigurationSchemaIdV1 ||
    configuration.protocolVersion !== 1 ||
    !validLevels(configuration.levels) ||
    !safeInteger(configuration.issuedAt) ||
    !safeInteger(configuration.expiresAt)
  )
    return false;
  const issuedAt = configuration.issuedAt as number;
  const expiresAt = configuration.expiresAt as number;
  return (
    expiresAt > issuedAt &&
    expiresAt - issuedAt <= agentDiagnosticsLimitsV1.maximumRaisedLevelSeconds
  );
}

export function decodeAgentDiagnosticsConfigurationV1(
  bytes: Uint8Array,
): AgentDiagnosticsConfigurationV1 {
  if (bytes.byteLength > agentDiagnosticsLimitsV1.outerIngressBytes) fail("invalid-transport");
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes);
  } catch {
    fail("invalid-transport");
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    fail("invalid-transport");
  }
  if (!validAgentDiagnosticsConfigurationV1(parsed)) fail("invalid-envelope");
  return parsed;
}

/**
 * What the control plane emits. It must not be able to produce a document it
 * cannot read back, so this validates through exactly the decode rules.
 */
export function encodeAgentDiagnosticsConfigurationV1(
  configuration: AgentDiagnosticsConfigurationV1,
): Uint8Array {
  if (!validAgentDiagnosticsConfigurationV1(configuration)) fail("invalid-envelope");
  const bytes = new TextEncoder().encode(JSON.stringify(configuration));
  if (bytes.byteLength > agentDiagnosticsLimitsV1.outerIngressBytes) fail("invalid-transport");
  return bytes;
}

/**
 * An expired configuration is not an error: the endpoint applies the default,
 * so the failure mode is always toward the quiet level.
 */
export function agentDiagnosticsConfigurationExpiredV1(
  configuration: AgentDiagnosticsConfigurationV1,
  nowEpochSeconds: number,
): boolean {
  return nowEpochSeconds >= configuration.expiresAt;
}

/** All three components at the default level, ready to serve an unconfigured device. */
export function defaultAgentDiagnosticsLevelsV1(): AgentDiagnosticsLevelsV1 {
  return {
    daemon: agentDiagnosticsDefaultLevelV1,
    containment: agentDiagnosticsDefaultLevelV1,
    rootHelper: agentDiagnosticsDefaultLevelV1,
  };
}
