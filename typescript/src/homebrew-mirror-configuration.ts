import {
  homebrewMirrorConfigurationArtifactDomainNoFallbackV1,
  homebrewMirrorConfigurationLimitsV1,
  homebrewMirrorConfigurationPackageKindV1,
  homebrewMirrorConfigurationPublicAPIFallbackV1,
  homebrewMirrorConfigurationPublicEgressV1,
  homebrewMirrorConfigurationSchemaIdV1,
  homebrewMirrorConfigurationSourceBuildFallbackV1,
  type HomebrewMirrorConfigurationV1,
} from "./homebrew-mirror-configuration-generated.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";

export type { HomebrewMirrorConfigurationV1 } from "./homebrew-mirror-configuration-generated.js";
export {
  homebrewMirrorConfigurationArtifactDomainNoFallbackV1,
  homebrewMirrorConfigurationLimitsV1,
  homebrewMirrorConfigurationPackageKindV1,
  homebrewMirrorConfigurationPublicAPIFallbackV1,
  homebrewMirrorConfigurationPublicEgressV1,
  homebrewMirrorConfigurationSchemaIdV1,
  homebrewMirrorConfigurationSourceBuildFallbackV1,
} from "./homebrew-mirror-configuration-generated.js";

export class HomebrewMirrorConfigurationProtocolError extends Error {
  constructor(readonly code: "invalid-transport" | "invalid-envelope") {
    super(code);
    this.name = "HomebrewMirrorConfigurationProtocolError";
  }
}

const fields = [
  "schemaId",
  "protocolVersion",
  "apiBaseURL",
  "artifactBaseURL",
  "packageKind",
  "artifactDomainNoFallback",
  "publicAPIFallback",
  "publicEgress",
  "sourceBuildFallback",
] as const;
const asciiURLShape =
  /^https:\/\/(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])){3}|\[[0-9a-f:]+\])(?::[1-9][0-9]{0,4})?(?:\/[A-Za-z0-9!$&'()*+,;=:@._~-]+)*$/u;
const dnsLabel = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const ipv4Part = /^(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])$/u;
const legacyIPv4Part = /^(?:[0-9]+|0x[0-9a-f]*)$/u;
const pathSegment = /^[A-Za-z0-9!$&'()*+,;=:@._~-]+$/u;

function fail(code: HomebrewMirrorConfigurationProtocolError["code"]): never {
  throw new HomebrewMirrorConfigurationProtocolError(code);
}

function object(value: unknown): value is Record<string, unknown> {
  return (
    typeof value === "object" &&
    value !== null &&
    !Array.isArray(value) &&
    Object.keys(value).length === fields.length &&
    fields.every((field) => Object.hasOwn(value, field))
  );
}

function canonicalPort(value: string): string | undefined {
  if (!/^[1-9][0-9]{0,4}$/u.test(value)) return undefined;
  const port = Number(value);
  return port <= 65535 && port !== 443 && String(port) === value ? value : undefined;
}

function canonicalIPv4(value: string): boolean {
  const parts = value.split(".");
  return (
    parts.length === 4 &&
    parts.every((part) => ipv4Part.test(part) && String(Number(part)) === part)
  );
}

function legacyNumericIPv4Alias(value: string): boolean {
  const labels = value.split(".");
  return labels.length <= 4 && labels.every((label) => legacyIPv4Part.test(label));
}

function ipv6Groups(value: string): number[] | undefined {
  if (!/^[0-9a-f:]+$/u.test(value) || value.includes(":::") || value.split("::").length > 2) {
    return undefined;
  }
  const hasCompression = value.includes("::");
  const parts = hasCompression ? value.split("::") : [value, ""];
  const leftText = parts[0] ?? "";
  const rightText = parts[1] ?? "";
  const left = leftText === "" ? [] : leftText.split(":");
  const right = rightText === "" ? [] : rightText.split(":");
  if (
    [...left, ...right].some(
      (part) =>
        !/^[0-9a-f]{1,4}$/u.test(part) || String(Number.parseInt(part, 16).toString(16)) !== part,
    )
  ) {
    return undefined;
  }
  if (
    (!hasCompression && left.length !== 8) ||
    (hasCompression && left.length + right.length >= 8)
  ) {
    return undefined;
  }
  const groups = [
    ...left.map((part) => Number.parseInt(part, 16)),
    ...(hasCompression ? new Array(8 - left.length - right.length).fill(0) : []),
    ...right.map((part) => Number.parseInt(part, 16)),
  ];
  return groups.length === 8 ? groups : undefined;
}

function serializeIPv6(groups: readonly number[]): string {
  let bestStart = -1;
  let bestLength = 0;
  for (let index = 0; index < groups.length; ) {
    if (groups[index] !== 0) {
      index += 1;
      continue;
    }
    const start = index;
    while (index < groups.length && groups[index] === 0) index += 1;
    if (index - start >= 2 && index - start > bestLength) {
      bestStart = start;
      bestLength = index - start;
    }
  }
  const text = groups.map((group) => group.toString(16));
  if (bestLength === 0) return text.join(":");
  const left = text.slice(0, bestStart).join(":");
  const right = text.slice(bestStart + bestLength).join(":");
  return `${left}::${right}`;
}

function canonicalIPv6(value: string): boolean {
  const groups = ipv6Groups(value);
  return groups !== undefined && serializeIPv6(groups) === value;
}

function canonicalAuthority(value: string): string | undefined {
  if (value.startsWith("[")) {
    const closing = value.indexOf("]");
    if (closing < 0) return undefined;
    const host = value.slice(1, closing);
    const suffix = value.slice(closing + 1);
    if (!canonicalIPv6(host)) return undefined;
    if (suffix === "") return `[${host}]`;
    if (!suffix.startsWith(":")) return undefined;
    const port = canonicalPort(suffix.slice(1));
    return port === undefined ? undefined : `[${host}]:${port}`;
  }
  const separator = value.indexOf(":");
  const host = separator < 0 ? value : value.slice(0, separator);
  const suffix = separator < 0 ? "" : value.slice(separator);
  if (host === "" || (separator >= 0 && value.indexOf(":", separator + 1) >= 0)) return undefined;
  const validHost =
    canonicalIPv4(host) ||
    (!legacyNumericIPv4Alias(host) && host.split(".").every((label) => dnsLabel.test(label)));
  if (!validHost) return undefined;
  if (suffix === "") return host;
  const port = canonicalPort(suffix.slice(1));
  return port === undefined ? undefined : `${host}:${port}`;
}

function serializedCanonicalURL(value: string): string | undefined {
  if (!asciiURLShape.test(value)) return undefined;
  const remainder = value.slice("https://".length);
  const slash = remainder.indexOf("/");
  const authority = slash < 0 ? remainder : remainder.slice(0, slash);
  const path = slash < 0 ? "" : remainder.slice(slash);
  const canonical = canonicalAuthority(authority);
  if (canonical === undefined) return undefined;
  if (path !== "") {
    const segments = path.slice(1).split("/");
    if (
      segments.some(
        (segment) =>
          segment === "" || segment === "." || segment === ".." || !pathSegment.test(segment),
      )
    ) {
      return undefined;
    }
  }
  const serialized = `https://${canonical}${path}`;
  return serialized === value ? serialized : undefined;
}

/** Returns true only for a canonical coordinate accepted by this protocol cut. */
export function isCanonicalHomebrewMirrorURLV1(value: unknown): value is string {
  return typeof value === "string" && serializedCanonicalURL(value) !== undefined;
}

function utf8Bytes(value: string): number {
  return new TextEncoder().encode(value).byteLength;
}

export function validHomebrewMirrorConfigurationV1(
  value: unknown,
): value is HomebrewMirrorConfigurationV1 {
  if (!object(value)) return false;
  const configuration = value as Record<string, unknown>;
  return (
    configuration.schemaId === homebrewMirrorConfigurationSchemaIdV1 &&
    configuration.protocolVersion === 1 &&
    isCanonicalHomebrewMirrorURLV1(configuration.apiBaseURL) &&
    isCanonicalHomebrewMirrorURLV1(configuration.artifactBaseURL) &&
    utf8Bytes(configuration.apiBaseURL) <=
      homebrewMirrorConfigurationLimitsV1.apiBaseURLUTF8Bytes &&
    utf8Bytes(configuration.artifactBaseURL) <=
      homebrewMirrorConfigurationLimitsV1.artifactBaseURLUTF8Bytes &&
    configuration.packageKind === homebrewMirrorConfigurationPackageKindV1 &&
    configuration.artifactDomainNoFallback ===
      homebrewMirrorConfigurationArtifactDomainNoFallbackV1 &&
    configuration.publicAPIFallback === homebrewMirrorConfigurationPublicAPIFallbackV1 &&
    configuration.publicEgress === homebrewMirrorConfigurationPublicEgressV1 &&
    configuration.sourceBuildFallback === homebrewMirrorConfigurationSourceBuildFallbackV1
  );
}

export function decodeHomebrewMirrorConfigurationV1(
  bytes: Uint8Array,
): HomebrewMirrorConfigurationV1 {
  let value: Record<string, unknown>;
  try {
    value = decodeStrictProtocolJSONObject(
      bytes,
      homebrewMirrorConfigurationLimitsV1.ingressBytes,
      homebrewMirrorConfigurationLimitsV1.nestingDepth,
      homebrewMirrorConfigurationLimitsV1.aggregateJsonNodes,
      new Set(["protocolVersion"]),
    );
  } catch {
    fail("invalid-transport");
  }
  if (!validHomebrewMirrorConfigurationV1(value)) fail("invalid-envelope");
  return value;
}

export function encodeHomebrewMirrorConfigurationV1(
  value: HomebrewMirrorConfigurationV1,
): Uint8Array {
  if (!validHomebrewMirrorConfigurationV1(value)) fail("invalid-envelope");
  const ordered = {
    schemaId: value.schemaId,
    protocolVersion: value.protocolVersion,
    apiBaseURL: value.apiBaseURL,
    artifactBaseURL: value.artifactBaseURL,
    packageKind: value.packageKind,
    artifactDomainNoFallback: value.artifactDomainNoFallback,
    publicAPIFallback: value.publicAPIFallback,
    publicEgress: value.publicEgress,
    sourceBuildFallback: value.sourceBuildFallback,
  };
  const bytes = new TextEncoder().encode(JSON.stringify(ordered));
  if (bytes.byteLength > homebrewMirrorConfigurationLimitsV1.ingressBytes) {
    fail("invalid-transport");
  }
  return bytes;
}
