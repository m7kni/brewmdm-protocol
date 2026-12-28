import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  commandLineToolsPathV4,
  commandLineToolsStatesV4,
  commandLineToolsVersionPatternV4,
  type CustomAttributeDefinitionsV1,
  type CustomAttributeValuesV1,
  customAttributesLimitsV1 as ca,
  type DeviceFactsV1,
  type DeviceFactsV2,
  type DeviceFactsV3,
  type DeviceFactsV4,
  type DeviceFactsV5,
  deviceFactsLimitsV5 as df5,
  deviceFactsLimitsV3 as df3,
  deviceFactsLimitsV4 as df4,
  homebrewDependencyEdgesLimitsV1 as de,
  deviceFactsLimitsV1 as df,
  type HomebrewDependencyEdgesV1,
} from "./device-inventory-generated.js";

export * from "./device-inventory-generated.js";
export class DeviceInventoryProtocolError extends Error {
  constructor() {
    super("invalid device inventory protocol record");
  }
}
const exact = (v: unknown, keys: readonly string[]): v is Record<string, unknown> =>
  typeof v === "object" &&
  v !== null &&
  !Array.isArray(v) &&
  Object.keys(v).length === keys.length &&
  keys.every((k) => Object.hasOwn(v, k));
const exactOptional = (
  v: unknown,
  required: readonly string[],
  optional: readonly string[],
): v is Record<string, unknown> =>
  typeof v === "object" &&
  v !== null &&
  !Array.isArray(v) &&
  required.every((k) => Object.hasOwn(v, k)) &&
  Object.keys(v).every(
    (k) =>
      required.includes(k) || (optional.includes(k) && (v as Record<string, unknown>)[k] !== null),
  );
const grantStates = ["granted", "denied", "undetermined"];
const profileScopes = ["device", "user"];
const bytes = (v: unknown, max: number, nullable = false): v is string | null =>
  (nullable && v === null) ||
  (typeof v === "string" && v.length > 0 && new TextEncoder().encode(v).length <= max);
const inventoryTimestampPattern =
  /^([0-9]{4}-[0-9]{2}-[0-9]{2}T(?:[01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9])(?:\.([0-9]+))?(Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])$/u;

function inventoryInstant(value: unknown): readonly [number, number] | undefined {
  if (typeof value !== "string") return undefined;
  const match = inventoryTimestampPattern.exec(value);
  if (match === null || match[0] !== value) return undefined;
  const [, whole, fraction, zone] = match;
  const utc = Date.parse(`${whole}Z`);
  // Check the local calendar fields before applying the offset: Date.parse rolls invalid days over.
  if (!Number.isFinite(utc) || new Date(utc).toISOString() !== `${whole}.000Z`) return undefined;
  const milliseconds = zone === "Z" ? utc : Date.parse(`${whole}${zone}`);
  // Compare whole seconds and their fraction separately to preserve nanosecond precision.
  return [milliseconds, Number((fraction ?? "").slice(0, 9).padEnd(9, "0"))];
}

const date = (value: unknown): value is string => inventoryInstant(value) !== undefined;

function notAfter(value: unknown, collectedAt: string): boolean {
  if (value === null) return true;
  const stamp = inventoryInstant(value);
  const collected = inventoryInstant(collectedAt);
  return (
    stamp !== undefined &&
    collected !== undefined &&
    (stamp[0] < collected[0] || (stamp[0] === collected[0] && stamp[1] <= collected[1]))
  );
}
const uint = (v: unknown, max: number, nullable = false): v is number | null =>
  (nullable && v === null) ||
  (typeof v === "number" && Number.isSafeInteger(v) && v >= 0 && v <= max);
const uuid = (v: unknown) =>
  typeof v === "string" &&
  /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/iu.test(v);
const nullableBool = (v: unknown) => v === null || typeof v === "boolean";
function decode(
  bytes: Uint8Array,
  limits: { outerIngressBytes: number; nestingDepth: number; aggregateJsonNodes: number },
): Record<string, unknown> {
  try {
    return decodeStrictProtocolJSONObject(
      bytes,
      limits.outerIngressBytes,
      limits.nestingDepth,
      limits.aggregateJsonNodes,
    );
  } catch {
    throw new DeviceInventoryProtocolError();
  }
}
export function decodeDeviceFactsV1(raw: Uint8Array): DeviceFactsV1 {
  const v = decode(raw, df);
  const os = v.operatingSystem,
    h = v.hardware,
    r = v.runtime,
    s = v.security;
  if (
    !exactOptional(
      v,
      ["hashRevision", "collectedAt", "operatingSystem", "hardware", "runtime", "security"],
      ["configurationProfiles"],
    ) ||
    v.hashRevision !== "brewmdm.device-facts/v1" ||
    !date(v.collectedAt) ||
    !exact(os, ["name", "version", "build"]) ||
    os.name !== "macOS" ||
    !bytes(os.version, df.osVersionUtf8Bytes) ||
    !bytes(os.build, df.osBuildUtf8Bytes) ||
    !exact(h, [
      "modelIdentifier",
      "marketingName",
      "architecture",
      "chip",
      "physicalMemoryBytes",
      "storageCapacityBytes",
      "storageFreeBytes",
      "serialNumber",
    ]) ||
    !bytes(h.modelIdentifier, df.modelIdentifierUtf8Bytes, true) ||
    !bytes(h.marketingName, df.marketingNameUtf8Bytes, true) ||
    !["arm64", "x86_64"].includes(h.architecture as string) ||
    !bytes(h.chip, df.chipUtf8Bytes, true) ||
    !uint(h.physicalMemoryBytes, df.maximumByteQuantity, true) ||
    !uint(h.storageCapacityBytes, df.maximumByteQuantity, true) ||
    !uint(h.storageFreeBytes, df.maximumByteQuantity, true) ||
    !bytes(h.serialNumber, df.serialNumberUtf8Bytes, true) ||
    (h.storageFreeBytes !== null &&
      h.storageCapacityBytes !== null &&
      (h.storageFreeBytes as number) > (h.storageCapacityBytes as number)) ||
    !exact(r, ["uptimeSeconds", "lastBootAt", "locale", "timeZone"]) ||
    !uint(r.uptimeSeconds, df.maximumUptimeSeconds, true) ||
    !notAfter(r.lastBootAt, v.collectedAt) ||
    !bytes(r.locale, df.localeUtf8Bytes, true) ||
    !bytes(r.timeZone, df.timeZoneUtf8Bytes, true) ||
    !exactOptional(
      s,
      [
        "systemIntegrityProtectionEnabled",
        "fileVaultEnabled",
        "gatekeeperEnabled",
        "firewallEnabled",
        "secureBoot",
        "xprotectVersion",
      ],
      ["daemonPrivacyGrants"],
    ) ||
    (s.daemonPrivacyGrants !== undefined &&
      (!exact(s.daemonPrivacyGrants, ["fullDiskAccess", "appManagement"]) ||
        !grantStates.includes(s.daemonPrivacyGrants.fullDiskAccess as string) ||
        !grantStates.includes(s.daemonPrivacyGrants.appManagement as string))) ||
    !nullableBool(s.systemIntegrityProtectionEnabled) ||
    !nullableBool(s.fileVaultEnabled) ||
    !nullableBool(s.gatekeeperEnabled) ||
    !nullableBool(s.firewallEnabled) ||
    !(s.secureBoot === null || ["full", "medium", "none"].includes(s.secureBoot as string)) ||
    !bytes(s.xprotectVersion, df.xprotectVersionUtf8Bytes, true) ||
    !configurationProfiles(v.configurationProfiles, v.collectedAt as string)
  )
    throw new DeviceInventoryProtocolError();
  return v as unknown as DeviceFactsV1;
}
export function decodeDeviceFactsV2(raw: Uint8Array): DeviceFactsV2 {
  const v = decode(raw, df);
  const os = v.operatingSystem,
    h = v.hardware,
    r = v.runtime,
    s = v.security;
  if (
    !exactOptional(
      v,
      ["hashRevision", "collectedAt", "operatingSystem", "hardware", "runtime", "security"],
      ["configurationProfiles", "homebrewPrefixObservations"],
    ) ||
    v.hashRevision !== "brewmdm.device-facts/v2" ||
    !date(v.collectedAt) ||
    !exact(os, ["name", "version", "build"]) ||
    os.name !== "macOS" ||
    !bytes(os.version, df.osVersionUtf8Bytes) ||
    !bytes(os.build, df.osBuildUtf8Bytes) ||
    !exact(h, [
      "modelIdentifier",
      "marketingName",
      "architecture",
      "chip",
      "physicalMemoryBytes",
      "storageCapacityBytes",
      "storageFreeBytes",
      "serialNumber",
    ]) ||
    !bytes(h.modelIdentifier, df.modelIdentifierUtf8Bytes, true) ||
    !bytes(h.marketingName, df.marketingNameUtf8Bytes, true) ||
    !["arm64", "x86_64"].includes(h.architecture as string) ||
    !bytes(h.chip, df.chipUtf8Bytes, true) ||
    !uint(h.physicalMemoryBytes, df.maximumByteQuantity, true) ||
    !uint(h.storageCapacityBytes, df.maximumByteQuantity, true) ||
    !uint(h.storageFreeBytes, df.maximumByteQuantity, true) ||
    !bytes(h.serialNumber, df.serialNumberUtf8Bytes, true) ||
    (h.storageFreeBytes !== null &&
      h.storageCapacityBytes !== null &&
      (h.storageFreeBytes as number) > (h.storageCapacityBytes as number)) ||
    !exact(r, ["uptimeSeconds", "lastBootAt", "locale", "timeZone"]) ||
    !uint(r.uptimeSeconds, df.maximumUptimeSeconds, true) ||
    !notAfter(r.lastBootAt, v.collectedAt) ||
    !bytes(r.locale, df.localeUtf8Bytes, true) ||
    !bytes(r.timeZone, df.timeZoneUtf8Bytes, true) ||
    !exactOptional(
      s,
      [
        "systemIntegrityProtectionEnabled",
        "fileVaultEnabled",
        "gatekeeperEnabled",
        "firewallEnabled",
        "secureBoot",
        "xprotectVersion",
      ],
      ["daemonPrivacyGrants"],
    ) ||
    (s.daemonPrivacyGrants !== undefined &&
      (!exact(s.daemonPrivacyGrants, ["fullDiskAccess", "appManagement"]) ||
        !grantStates.includes(s.daemonPrivacyGrants.fullDiskAccess as string) ||
        !grantStates.includes(s.daemonPrivacyGrants.appManagement as string))) ||
    !nullableBool(s.systemIntegrityProtectionEnabled) ||
    !nullableBool(s.fileVaultEnabled) ||
    !nullableBool(s.gatekeeperEnabled) ||
    !nullableBool(s.firewallEnabled) ||
    !(s.secureBoot === null || ["full", "medium", "none"].includes(s.secureBoot as string)) ||
    !bytes(s.xprotectVersion, df.xprotectVersionUtf8Bytes, true) ||
    !configurationProfiles(v.configurationProfiles, v.collectedAt as string) ||
    (v.homebrewPrefixObservations !== undefined &&
      (!exact(v.homebrewPrefixObservations, ["optHomebrew", "usrLocal"]) ||
        !["present", "absent", "undetermined"].includes(
          v.homebrewPrefixObservations.optHomebrew as string,
        ) ||
        !["present", "absent", "undetermined"].includes(
          v.homebrewPrefixObservations.usrLocal as string,
        )))
  )
    throw new DeviceInventoryProtocolError();
  return v as unknown as DeviceFactsV2;
}
const requiredMembersV3 = [
  "hashRevision",
  "platform",
  "collectedAt",
  "operatingSystem",
  "hardware",
  "runtime",
  "security",
];
const validHardwareV3 = (h: unknown): h is Record<string, unknown> =>
  exact(h, [
    "modelIdentifier",
    "marketingName",
    "architecture",
    "chip",
    "physicalMemoryBytes",
    "storageCapacityBytes",
    "storageFreeBytes",
    "serialNumber",
  ]) &&
  bytes(h.modelIdentifier, df.modelIdentifierUtf8Bytes, true) &&
  bytes(h.marketingName, df.marketingNameUtf8Bytes, true) &&
  ["arm64", "x86_64"].includes(h.architecture as string) &&
  bytes(h.chip, df.chipUtf8Bytes, true) &&
  uint(h.physicalMemoryBytes, df.maximumByteQuantity, true) &&
  uint(h.storageCapacityBytes, df.maximumByteQuantity, true) &&
  uint(h.storageFreeBytes, df.maximumByteQuantity, true) &&
  bytes(h.serialNumber, df.serialNumberUtf8Bytes, true) &&
  (h.storageFreeBytes === null ||
    h.storageCapacityBytes === null ||
    (h.storageFreeBytes as number) <= (h.storageCapacityBytes as number));
const validRuntimeV3 = (r: unknown, collectedAt: string): boolean =>
  exact(r, ["uptimeSeconds", "lastBootAt", "locale", "timeZone"]) &&
  uint(r.uptimeSeconds, df.maximumUptimeSeconds, true) &&
  bytes(r.locale, df.localeUtf8Bytes, true) &&
  bytes(r.timeZone, df.timeZoneUtf8Bytes, true) &&
  notAfter(r.lastBootAt, collectedAt);
const validMacOSFactsBody = (v: Record<string, unknown>, required: readonly string[]): boolean => {
  const os = v.operatingSystem,
    s = v.security,
    p = v.homebrewPrefixObservations;
  return (
    exactOptional(v, required, ["configurationProfiles", "homebrewPrefixObservations"]) &&
    date(v.collectedAt) &&
    exact(os, ["name", "version", "build"]) &&
    os.name === "macOS" &&
    bytes(os.version, df.osVersionUtf8Bytes) &&
    bytes(os.build, df.osBuildUtf8Bytes) &&
    validHardwareV3(v.hardware) &&
    validRuntimeV3(v.runtime, v.collectedAt as string) &&
    exactOptional(
      s,
      [
        "systemIntegrityProtectionEnabled",
        "fileVaultEnabled",
        "gatekeeperEnabled",
        "firewallEnabled",
        "secureBoot",
        "xprotectVersion",
      ],
      ["daemonPrivacyGrants"],
    ) &&
    (s.daemonPrivacyGrants === undefined ||
      (exact(s.daemonPrivacyGrants, ["fullDiskAccess", "appManagement"]) &&
        grantStates.includes(s.daemonPrivacyGrants.fullDiskAccess as string) &&
        grantStates.includes(s.daemonPrivacyGrants.appManagement as string))) &&
    nullableBool(s.systemIntegrityProtectionEnabled) &&
    nullableBool(s.fileVaultEnabled) &&
    nullableBool(s.gatekeeperEnabled) &&
    nullableBool(s.firewallEnabled) &&
    (s.secureBoot === null || ["full", "medium", "none"].includes(s.secureBoot as string)) &&
    bytes(s.xprotectVersion, df.xprotectVersionUtf8Bytes, true) &&
    configurationProfiles(v.configurationProfiles, v.collectedAt as string) &&
    (p === undefined ||
      (exact(p, ["optHomebrew", "usrLocal"]) &&
        ["present", "absent", "undetermined"].includes(p.optHomebrew as string) &&
        ["present", "absent", "undetermined"].includes(p.usrLocal as string)))
  );
};
const validLinuxFactsBody = (v: Record<string, unknown>, members: readonly string[]): boolean => {
  const os = v.operatingSystem,
    h = v.hardware,
    s = v.security;
  return (
    exact(v, members) &&
    date(v.collectedAt) &&
    exact(os, ["name", "distributionId", "version", "kernelRelease"]) &&
    os.name === "Linux" &&
    bytes(os.distributionId, df3.distributionIdUtf8Bytes, true) &&
    (os.distributionId === null || /^[a-z0-9._-]+$/u.test(os.distributionId as string)) &&
    bytes(os.version, df.osVersionUtf8Bytes, true) &&
    bytes(os.kernelRelease, df3.kernelReleaseUtf8Bytes) &&
    validHardwareV3(h) &&
    h.marketingName === null &&
    h.serialNumber === null &&
    validRuntimeV3(v.runtime, v.collectedAt as string) &&
    exact(s, ["uefiSecureBoot", "kernelLockdown", "selinux", "appArmor", "rootVolumeEncryption"]) &&
    ["enabled", "disabled", "not-uefi", "unknown"].includes(s.uefiSecureBoot as string) &&
    ["none", "integrity", "confidentiality", "unknown"].includes(s.kernelLockdown as string) &&
    ["enforcing", "permissive", "not-active", "unknown"].includes(s.selinux as string) &&
    ["enabled", "not-active", "unknown"].includes(s.appArmor as string) &&
    ["dm-crypt", "none", "unknown"].includes(s.rootVolumeEncryption as string)
  );
};
// The platform selects the branch before anything else is read. There is no default branch.
export function decodeDeviceFactsV3(raw: Uint8Array): DeviceFactsV3 {
  const v = decode(raw, df);
  if (
    v.platform === "macos" &&
    v.hashRevision === "brewmdm.device-facts/v3" &&
    validMacOSFactsBody(v, requiredMembersV3)
  )
    return v as unknown as DeviceFactsV3;
  if (
    v.platform === "linux" &&
    v.hashRevision === "brewmdm.device-facts/v3" &&
    validLinuxFactsBody(v, requiredMembersV3)
  )
    return v as unknown as DeviceFactsV3;
  throw new DeviceInventoryProtocolError();
}
const requiredMembersV4 = [...requiredMembersV3, "commandLineTools"];
const versionV4 = new RegExp(commandLineToolsVersionPatternV4, "u");
function validCommandLineToolsV4(tools: unknown): boolean {
  if (!exact(tools, ["state", "version", "path"])) return false;
  if (tools.state === "installed") {
    return (
      tools.path === commandLineToolsPathV4 &&
      (tools.version === null ||
        (typeof tools.version === "string" &&
          bytes(tools.version, df4.commandLineToolsVersionUtf8Bytes) &&
          versionV4.test(tools.version)))
    );
  }
  return (
    tools.path === null &&
    tools.version === null &&
    commandLineToolsStatesV4.some((state) => state === tools.state)
  );
}

/** Decodes the original bytes of the closed Mac V4 record without revision fallback. */
export function decodeDeviceFactsV4(raw: Uint8Array): DeviceFactsV4 {
  const v = decode(raw, df);
  if (
    v.hashRevision === "brewmdm.device-facts/v4" &&
    v.platform === "macos" &&
    validMacOSFactsBody(v, requiredMembersV4) &&
    validCommandLineToolsV4(v.commandLineTools)
  )
    return v as unknown as DeviceFactsV4;
  throw new DeviceInventoryProtocolError();
}

/** Encodes valid V4 facts without dropping required null members. */
export function encodeDeviceFactsV4(facts: DeviceFactsV4): Uint8Array {
  const raw = new TextEncoder().encode(JSON.stringify(facts));
  decodeDeviceFactsV4(raw);
  return raw;
}

function ubuntuTime(value: unknown): number {
  if (
    typeof value !== "string" ||
    value.startsWith("0000") ||
    !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/u.test(value)
  )
    return NaN;
  const instant = inventoryInstant(value);
  return instant ? instant[0] / 1000 : NaN;
}

function validUbuntuAssessment(v: unknown, collected: number): boolean {
  if (exact(v, ["state"])) return v.state === "stale" || v.state === "unavailable";
  if (
    !exact(v, ["state", "observedAt", "indexExpiresAt", "updates"]) ||
    v.state !== "complete" ||
    !Array.isArray(v.updates) ||
    v.updates.length > df5.maximumUpdates
  )
    return false;
  const observed = ubuntuTime(v.observedAt);
  const expires = ubuntuTime(v.indexExpiresAt);
  if (
    !(
      observed <= collected &&
      collected - observed <= df5.maximumAssessmentAgeSeconds &&
      collected < expires &&
      expires - observed <= df5.maximumIndexLifetimeSeconds
    )
  )
    return false;
  const identities = new Set<string>();
  const version = (s: unknown) =>
    typeof s === "string" &&
    s.length <= df5.packageVersionUtf8Bytes &&
    /^[A-Za-z0-9.+:~-]+$/u.test(s);
  for (const row of v.updates) {
    if (
      !exact(row, ["name", "architecture", "installed", "candidate", "eligibility"]) ||
      typeof row.name !== "string" ||
      row.name.length > df5.packageNameUtf8Bytes ||
      !/^[a-z0-9][a-z0-9+.-]+$/u.test(row.name) ||
      typeof row.architecture !== "string" ||
      row.architecture.length > df5.packageArchitectureUtf8Bytes ||
      !/^[a-z0-9-]+$/u.test(row.architecture) ||
      !version(row.installed) ||
      !version(row.candidate) ||
      row.installed === row.candidate ||
      !["eligible", "held", "blocked"].includes(row.eligibility as string)
    )
      return false;
    const key = `${row.name}:${row.architecture}`;
    if (identities.has(key)) return false;
    identities.add(key);
  }
  return true;
}

/** Decode an Ubuntu assessment without treating missing or expired evidence as an empty list. */
export function decodeDeviceFactsV5(raw: Uint8Array): DeviceFactsV5 {
  const v = decode(raw, df5);
  const collected = ubuntuTime(v.collectedAt);
  if (
    v.hashRevision !== "brewmdm.device-facts/v5" ||
    v.platform !== "linux" ||
    !validLinuxFactsBody(v, [...requiredMembersV3, "ubuntuSecurityUpdates"]) ||
    !exact(v.operatingSystem, ["name", "distributionId", "version", "kernelRelease"]) ||
    v.operatingSystem.distributionId !== "ubuntu" ||
    v.operatingSystem.version !== "24.04" ||
    !Number.isFinite(collected) ||
    !validUbuntuAssessment(v.ubuntuSecurityUpdates, collected)
  ) {
    throw new DeviceInventoryProtocolError();
  }
  return v as unknown as DeviceFactsV5;
}

/** Encode all the required Linux members, including nulls. */
export function encodeDeviceFactsV5(facts: DeviceFactsV5): Uint8Array {
  const raw = new TextEncoder().encode(JSON.stringify(facts));
  decodeDeviceFactsV5(raw);
  return raw;
}

function configurationProfiles(v: unknown, collectedAt: string): boolean {
  if (v === undefined) return true;
  if (!Array.isArray(v) || v.length > df.maximumConfigurationProfiles) return false;
  const seen = new Set<string>();
  for (const p of v) {
    if (
      !exact(p, ["identifier", "uuid", "displayName", "organization", "installedAt", "scope"]) ||
      !bytes(p.identifier, df.profileIdentifierUtf8Bytes) ||
      !bytes(p.uuid, df.profileUuidUtf8Bytes) ||
      !bytes(p.displayName, df.profileDisplayNameUtf8Bytes, true) ||
      !bytes(p.organization, df.profileOrganizationUtf8Bytes, true) ||
      !notAfter(p.installedAt, collectedAt) ||
      !profileScopes.includes(p.scope as string)
    )
      return false;
    const key = `${p.scope}\u0000${p.uuid}`;
    if (seen.has(key)) return false;
    seen.add(key);
  }
  return true;
}
const types = ["string", "integer", "boolean", "date-time"];
export function decodeCustomAttributeDefinitionsV1(raw: Uint8Array): CustomAttributeDefinitionsV1 {
  const v = decode(raw, ca);
  if (
    !exact(v, ["hashRevision", "revision", "issuedAt", "definitions"]) ||
    v.hashRevision !== "brewmdm.custom-attribute-definitions/v1" ||
    !uint(v.revision, ca.maximumRevision) ||
    !date(v.issuedAt) ||
    !Array.isArray(v.definitions) ||
    v.definitions.length > ca.maximumDefinitions
  )
    throw new DeviceInventoryProtocolError();
  const seen = new Set<string>();
  for (const d of v.definitions) {
    if (
      !exact(d, ["definitionId", "name", "valueType"]) ||
      !uuid(d.definitionId) ||
      seen.has(d.definitionId as string) ||
      !bytes(d.name, ca.definitionNameUtf8Bytes) ||
      !types.includes(d.valueType as string)
    )
      throw new DeviceInventoryProtocolError();
    seen.add(d.definitionId as string);
  }
  return v as unknown as CustomAttributeDefinitionsV1;
}
export function decodeCustomAttributeValuesV1(raw: Uint8Array): CustomAttributeValuesV1 {
  const v = decode(raw, ca);
  if (
    !exact(v, ["hashRevision", "collectedAt", "values"]) ||
    v.hashRevision !== "brewmdm.custom-attribute-values/v1" ||
    !date(v.collectedAt) ||
    !Array.isArray(v.values) ||
    v.values.length > ca.maximumValues
  )
    throw new DeviceInventoryProtocolError();
  const seen = new Set<string>();
  for (const x of v.values) {
    if (
      !exact(x, ["definitionId", "valueType", "value"]) ||
      !uuid(x.definitionId) ||
      seen.has(x.definitionId as string) ||
      !types.includes(x.valueType as string)
    )
      throw new DeviceInventoryProtocolError();
    seen.add(x.definitionId as string);
    if (
      x.value !== null &&
      !(
        (x.valueType === "string" && bytes(x.value, ca.stringValueUtf8Bytes)) ||
        (x.valueType === "date-time" && date(x.value) && bytes(x.value, ca.stringValueUtf8Bytes)) ||
        (x.valueType === "integer" &&
          typeof x.value === "number" &&
          Number.isSafeInteger(x.value) &&
          Math.abs(x.value) <= ca.maximumIntegerMagnitude) ||
        (x.valueType === "boolean" && typeof x.value === "boolean")
      )
    )
      throw new DeviceInventoryProtocolError();
  }
  return v as unknown as CustomAttributeValuesV1;
}
const identity = (v: unknown): v is { tap: string | null; token: string } =>
  exact(v, ["tap", "token"]) &&
  bytes(v.tap, de.tapUtf8Bytes, true) &&
  bytes(v.token, de.tokenUtf8Bytes) &&
  typeof v.token === "string" &&
  !v.token.includes("/") &&
  (v.tap === null || (typeof v.tap === "string" && /^[^/]+\/[^/]+$/u.test(v.tap)));
export function decodeHomebrewDependencyEdgesV1(raw: Uint8Array): HomebrewDependencyEdgesV1 {
  const v = decode(raw, de);
  if (
    !exact(v, ["hashRevision", "collectedAt", "packages"]) ||
    v.hashRevision !== "brewmdm.homebrew-dependency-edges/v1" ||
    !date(v.collectedAt) ||
    !Array.isArray(v.packages) ||
    v.packages.length > de.maximumPackageRecords
  )
    throw new DeviceInventoryProtocolError();
  const packages = new Set<string>();
  for (const p of v.packages) {
    if (
      !exact(p, ["identity", "declaredDependencies", "installedDependencies"]) ||
      !identity(p.identity) ||
      !Array.isArray(p.declaredDependencies) ||
      !Array.isArray(p.installedDependencies) ||
      p.declaredDependencies.length > de.maximumEdgesPerPackage ||
      p.installedDependencies.length > de.maximumEdgesPerPackage
    )
      throw new DeviceInventoryProtocolError();
    const key = JSON.stringify(p.identity);
    if (packages.has(key)) throw new DeviceInventoryProtocolError();
    packages.add(key);
    for (const list of [p.declaredDependencies, p.installedDependencies]) {
      const seen = new Set<string>();
      for (const i of list) {
        if (!identity(i) || seen.has(JSON.stringify(i))) throw new DeviceInventoryProtocolError();
        seen.add(JSON.stringify(i));
      }
    }
  }
  return v as unknown as HomebrewDependencyEdgesV1;
}
