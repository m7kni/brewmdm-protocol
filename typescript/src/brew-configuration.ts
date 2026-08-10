import {
  brewConfigurationBooleanNamesV1,
  brewConfigurationHashRevisionV1,
  brewConfigurationIntegerBoundsV1,
  brewConfigurationLimitsV1,
  type BrewConfigurationV1,
} from "./brew-configuration-generated.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
export {
  brewConfigurationBooleanNamesV1,
  brewConfigurationHashRevisionV1,
  brewConfigurationIntegerBoundsV1,
  brewConfigurationLimitsV1,
} from "./brew-configuration-generated.js";
export type {
  BrewConfigurationSettingV1,
  BrewConfigurationV1,
} from "./brew-configuration-generated.js";
export class BrewConfigurationProtocolError extends Error {
  constructor() {
    super("invalid brew configuration");
  }
}
const boolNames = new Set<string>(brewConfigurationBooleanNamesV1);
const integerBounds = brewConfigurationIntegerBoundsV1 as Record<string, readonly [number, number]>;
const fields = ["hashRevision", "revision", "issuedAt", "settings"];
const settingFields = ["name", "value"];
const exact = (x: unknown, keys: readonly string[]): x is Record<string, unknown> =>
  typeof x === "object" &&
  x !== null &&
  !Array.isArray(x) &&
  Object.keys(x).length === keys.length &&
  keys.every((k) => Object.hasOwn(x, k));
export function validBrewConfigurationV1(value: unknown): value is BrewConfigurationV1 {
  if (
    !exact(value, fields) ||
    value.hashRevision !== brewConfigurationHashRevisionV1 ||
    !Number.isSafeInteger(value.revision) ||
    (value.revision as number) < 0 ||
    typeof value.issuedAt !== "string" ||
    Number.isNaN(Date.parse(value.issuedAt)) ||
    !Array.isArray(value.settings) ||
    value.settings.length > brewConfigurationLimitsV1.maximumSettingRecords
  )
    return false;
  const names = new Set<string>();
  return value.settings.every((setting) => {
    if (
      !exact(setting, settingFields) ||
      typeof setting.name !== "string" ||
      names.has(setting.name)
    )
      return false;
    names.add(setting.name);
    if (boolNames.has(setting.name)) return typeof setting.value === "boolean";
    const bound = integerBounds[setting.name];
    return (
      !!bound &&
      typeof setting.value === "number" &&
      Number.isSafeInteger(setting.value) &&
      setting.value >= bound[0] &&
      setting.value <= bound[1]
    );
  });
}
export function decodeBrewConfigurationV1(bytes: Uint8Array): BrewConfigurationV1 {
  let parsed: unknown;
  try {
    parsed = decodeStrictProtocolJSONObject(
      bytes,
      brewConfigurationLimitsV1.outerIngressBytes,
      brewConfigurationLimitsV1.nestingDepth,
      brewConfigurationLimitsV1.aggregateJsonNodes,
    );
  } catch {
    throw new BrewConfigurationProtocolError();
  }
  if (!validBrewConfigurationV1(parsed)) throw new BrewConfigurationProtocolError();
  return parsed;
}
export function encodeBrewConfigurationV1(value: BrewConfigurationV1): Uint8Array {
  if (!validBrewConfigurationV1(value)) throw new BrewConfigurationProtocolError();
  const bytes = new TextEncoder().encode(JSON.stringify(value));
  if (bytes.byteLength > brewConfigurationLimitsV1.outerIngressBytes)
    throw new BrewConfigurationProtocolError();
  return bytes;
}
