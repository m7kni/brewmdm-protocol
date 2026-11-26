import {
  type BrewConfigurationV1,
  brewConfigurationBooleanNamesV1,
  brewConfigurationHashRevisionV1,
  brewConfigurationIntegerBoundsV1,
  brewConfigurationLimitsV1,
} from "./brew-configuration-generated.js";
import {
  type BrewConfigurationV2,
  brewConfigurationBooleanNamesV2,
  brewConfigurationHashRevisionV2,
  brewConfigurationIntegerBoundsV2,
  brewConfigurationLimitsV2,
  brewConfigurationTimestampPatternV2,
} from "./brew-configuration-v2-generated.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";

export type {
  BrewConfigurationSettingV1,
  BrewConfigurationV1,
} from "./brew-configuration-generated.js";
export {
  brewConfigurationBooleanNamesV1,
  brewConfigurationHashRevisionV1,
  brewConfigurationIntegerBoundsV1,
  brewConfigurationLimitsV1,
} from "./brew-configuration-generated.js";
export type {
  BrewConfigurationSettingV2,
  BrewConfigurationV2,
} from "./brew-configuration-v2-generated.js";
export {
  brewConfigurationBooleanNamesV2,
  brewConfigurationHashRevisionV2,
  brewConfigurationIntegerBoundsV2,
  brewConfigurationLimitsV2,
} from "./brew-configuration-v2-generated.js";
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

const boolNamesV2 = new Set<string>(brewConfigurationBooleanNamesV2);
const integerBoundsV2: Readonly<Record<string, readonly [number, number]>> =
  brewConfigurationIntegerBoundsV2;
const timestampPatternV2 = new RegExp(brewConfigurationTimestampPatternV2, "u");

function validTimestampV2(value: unknown): boolean {
  if (typeof value !== "string" || timestampPatternV2.exec(value)?.[0] !== value) return false;
  // Check the written date, not the offset-adjusted instant. Date can normalise
  // impossible dates such as February 30 when constructing a UTC value.
  const date = value.slice(0, 10);
  const utcMidnight = new Date(`${date}T00:00:00Z`);
  return Number.isFinite(utcMidnight.valueOf()) && utcMidnight.toISOString().startsWith(`${date}T`);
}

/** Validate the exact v2 shape using only own record fields and indexed data. */
export function validBrewConfigurationV2(value: unknown): value is BrewConfigurationV2 {
  try {
    validatedWireV2(value);
    return true;
  } catch {
    return false;
  }
}

function validWireV2(value: unknown): value is BrewConfigurationV2 {
  if (
    !exact(value, fields) ||
    value.hashRevision !== brewConfigurationHashRevisionV2 ||
    typeof value.revision !== "number" ||
    !Number.isSafeInteger(value.revision) ||
    value.revision < brewConfigurationLimitsV2.minimumRevision ||
    value.revision > brewConfigurationLimitsV2.maximumRevision ||
    !validTimestampV2(value.issuedAt) ||
    !Array.isArray(value.settings) ||
    value.settings.length > brewConfigurationLimitsV2.maximumSettingRecords
  )
    return false;
  const names = new Set<string>();
  for (let index = 0; index < value.settings.length; index++) {
    const setting = value.settings[index];
    if (
      !exact(setting, settingFields) ||
      typeof setting.name !== "string" ||
      names.has(setting.name)
    )
      return false;
    names.add(setting.name);
    if (boolNamesV2.has(setting.name)) {
      if (typeof setting.value !== "boolean") return false;
    } else {
      if (!Object.hasOwn(integerBoundsV2, setting.name)) return false;
      const bound = integerBoundsV2[setting.name];
      if (
        !bound ||
        typeof setting.value !== "number" ||
        !Number.isSafeInteger(setting.value) ||
        setting.value < bound[0] ||
        setting.value > bound[1]
      )
        return false;
    }
  }
  return true;
}

/** Decode one v2 document at the raw JSON boundary. There is no v1 fallback. */
export function decodeBrewConfigurationV2(bytes: Uint8Array): BrewConfigurationV2 {
  let parsed: unknown;
  try {
    parsed = decodeStrictProtocolJSONObject(
      bytes,
      brewConfigurationLimitsV2.outerIngressBytes,
      brewConfigurationLimitsV2.nestingDepth,
      brewConfigurationLimitsV2.aggregateJsonNodes,
      undefined,
      true,
    );
  } catch {
    throw new BrewConfigurationProtocolError();
  }
  if (!validBrewConfigurationV2(parsed)) throw new BrewConfigurationProtocolError();
  return parsed;
}

function ownDataValueV2(value: object, key: PropertyKey, enumerable = false): unknown {
  const descriptor = Object.getOwnPropertyDescriptor(value, key);
  if (!descriptor || !Object.hasOwn(descriptor, "value") || (enumerable && !descriptor.enumerable))
    throw new BrewConfigurationProtocolError();
  return descriptor.value;
}

function copyDataRecordV2(value: unknown, keys: readonly string[]): Record<string, unknown> {
  if (!exact(value, keys)) throw new BrewConfigurationProtocolError();
  const record = Object.create(null) as Record<string, unknown>;
  for (const key of keys) record[key] = ownDataValueV2(value, key, true);
  return record;
}

function validatedWireV2(value: unknown): BrewConfigurationV2 {
  // Copy only own data, without calling getters or a caller's array iterator.
  const wire = copyDataRecordV2(value, fields);
  const input = wire.settings;
  if (!Array.isArray(input)) throw new BrewConfigurationProtocolError();
  const count = ownDataValueV2(input, "length");
  if (
    typeof count !== "number" ||
    !Number.isInteger(count) ||
    count < 0 ||
    count > brewConfigurationLimitsV2.maximumSettingRecords
  )
    throw new BrewConfigurationProtocolError();
  const settings = [];
  for (let index = 0; index < count; index++) {
    settings.push(copyDataRecordV2(ownDataValueV2(input, index), settingFields));
  }
  wire.settings = settings;
  if (!validWireV2(wire)) throw new BrewConfigurationProtocolError();
  return wire;
}

/** Encode one v2 document. This encoder does not define canonical digest bytes. */
export function encodeBrewConfigurationV2(value: BrewConfigurationV2): Uint8Array {
  const wire = validatedWireV2(value);
  // JSON.stringify needs only the indexed slots; no inherited toJSON may run.
  Object.setPrototypeOf(wire.settings, null);
  const bytes = new TextEncoder().encode(JSON.stringify(wire));
  if (bytes.byteLength > brewConfigurationLimitsV2.outerIngressBytes)
    throw new BrewConfigurationProtocolError();
  return bytes;
}
