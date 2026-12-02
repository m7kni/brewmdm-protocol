import { createHash } from "node:crypto";

import {
  DeviceAuthenticationV2ProtocolError,
  decodeStrictProtocolJSONObject,
} from "./device-authentication-v2.js";
import { deviceEnrollmentCommitmentLimitsV1 } from "./device-enrollment-commitment-generated.js";
import {
  deviceEnrollmentCommitmentLimitsV2,
  matchesCommitmentV2Row,
} from "./device-enrollment-commitment-v2-generated.js";
import {
  type DeviceEnrollmentPlatformPrefixProposalV2,
  type DeviceEnrollmentRecordV2,
  enrollmentRecordV2CustodyClass,
  matchesEnrollmentRecordV2,
} from "./device-enrollment-successors-generated.js";

const encoder = new TextEncoder();

function exactKeys(value: Record<string, unknown>, fields: string[]): boolean {
  return (
    Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key))
  );
}

/**
 * Builds the record the server stores for a completed v2 commitment. Pass the platform and custody
 * from that verified commitment: the class comes from the pair table and cannot be supplied. The
 * record is a typed value with no byte form, so it has no decoder and no byte bound. It does not
 * verify where the key lives.
 */
export function deviceEnrollmentRecordV2(
  platform: unknown,
  deviceIdentityCustody: unknown,
): DeviceEnrollmentRecordV2 {
  const deviceIdentityCustodyClass = enrollmentRecordV2CustodyClass(
    platform,
    deviceIdentityCustody,
  );
  if (deviceIdentityCustodyClass === undefined)
    throw new DeviceAuthenticationV2ProtocolError("invalid-transport");
  return {
    platform,
    deviceIdentityCustody,
    deviceIdentityCustodyClass,
  } as DeviceEnrollmentRecordV2;
}

/**
 * Refuses a typed record that is not exactly a pair-table row. It is mandatory on every record read
 * back from storage.
 */
export function validateDeviceEnrollmentRecordV2(value: unknown): DeviceEnrollmentRecordV2 {
  if (
    typeof value !== "object" ||
    value === null ||
    Array.isArray(value) ||
    !exactKeys(value as Record<string, unknown>, [
      "platform",
      "deviceIdentityCustody",
      "deviceIdentityCustodyClass",
    ])
  )
    throw new DeviceAuthenticationV2ProtocolError("invalid-transport");
  const { platform, deviceIdentityCustody, deviceIdentityCustodyClass } = value as Record<
    string,
    unknown
  >;
  if (!matchesEnrollmentRecordV2(platform, deviceIdentityCustody, deviceIdentityCustodyClass))
    throw new DeviceAuthenticationV2ProtocolError("invalid-transport");
  return value as DeviceEnrollmentRecordV2;
}

/** Validates only v2. Select the proposal revision from the held claim context. */
export function decodeDeviceEnrollmentPlatformPrefixProposalV2(
  bytes: Uint8Array,
): DeviceEnrollmentPlatformPrefixProposalV2 {
  const limits = deviceEnrollmentCommitmentLimitsV1;
  const value = decodeStrictProtocolJSONObject(
    bytes,
    limits.ingressBytes,
    limits.nestingDepth,
    limits.aggregateJsonNodes,
  );
  const { platform, deviceIdentityCustody, homebrewPrefix } = value;
  if (
    !exactKeys(value, ["platform", "deviceIdentityCustody", "homebrewPrefix"]) ||
    typeof platform !== "string" ||
    typeof deviceIdentityCustody !== "string" ||
    typeof homebrewPrefix !== "string" ||
    encoder.encode(deviceIdentityCustody).length >
      deviceEnrollmentCommitmentLimitsV2.deviceIdentityCustodyUtf8Bytes ||
    encoder.encode(homebrewPrefix).length > limits.homebrewPrefixUtf8Bytes ||
    !matchesCommitmentV2Row(platform, deviceIdentityCustody, homebrewPrefix)
  )
    throw new DeviceAuthenticationV2ProtocolError("invalid-transport");
  return value as DeviceEnrollmentPlatformPrefixProposalV2;
}

/** Validates v2 and binds the original proposal bytes, not a JSON re-encoding. */
export function platformPrefixProposalBodyDigestV2(bytes: Uint8Array): string {
  decodeDeviceEnrollmentPlatformPrefixProposalV2(bytes);
  return createHash("sha256").update(bytes).digest("base64url");
}

/** The platform, custody and prefix that a proposal, commitment or completion receipt repeats. */
export interface DeviceCustodyTripleV2 {
  readonly platform: string;
  readonly deviceIdentityCustody: string;
  readonly homebrewPrefix: string;
}

/**
 * Refuses unless every triple is exactly one row of the pair table and repeats the retained claim's
 * platform and custody. Run it before consuming a challenge, writing a receipt or changing endpoint
 * state. It cannot see a missing record: the caller must pass a triple for every record its boundary
 * requires. Equality binds a declaration; it does not verify where the key lives.
 */
export function requireEqualCustodyV2(
  claim: Pick<DeviceCustodyTripleV2, "platform" | "deviceIdentityCustody">,
  triples: readonly DeviceCustodyTripleV2[],
): void {
  // An untyped caller's Set or bare triple has no length to loop over, so it would pass unchecked.
  if (!Array.isArray(triples) || triples.length === 0)
    throw new DeviceAuthenticationV2ProtocolError("invalid-transport");
  // Index every slot: array methods such as every() skip holes, and an iterator can be replaced.
  for (let index = 0; index < triples.length; index++) {
    if (!Object.hasOwn(triples, index))
      throw new DeviceAuthenticationV2ProtocolError("invalid-transport");
    const triple = triples[index];
    if (
      !triple ||
      triple.platform !== claim.platform ||
      triple.deviceIdentityCustody !== claim.deviceIdentityCustody ||
      !matchesCommitmentV2Row(triple.platform, triple.deviceIdentityCustody, triple.homebrewPrefix)
    )
      throw new DeviceAuthenticationV2ProtocolError("invalid-transport");
  }
}
