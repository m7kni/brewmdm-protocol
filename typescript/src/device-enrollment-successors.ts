import { createHash } from "node:crypto";

import {
  DeviceAuthenticationV2ProtocolError,
  decodeStrictProtocolJSONObject,
} from "./device-authentication-v2.js";
import { deviceAuthenticationLimitsV2 } from "./device-authentication-v2-generated.js";
import { deviceEnrollmentCommitmentLimitsV1 } from "./device-enrollment-commitment-generated.js";
import {
  deviceEnrollmentCommitmentLimitsV2,
  matchesCommitmentV2Row,
} from "./device-enrollment-commitment-v2-generated.js";
import {
  type DeviceEnrollmentPlatformPrefixProposalV2,
  type DeviceEnrollmentRecordV2,
  matchesEnrollmentRecordV2,
} from "./device-enrollment-successors-generated.js";

const encoder = new TextEncoder();

function exactKeys(value: Record<string, unknown>, fields: string[]): boolean {
  return (
    Object.keys(value).length === fields.length && fields.every((key) => Object.hasOwn(value, key))
  );
}

/** Checks the v2 record shape, not how it was produced. */
export function decodeDeviceEnrollmentRecordV2(bytes: Uint8Array): DeviceEnrollmentRecordV2 {
  const limits = deviceAuthenticationLimitsV2;
  const value = decodeStrictProtocolJSONObject(
    bytes,
    limits.enrollmentIngressBytes,
    limits.nestingDepth,
    limits.aggregateJsonNodes,
  );
  if (
    !exactKeys(value, ["platform", "deviceIdentityCustody", "deviceIdentityCustodyClass"]) ||
    !matchesEnrollmentRecordV2(
      value.platform,
      value.deviceIdentityCustody,
      value.deviceIdentityCustodyClass,
    )
  )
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
