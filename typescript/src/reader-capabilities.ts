import { createHash } from "node:crypto";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { deviceAuthenticationLimitsV2 } from "./device-authentication-v2-generated.js";

export const upgradeSafetyReaderCapabilityV1 = "upgrade-safety-reader/v1" as const;
const domain = "brewmdm.reader-capabilities/v1";

export interface ReaderCapabilityCandidateV1 {
  readonly deviceId: string;
  readonly keyId: string;
  readonly readerCapabilities?: readonly [typeof upgradeSafetyReaderCapabilityV1];
}

export function encodeReaderCapabilityCandidateV1(value: ReaderCapabilityCandidateV1): Uint8Array {
  const candidate = {
    deviceId: value.deviceId,
    keyId: value.keyId,
    ...(value.readerCapabilities !== undefined && value.readerCapabilities.length > 0
      ? { readerCapabilities: value.readerCapabilities }
      : {}),
  };
  const raw = new TextEncoder().encode(JSON.stringify(candidate));
  decodeReaderCapabilityCandidateV1(raw);
  return raw;
}

export function decodeReaderCapabilityCandidateV1(raw: Uint8Array): ReaderCapabilityCandidateV1 {
  const candidate = decodeStrictProtocolJSONObject(
    raw,
    deviceAuthenticationLimitsV2.authenticationIngressBytes,
    deviceAuthenticationLimitsV2.nestingDepth,
    deviceAuthenticationLimitsV2.aggregateJsonNodes,
  );
  const keys = Object.keys(candidate).sort().join(",");
  if (keys !== "deviceId,keyId" && keys !== "deviceId,keyId,readerCapabilities") {
    throw new Error("invalid reader capability candidate");
  }
  const uuid = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
  if (
    typeof candidate.deviceId !== "string" ||
    typeof candidate.keyId !== "string" ||
    !uuid.test(candidate.deviceId) ||
    !uuid.test(candidate.keyId)
  )
    throw new Error("invalid reader capability candidate");
  const capabilities = candidate.readerCapabilities;
  if (capabilities !== undefined) {
    if (
      !Array.isArray(capabilities) ||
      capabilities.length === 0 ||
      !validReaderCapabilitySetV1(capabilities)
    ) {
      throw new Error("invalid reader capability candidate");
    }
    return {
      deviceId: candidate.deviceId,
      keyId: candidate.keyId,
      readerCapabilities: Object.freeze([upgradeSafetyReaderCapabilityV1]) as readonly [
        typeof upgradeSafetyReaderCapabilityV1,
      ],
    };
  }
  return { deviceId: candidate.deviceId, keyId: candidate.keyId };
}

export function readerCapabilitySetDigestV1(capabilities: readonly string[]): string {
  if (!validReaderCapabilitySetV1(capabilities)) {
    throw new Error("invalid reader capability set");
  }
  const frame = (value: string) => {
    const bytes = new TextEncoder().encode(value);
    if (bytes.length > 0xffff) throw new Error("invalid reader capability set");
    return new Uint8Array([bytes.length >>> 8, bytes.length & 255, ...bytes]);
  };
  return createHash("sha256")
    .update(
      Buffer.concat([
        Buffer.from(frame(domain)),
        ...capabilities.map((c) => Buffer.from(frame(c))),
      ]),
    )
    .digest("hex");
}

function validReaderCapabilitySetV1(
  capabilities: readonly unknown[],
): capabilities is readonly string[] {
  return (
    capabilities.length <= deviceAuthenticationLimitsV2.maximumReaderCapabilities &&
    capabilities.every((capability, index) => {
      if (capability !== upgradeSafetyReaderCapabilityV1) return false;
      if (index === 0) return true;
      const previous = capabilities[index - 1];
      return typeof previous === "string" && previous < capability;
    })
  );
}
