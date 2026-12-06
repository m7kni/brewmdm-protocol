import { createHash } from "node:crypto";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import { deviceAuthenticationLimitsV2 as limits } from "./device-authentication-v2-generated.js";
import {
  adminScriptPolicyCapabilityV1,
  type ReaderCapabilityCandidateV2,
  readerCapabilityCandidateSchemaIdV2,
  versionCeilingsEnforcementCapabilityV1,
} from "./package-version-order-generated.js";
import {
  decodeReaderCapabilityCandidateV1,
  upgradeSafetyReaderCapabilityV1,
} from "./reader-capabilities.js";

const encoder = new TextEncoder();
const domain = "brewmdm.reader-capabilities/v1";
function fail(): never {
  throw new Error("invalid reader capability candidate v2");
}

// The tagged contract is selected and closed first. Reuse the public legacy
// identifier validator only, never dispatch/fallback to it on the original body.
function validate(
  value: unknown,
  allowEmpty: boolean,
): asserts value is ReaderCapabilityCandidateV2 {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail();
  const v = value as Record<string, unknown>;
  const required = ["schemaId", "deviceId", "keyId"];
  if (
    required.some((k) => !Object.hasOwn(v, k)) ||
    Object.keys(v).some((k) => !required.includes(k) && k !== "readerCapabilities") ||
    v.schemaId !== readerCapabilityCandidateSchemaIdV2
  )
    fail();
  if (
    typeof v.deviceId !== "string" ||
    typeof v.keyId !== "string" ||
    !v.deviceId.isWellFormed() ||
    !v.keyId.isWellFormed()
  )
    fail();
  if (Object.hasOwn(v, "readerCapabilities")) {
    if (!Array.isArray(v.readerCapabilities) || (!allowEmpty && v.readerCapabilities.length === 0))
      fail();
    validateSet(v.readerCapabilities);
  }
  decodeReaderCapabilityCandidateV1(
    encoder.encode(JSON.stringify({ deviceId: v.deviceId, keyId: v.keyId })),
  );
}
function validateSet(capabilities: readonly unknown[]): void {
  if (!Array.isArray(capabilities) || capabilities.length > limits.maximumReaderCapabilities)
    fail();
  for (let i = 0; i < capabilities.length; i++) {
    const c = capabilities[i];
    if (
      c !== upgradeSafetyReaderCapabilityV1 &&
      c !== versionCeilingsEnforcementCapabilityV1 &&
      c !== adminScriptPolicyCapabilityV1
    )
      fail();
    const previous = capabilities[i - 1];
    if (
      i > 0 &&
      (typeof previous !== "string" || Buffer.compare(Buffer.from(previous), Buffer.from(c)) >= 0)
    )
      fail();
  }
}

export function encodeReaderCapabilityCandidateV2(value: ReaderCapabilityCandidateV2): Uint8Array {
  validate(value, true);
  const raw = encoder.encode(
    JSON.stringify({
      schemaId: value.schemaId,
      deviceId: value.deviceId,
      keyId: value.keyId,
      ...(value.readerCapabilities !== undefined && value.readerCapabilities.length > 0
        ? { readerCapabilities: value.readerCapabilities }
        : {}),
    }),
  );
  decodeReaderCapabilityCandidateV2(raw);
  return raw;
}

export function decodeReaderCapabilityCandidateV2(raw: Uint8Array): ReaderCapabilityCandidateV2 {
  const value = decodeStrictProtocolJSONObject(
    raw,
    limits.authenticationIngressBytes,
    limits.nestingDepth,
    limits.aggregateJsonNodes,
  );
  validate(value, false);
  return value;
}

export function readerCapabilitySetDigestV2(capabilities: readonly string[]): string {
  validateSet(capabilities);
  const frame = (text: string): Uint8Array => {
    const bytes = encoder.encode(text);
    const header = Buffer.alloc(limits.frameLengthBytes);
    header.writeUInt16BE(bytes.length);
    return Buffer.concat([header, bytes]);
  };
  return createHash("sha256")
    .update(Buffer.concat([frame(domain), ...capabilities.map(frame)]))
    .digest("hex");
}

// This is data validation plus exact original-byte hashing, not authenticated
// capability, schema dispatch, a challenge/session, or an executable grant.
export function readerCapabilityCandidateBodyDigestV2(raw: Uint8Array): string {
  decodeReaderCapabilityCandidateV2(raw);
  return createHash("sha256").update(raw).digest("base64url");
}
