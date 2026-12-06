import { createHash, createPublicKey, verify } from "node:crypto";
import { validAdminScriptsV1 } from "./admin-script.js";
import {
  decodeCanonicalBase64urlV1,
  validateP256PublicKeyV1,
  validateP1363SignatureV1,
} from "./device-authentication.js";
import { decodeStrictProtocolJSONObject } from "./device-authentication-v2.js";
import {
  canonicalizeEffectivePolicyPayloadV2,
  decodeEffectivePolicyTransportV2,
  EffectivePolicyProtocolError,
  effectivePolicyDomainV2,
} from "./effective-policy.js";
import {
  type EffectivePolicyBundleV2,
  type EffectivePolicyPayloadV2,
  effectivePolicyProtocolLimitsV2 as limits,
  effectivePolicyProtocolSchemaPatternsV2 as patterns,
} from "./effective-policy-generated.js";
import { comparePackageVersionsV1 } from "./package-version-order.js";
import {
  adminScriptPolicyCapabilityV1,
  type EffectivePolicyBundleV4,
  type EffectivePolicyPayloadV4,
  effectivePolicySchemaIdV4,
  packageVersionOrderLimitsV1,
  versionCeilingsEnforcementCapabilityV1,
} from "./package-version-order-generated.js";
import {
  canonicalizeEffectivePolicyPayloadV3,
  type EffectivePolicyPayloadV3,
  versionLockVisibilityCapabilityV1,
} from "./version-lock.js";

const encoder = new TextEncoder();
function fail(): never {
  throw new EffectivePolicyProtocolError("invalid-transport");
}
const object = (v: unknown): v is Record<string, unknown> =>
  typeof v === "object" && v !== null && !Array.isArray(v);
const identity = new RegExp(patterns.effectivePolicyPackageIdentity);

// Shape checks cover the ORIGINAL complete V4 value, before any inherited
// semantic projection. Required nullable deadline is the only permitted null.
type Shape =
  | "text"
  | "integer"
  | "deadline"
  | { array: Shape }
  | { required: Record<string, Shape>; optional?: Record<string, Shape> };
const texts: Shape = { array: "text" };
const reference: Shape = { required: { kind: "text", identity: "text" } };
const section: Shape = {
  required: { admission: "text", allowed: texts, required: texts, prohibited: texts },
};
const payloadShape: Shape = {
  required: { schemaRevision: "text", formulae: section, casks: section },
  optional: {
    forbiddenLicences: texts,
    forbiddenPackages: { array: reference },
    allowedTaps: texts,
    administratorContact: { required: { email: "text" } },
    upgradeSafety: {
      required: {
        quietHours: {
          required: { startMinute: "integer", endMinute: "integer", timeZone: "text" },
        },
        packages: {
          array: {
            required: {
              package: reference,
              targetVersion: "text",
              upgradeRequirementId: "text",
              deadlineAt: "deadline",
              blockingBehavior: "text",
              blockingProcesses: { array: { required: { kind: "text", value: "text" } } },
            },
          },
        },
      },
    },
    versionLockAssignment: {
      required: {
        schemaId: "text",
        schemaVersion: "integer",
        semantic: "text",
        requiredConsumerCapability: "text",
        effectiveRevision: "integer",
        manifestDigest: "text",
        snapshotId: "text",
        issuedAt: "text",
      },
    },
    versionCeilings: { array: { required: { package: reference, maximumVersion: "text" } } },
    adminScripts: {
      array: {
        required: {
          scriptId: "text",
          revisionId: "text",
          source: "text",
          runAs: "text",
          schedule: { required: { kind: "text" }, optional: { intervalSeconds: "integer" } },
          limits: { required: { timeoutMillis: "integer", outputBytes: "integer" } },
          redactOutputKeys: texts,
        },
        optional: { attributeDefinitionId: "text" },
      },
    },
  },
};
const bundleShape: Shape = {
  required: {
    schemaId: "text",
    protocolVersion: "integer",
    instanceId: "text",
    deviceId: "text",
    baselineRevision: "integer",
    effectiveRevision: "integer",
    signingKeyEpoch: "integer",
    issuedAt: "integer",
    payload: payloadShape,
    canonicalPayloadSha256: "text",
    canonicalPayloadLength: "integer",
    signatures: { array: { required: { epoch: "integer", signature: "text" } } },
  },
};
function shape(value: unknown, expected: Shape): void {
  if (expected === "text") {
    if (typeof value !== "string" || !value.isWellFormed()) fail();
  } else if (expected === "integer" || expected === "deadline") {
    if (expected === "deadline" && value === null) return;
    if (
      typeof value !== "number" ||
      !Number.isSafeInteger(value) ||
      value < 0 ||
      value > limits.maximumSafeInteger ||
      Object.is(value, -0)
    )
      fail();
  } else if ("array" in expected) {
    if (!Array.isArray(value)) fail();
    for (const child of value) shape(child, expected.array);
  } else {
    if (!object(value)) fail();
    for (const key of Object.keys(expected.required)) if (!Object.hasOwn(value, key)) fail();
    for (const key of Object.keys(value)) {
      const child = Object.hasOwn(expected.required, key)
        ? expected.required[key]
        : expected.optional && Object.hasOwn(expected.optional, key)
          ? expected.optional[key]
          : undefined;
      if (child === undefined) fail();
      shape(value[key], child);
    }
  }
}
function parse(raw: Uint8Array): Record<string, unknown> {
  return decodeStrictProtocolJSONObject(
    raw,
    limits.outerIngressBytes,
    limits.nestingDepth,
    limits.aggregateJsonNodes,
    new Set(),
    true,
  );
}
function inheritedPayload(payload: EffectivePolicyPayloadV4): EffectivePolicyPayloadV3 {
  const { versionCeilings: _ceilings, adminScripts: _scripts, ...rest } = payload;
  return { ...rest, schemaRevision: "brewmdm.effective-policy/v3" };
}
function validatePayload(payload: EffectivePolicyPayloadV4): void {
  shape(payload, payloadShape);
  if (payload.schemaRevision !== "brewmdm.effective-policy/v4") fail();
  if (payload.adminScripts !== undefined && !validAdminScriptsV1(payload.adminScripts)) fail();
  const ceilings = payload.versionCeilings;
  if (ceilings !== undefined) {
    if (
      ceilings.length === 0 ||
      ceilings.length > packageVersionOrderLimitsV1.versionCeilingsEntries
    )
      fail();
    let previous: (typeof ceilings)[number] | undefined;
    for (const entry of ceilings) {
      const coordinate = entry.package;
      if (
        !identity.test(coordinate.identity) ||
        encoder.encode(coordinate.identity).length > limits.packageIdentityUTF8Bytes ||
        comparePackageVersionsV1(coordinate.kind, entry.maximumVersion, entry.maximumVersion)
          .relation !== "equal"
      )
        fail();
      if (previous !== undefined) {
        const kindOrder = Buffer.compare(
          Buffer.from(previous.package.kind),
          Buffer.from(coordinate.kind),
        );
        if (
          kindOrder > 0 ||
          (kindOrder === 0 &&
            Buffer.compare(
              Buffer.from(previous.package.identity),
              Buffer.from(coordinate.identity),
            ) >= 0)
        )
          fail();
      }
      previous = entry;
    }
  }
  // Public inherited semantic validation only. Never sign, verify or apply this
  // synthetic representation, and never use its canonical bytes for V4 authority.
  canonicalizeEffectivePolicyPayloadV3(inheritedPayload(payload));
}

export function canonicalizeEffectivePolicyPayloadV4(
  payload: EffectivePolicyPayloadV4,
): Uint8Array {
  validatePayload(payload);
  const bytes = encoder.encode(canonical(payload));
  if (bytes.length > limits.canonicalPayloadBytes) fail();
  return bytes;
}

export function decodeEffectivePolicyTransportV4(
  raw: Uint8Array,
  capabilities: readonly string[],
): EffectivePolicyBundleV4 {
  const original = parse(raw);
  shape(original, bundleShape);
  const value = original as unknown as EffectivePolicyBundleV4;
  validateBundle(value, capabilities);
  return value;
}
function validateBundle(value: EffectivePolicyBundleV4, capabilities: readonly string[]): void {
  shape(value, bundleShape);
  if (
    value.schemaId !== effectivePolicySchemaIdV4 ||
    value.protocolVersion !== 4 ||
    !capabilities.includes(versionCeilingsEnforcementCapabilityV1) ||
    (value.payload.adminScripts !== undefined &&
      !capabilities.includes(adminScriptPolicyCapabilityV1))
  )
    fail();
  const assignment = value.payload.versionLockAssignment;
  if (
    assignment !== undefined &&
    (!capabilities.includes(versionLockVisibilityCapabilityV1) ||
      assignment.effectiveRevision !== value.effectiveRevision)
  )
    fail();
  const canonicalPayload = canonicalizeEffectivePolicyPayloadV4(value.payload);
  if (
    canonicalPayload.length !== value.canonicalPayloadLength ||
    createHash("sha256").update(canonicalPayload).digest("base64url") !==
      value.canonicalPayloadSha256
  )
    fail();
  // Budget the COMPLETE final envelope with actual V4 ordinary-JSON quoting,
  // optional empty-array presence and wrapper overhead, not an inherited subset.
  parse(encoder.encode(canonical(value)));

  const { versionLockAssignment: _assignment, ...inherited } = inheritedPayload(value.payload);
  const payload: EffectivePolicyPayloadV2 = {
    ...inherited,
    schemaRevision: "brewmdm.effective-policy/v2",
  };
  const v2Canonical = canonicalizeEffectivePolicyPayloadV2(payload);
  const semanticOnly: EffectivePolicyBundleV2 = {
    ...value,
    schemaId: "urn:brewmdm:protocol:effective-policy:v2",
    protocolVersion: 2,
    payload,
    canonicalPayloadLength: v2Canonical.length,
    canonicalPayloadSha256: createHash("sha256").update(v2Canonical).digest("base64url"),
  };
  decodeEffectivePolicyTransportV2(encoder.encode(JSON.stringify(semanticOnly)));
}

export function buildEffectivePolicySignedBytesV4(
  value: EffectivePolicyBundleV4,
  capabilities: readonly string[],
): Uint8Array {
  validateBundle(value, capabilities);
  const uuid = (s: string) => Buffer.from(s.replaceAll("-", ""), "hex");
  const u64 = (n: number) => {
    const b = Buffer.alloc(limits.unsignedIntegerFrameBytes);
    b.writeBigUInt64BE(BigInt(n));
    return b;
  };
  const parts = [
    encoder.encode(effectivePolicyDomainV2),
    Uint8Array.of(4),
    uuid(value.instanceId),
    uuid(value.deviceId),
    u64(value.baselineRevision),
    u64(value.effectiveRevision),
    u64(value.signingKeyEpoch),
    u64(value.issuedAt),
    decodeCanonicalBase64urlV1(value.canonicalPayloadSha256, limits.payloadDigestBytes),
    u64(value.canonicalPayloadLength),
  ];
  return Buffer.concat(
    parts.map((p) => {
      const header = Buffer.alloc(limits.frameLengthBytes);
      header.writeUInt16BE(p.length);
      return Buffer.concat([header, p]);
    }),
  );
}

export function verifyEffectivePolicySignatureV4(
  publicKey: string,
  signature: string,
  value: EffectivePolicyBundleV4,
  capabilities: readonly string[],
): boolean {
  const signed = buildEffectivePolicySignedBytesV4(value, capabilities);
  const selected = value.signatures.at(-1);
  if (!selected || selected.epoch !== value.signingKeyEpoch || selected.signature !== signature)
    fail();
  const point = validateP256PublicKeyV1(publicKey);
  const signatureBytes = validateP1363SignatureV1(signature);
  const key = createPublicKey({
    format: "jwk",
    key: {
      kty: "EC",
      crv: "P-256",
      x: Buffer.from(point.slice(1, 33)).toString("base64url"),
      y: Buffer.from(point.slice(33)).toString("base64url"),
    },
  });
  return verify("sha256", signed, { key, dsaEncoding: "ieee-p1363" }, signatureBytes);
}

// Fixed ASCII schema member names sort identically in UTF-16 and UTF-8. The
// scalar/type/closure checks precede rendering, so JSON.stringify never repairs
// malformed UTF-16 or hides present undefined/empty members.
function canonical(value: unknown): string {
  if (Array.isArray(value)) return `[${value.map(canonical).join(",")}]`;
  if (object(value))
    return `{${Object.keys(value)
      .sort()
      .map((k) => `${JSON.stringify(k)}:${canonical(value[k])}`)
      .join(",")}}`;
  return JSON.stringify(value);
}
