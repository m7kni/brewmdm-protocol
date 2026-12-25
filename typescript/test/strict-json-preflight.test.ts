import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { describe, expect, it } from "vitest";
import {
  decodeStrictJSONValue,
  isScalarString,
  preflightStrictJSON,
  StrictJsonPreflightError,
} from "../src/strict-json-preflight.js";
import {
  DeviceAuthenticationProtocolError,
  DeviceAuthenticationV2ProtocolError,
  DeviceLifecycleProtocolError,
  decodeDeviceAuthenticationTransportV1,
  decodeDeviceAuthenticationTransportV2,
  decodeDeviceEnrollmentTransportV1,
  decodeDeviceEnrollmentTransportV2,
  decodeDeviceKeyRotationTransportV1,
  decodeDeviceReEnrollmentTransportV1,
  decodeEffectivePolicyPayloadV2,
  decodeEffectivePolicyTransportV2,
  decodeEffectivePolicyTransportV3,
  decodeEndpointUpdateManifestV1,
  decodeEndpointUpdateRefusalRequestV1,
  decodeEndpointUpdateResolveResponseV1,
  decodeEndpointUpdateRolloutV1,
  decodeEndpointUpdateStageRequestV1,
  decodeEndpointUpdateTerminalOutcomeRequestV1,
  decodeHomebrewInventoryContentV1,
  decodeHomebrewInventoryMetadataV1,
  decodeHomebrewInventorySnapshotV1,
  decodeHomebrewInventorySnapshotV2,
  decodeInteractiveClaimInitiationV3,
  decodePolicyTrustBootstrapTransportV2,
  decodePolicyTrustTransitionTransportV2,
  decodeRollbackDirectiveV1,
  decodeRuntimeSurfaceStatusV1,
  decodeVersionLockManifestV1,
  decodeVersionLockReceiptV1,
  EffectivePolicyProtocolError,
  EndpointUpdateProtocolError,
  HomebrewInventoryProtocolError,
  RuntimeSurfaceStatusProtocolError,
  VersionLockProtocolError,
  versionLockVisibilityCapabilityV1,
} from "../src/index.js";

const repositoryRoot = resolve(new URL("../../", import.meta.url).pathname);
const encoder = new TextEncoder();

function readVector(relativePath: string): Record<string, unknown> {
  return JSON.parse(readFileSync(resolve(repositoryRoot, relativePath), "utf8")) as Record<
    string,
    unknown
  >;
}

/** Encode a value whose string fields contain raw `bad\ud800value` escapes on the wire. */
function encodeWithSurrogateEscape(value: unknown, placeholder: string): Uint8Array {
  const json = JSON.stringify(value).replaceAll(placeholder, "bad\\ud800value");
  return encoder.encode(json);
}

describe("strict-json-preflight shared helper (AC1)", () => {
  it("enforces byte, depth, and node limits with typed metadata and allows unbounded depth/nodes when omitted", () => {
    const valid = encoder.encode('{"a":[1,2]}');
    expect(
      decodeStrictJSONValue(valid, {
        maximumBytes: valid.byteLength,
        nestingDepth: 2,
        aggregateJsonNodes: 4,
      }),
    ).toEqual({ a: [1, 2] });

    // Oversized bytes fail before UTF-8 decoding.
    const invalidUtf8OverLimit = new Uint8Array([0xff, 0xff, 0xff]);
    expect(() => decodeStrictJSONValue(invalidUtf8OverLimit, { maximumBytes: 2 })).toThrowError(
      expect.objectContaining({
        name: StrictJsonPreflightError.name,
        code: "limit-exceeded",
        limit: "maximumBytes",
      }),
    );

    expect(() =>
      decodeStrictJSONValue(valid, { maximumBytes: 64, nestingDepth: 1, aggregateJsonNodes: 10 }),
    ).toThrowError(
      expect.objectContaining({
        code: "limit-exceeded",
        limit: "nestingDepth",
      }),
    );

    expect(() =>
      decodeStrictJSONValue(valid, { maximumBytes: 64, nestingDepth: 4, aggregateJsonNodes: 3 }),
    ).toThrowError(
      expect.objectContaining({
        code: "limit-exceeded",
        limit: "aggregateJsonNodes",
      }),
    );

    // Omitting nestingDepth and aggregateJsonNodes leaves both unbounded.
    const deep = encoder.encode(`${"[".repeat(12)}1${"]".repeat(12)}`);
    expect(decodeStrictJSONValue(deep, { maximumBytes: deep.byteLength })).toEqual(
      JSON.parse(new TextDecoder().decode(deep)),
    );
  });

  it("enforces duplicate keys, plain member names, canonical unsigned integers, and UTF-8/BOM checks", () => {
    expect(() => preflightStrictJSON('{"a":1,"\\u0061":2}')).toThrowError(
      expect.objectContaining({ code: "duplicate-key" }),
    );
    expect(() => preflightStrictJSON('{"\\u0061":1}', { plainMemberNames: true })).toThrowError(
      expect.objectContaining({ code: "invalid-json" }),
    );
    expect(() => preflightStrictJSON('{"\\u0061":1}', { plainMemberNames: false })).not.toThrow();

    const fieldOpts = { canonicalUnsignedIntegerFields: new Set(["count"]) };
    expect(() => preflightStrictJSON('{"count":0,"other":-1.5e2}', fieldOpts)).not.toThrow();
    for (const bad of ["-1", "01", "1.0", "1e2", '"1"']) {
      expect(() => preflightStrictJSON(`{"count":${bad}}`, fieldOpts), bad).toThrowError(
        expect.objectContaining({ code: "invalid-json" }),
      );
    }

    const allIntOpts = { canonicalUnsignedIntegersEverywhere: true };
    expect(() =>
      preflightStrictJSON('{"ok":42,"arr":[0,1],"text":"-1.5"}', allIntOpts),
    ).not.toThrow();
    for (const bad of ["-1", "01", "1.0", "1e2"]) {
      expect(() => preflightStrictJSON(`{"n":${bad}}`, allIntOpts), bad).toThrowError(
        expect.objectContaining({ code: "invalid-json" }),
      );
    }

    // BOM and invalid UTF-8 are rejected.
    expect(() => decodeStrictJSONValue(Uint8Array.of(0xef, 0xbb, 0xbf, 0x7b, 0x7d))).toThrowError(
      expect.objectContaining({ code: "invalid-json" }),
    );
    expect(() => decodeStrictJSONValue(Uint8Array.of(0xff))).toThrowError(
      expect.objectContaining({ code: "invalid-json" }),
    );
    expect(() => preflightStrictJSON('{"a":1} trailing')).toThrowError(
      expect.objectContaining({ code: "invalid-json" }),
    );
  });

  it("supports configurable unpaired-surrogate handling and accepts valid surrogate pairs", () => {
    expect(isScalarString("valid \u{10000} pair")).toBe(true);
    expect(isScalarString("a\ud800b")).toBe(false);
    expect(isScalarString("\ud800")).toBe(false);
    expect(isScalarString("\udfff")).toBe(false);

    expect(() => preflightStrictJSON('{"v":"\\ud83d\\ude00"}')).not.toThrow();
    for (const raw of ['{"v":"a\\ud800b"}', '{"v":"\\ud800"}', '{"\\ud800":1}']) {
      expect(() => preflightStrictJSON(raw, { rejectUnpairedSurrogates: true }), raw).toThrowError(
        expect.objectContaining({ code: "invalid-json" }),
      );
      expect(
        () => preflightStrictJSON(raw, { rejectUnpairedSurrogates: false }),
        raw,
      ).not.toThrow();
    }
  });
});

describe("unpaired surrogate behaviour across TypeScript decoders (AC3)", () => {
  it("records the exact current error type and code for every decoder module", async () => {
    const placeholder = "__SURROGATE__";

    // 1. ingress.ts (no preflight surrogate check -> rejected later by schema/content validation)
    const inventoryV1 = readVector("vectors/valid/homebrew-inventory-v1.json");
    const contentV1 = structuredClone(inventoryV1.content) as {
      formulae: Array<{ identity: { token: string } }>;
    };
    const firstContentFormula = contentV1.formulae[0];
    if (firstContentFormula === undefined) throw new Error("Missing formula fixture");
    firstContentFormula.identity.token = placeholder;
    expect(() =>
      decodeHomebrewInventoryContentV1(encodeWithSurrogateEscape(contentV1, placeholder)),
    ).toThrowError(
      expect.objectContaining({
        name: HomebrewInventoryProtocolError.name,
        code: "invalid-content",
      }),
    );

    const metadataV1 = structuredClone(inventoryV1.metadata) as {
      homebrewVersion: string;
    };
    metadataV1.homebrewVersion = placeholder;
    expect(() =>
      decodeHomebrewInventoryMetadataV1(encodeWithSurrogateEscape(metadataV1, placeholder)),
    ).toThrowError(
      expect.objectContaining({
        name: HomebrewInventoryProtocolError.name,
        code: "invalid-content",
      }),
    );

    const snapshotV1 = structuredClone(inventoryV1.snapshot) as {
      content: { formulae: Array<{ identity: { token: string } }> };
    };
    const firstSnapshotFormula = snapshotV1.content.formulae[0];
    if (firstSnapshotFormula === undefined) throw new Error("Missing snapshot formula fixture");
    firstSnapshotFormula.identity.token = placeholder;
    await expect(
      decodeHomebrewInventorySnapshotV1(encodeWithSurrogateEscape(snapshotV1, placeholder)),
    ).rejects.toMatchObject({
      name: HomebrewInventoryProtocolError.name,
      code: "invalid-content",
    });

    const inventoryV2 = readVector("vectors/valid/homebrew-inventory-v2.json");
    const snapshotV2 = structuredClone(inventoryV2.snapshot) as {
      sourceVersions: { homebrewVersion: string };
    };
    snapshotV2.sourceVersions.homebrewVersion = placeholder;
    await expect(
      decodeHomebrewInventorySnapshotV2(encodeWithSurrogateEscape(snapshotV2, placeholder)),
    ).rejects.toMatchObject({
      name: HomebrewInventoryProtocolError.name,
      code: "invalid-content",
    });

    // 2. endpoint-update.ts (no preflight surrogate check -> rejected by shape/pattern validation)
    const endpointUpdate = readVector("vectors/valid/endpoint-update-v1.json");
    const endpointDelivery = readVector("vectors/valid/endpoint-update-delivery-v1.json");
    const endpointCases: Array<[string, (bytes: Uint8Array) => unknown, Record<string, unknown>]> =
      [
        [
          "decodeEndpointUpdateManifestV1",
          decodeEndpointUpdateManifestV1,
          { ...(endpointUpdate.manifest as Record<string, unknown>), releaseVersion: placeholder },
        ],
        [
          "decodeRollbackDirectiveV1",
          decodeRollbackDirectiveV1,
          {
            ...(endpointUpdate.rollbackDirective as Record<string, unknown>),
            directiveId: placeholder,
          },
        ],
        [
          "decodeEndpointUpdateRolloutV1",
          decodeEndpointUpdateRolloutV1,
          { releaseVersion: placeholder },
        ],
        [
          "decodeEndpointUpdateResolveResponseV1",
          decodeEndpointUpdateResolveResponseV1,
          {
            ...(endpointDelivery.resolve as Record<string, Record<string, unknown>>).idle,
            assignment: placeholder,
          },
        ],
        [
          "decodeEndpointUpdateStageRequestV1",
          decodeEndpointUpdateStageRequestV1,
          { manifestId: placeholder },
        ],
        [
          "decodeEndpointUpdateRefusalRequestV1",
          decodeEndpointUpdateRefusalRequestV1,
          { manifestId: placeholder, stage: "admission", cause: "signature-mismatch" },
        ],
        [
          "decodeEndpointUpdateTerminalOutcomeRequestV1",
          decodeEndpointUpdateTerminalOutcomeRequestV1,
          { manifestId: placeholder, outcome: "applied", failure: null },
        ],
      ];
    for (const [name, decode, payload] of endpointCases) {
      let caught: unknown;
      try {
        decode(encodeWithSurrogateEscape(payload, placeholder));
      } catch (error) {
        caught = error;
      }
      expect(caught, name).toBeInstanceOf(EndpointUpdateProtocolError);
      expect(caught, name).toMatchObject({ code: "invalid-transport" });
    }

    // 3. runtime-surface-status.ts (preflight rejects unpaired surrogates as invalid-transport)
    const statusValid = readVector("vectors/valid/runtime-surface-status-v1.json");
    let statusError: unknown;
    try {
      decodeRuntimeSurfaceStatusV1(
        encodeWithSurrogateEscape({ ...statusValid, state: placeholder }, placeholder),
      );
    } catch (error) {
      statusError = error;
    }
    expect(statusError).toBeInstanceOf(RuntimeSurfaceStatusProtocolError);
    expect(statusError).toMatchObject({ code: "invalid-transport" });

    // 4. version-lock.ts (no preflight surrogate check; manifest/receipt throw VersionLockProtocolError,
    //    while v3 delegates v2 payload validation and throws EffectivePolicyProtocolError("invalid-json"))
    const versionLock = readVector("vectors/valid/version-lock-visibility-v1.json");
    const manifestWithSurrogate = {
      ...(versionLock.manifest as Record<string, unknown>),
      generatorVersion: placeholder,
    };
    expect(() =>
      decodeVersionLockManifestV1(encodeWithSurrogateEscape(manifestWithSurrogate, placeholder)),
    ).toThrowError(VersionLockProtocolError);

    const receiptWithSurrogate = {
      ...(versionLock.receipt as Record<string, unknown>),
      outcome: "refused",
      reason: placeholder,
    };
    expect(() =>
      decodeVersionLockReceiptV1(encodeWithSurrogateEscape(receiptWithSurrogate, placeholder)),
    ).toThrowError(VersionLockProtocolError);

    const policyV2 = readVector("vectors/valid/effective-policy-v2.json");
    const baseBundle = policyV2.bundle as Record<string, unknown>;
    const v3WithV3Surrogate = {
      ...baseBundle,
      schemaId: "urn:brewmdm:protocol:effective-policy:v3",
      protocolVersion: 3,
      payload: {
        ...(baseBundle.payload as Record<string, unknown>),
        schemaRevision: "brewmdm.effective-policy/v3",
        versionLockAssignment: {
          schemaId: "urn:brewmdm:protocol:version-lock-assignment:v1",
          schemaVersion: 1,
          semantic: "advisory-desired-state",
          requiredConsumerCapability: versionLockVisibilityCapabilityV1,
          effectiveRevision: baseBundle.effectiveRevision,
          manifestDigest: "a".repeat(64),
          snapshotId: placeholder,
          issuedAt: "2026-08-29T21:00:00Z",
        },
      },
    };
    expect(() =>
      decodeEffectivePolicyTransportV3(encodeWithSurrogateEscape(v3WithV3Surrogate, placeholder), [
        versionLockVisibilityCapabilityV1,
      ]),
    ).toThrowError(VersionLockProtocolError);

    const v3WithV2PayloadSurrogate = {
      ...baseBundle,
      schemaId: "urn:brewmdm:protocol:effective-policy:v3",
      protocolVersion: 3,
      payload: {
        ...(baseBundle.payload as Record<string, unknown>),
        schemaRevision: "brewmdm.effective-policy/v3",
        administratorContact: placeholder,
      },
    };
    let v3V2PayloadError: unknown;
    try {
      decodeEffectivePolicyTransportV3(
        encodeWithSurrogateEscape(v3WithV2PayloadSurrogate, placeholder),
        [versionLockVisibilityCapabilityV1],
      );
    } catch (error) {
      v3V2PayloadError = error;
    }
    expect(v3V2PayloadError).toBeInstanceOf(EffectivePolicyProtocolError);
    expect(v3V2PayloadError).toMatchObject({ code: "invalid-payload" });

    const baseSignatures = baseBundle.signatures as Array<Record<string, unknown>>;
    const v3WithV2EnvelopeSurrogate = {
      ...baseBundle,
      schemaId: "urn:brewmdm:protocol:effective-policy:v3",
      protocolVersion: 3,
      payload: {
        ...(baseBundle.payload as Record<string, unknown>),
        schemaRevision: "brewmdm.effective-policy/v3",
      },
      signatures: [{ ...baseSignatures[0], signature: placeholder }],
    };
    let v3V2EnvelopeError: unknown;
    try {
      decodeEffectivePolicyTransportV3(
        encodeWithSurrogateEscape(v3WithV2EnvelopeSurrogate, placeholder),
        [versionLockVisibilityCapabilityV1],
      );
    } catch (error) {
      v3V2EnvelopeError = error;
    }
    expect(v3V2EnvelopeError).toBeInstanceOf(EffectivePolicyProtocolError);
    expect(v3V2EnvelopeError).toMatchObject({ code: "invalid-json" });

    // 5. device-authentication.ts (preflight rejects unpaired surrogates as invalid-json)
    for (const [name, decode] of [
      ["decodeDeviceEnrollmentTransportV1", decodeDeviceEnrollmentTransportV1],
      ["decodeDeviceAuthenticationTransportV1", decodeDeviceAuthenticationTransportV1],
    ] as const) {
      let caught: unknown;
      try {
        decode(encodeWithSurrogateEscape({ messageType: placeholder }, placeholder));
      } catch (error) {
        caught = error;
      }
      expect(caught, name).toBeInstanceOf(DeviceAuthenticationProtocolError);
      expect(caught, name).toMatchObject({ code: "invalid-json" });
    }

    // 6. device-lifecycle.ts (preflight rejects unpaired surrogates as invalid-json)
    for (const [name, decode] of [
      ["decodeDeviceKeyRotationTransportV1", decodeDeviceKeyRotationTransportV1],
      ["decodeDeviceReEnrollmentTransportV1", decodeDeviceReEnrollmentTransportV1],
    ] as const) {
      let caught: unknown;
      try {
        decode(encodeWithSurrogateEscape({ messageType: placeholder }, placeholder));
      } catch (error) {
        caught = error;
      }
      expect(caught, name).toBeInstanceOf(DeviceLifecycleProtocolError);
      expect(caught, name).toMatchObject({ code: "invalid-json" });
    }

    // 7. effective-policy.ts (preflight rejects unpaired surrogates as invalid-json)
    for (const [name, decode] of [
      ["decodeEffectivePolicyTransportV2", decodeEffectivePolicyTransportV2],
      ["decodeEffectivePolicyPayloadV2", decodeEffectivePolicyPayloadV2],
      ["decodePolicyTrustBootstrapTransportV2", decodePolicyTrustBootstrapTransportV2],
      ["decodePolicyTrustTransitionTransportV2", decodePolicyTrustTransitionTransportV2],
    ] as const) {
      let caught: unknown;
      try {
        decode(encodeWithSurrogateEscape({ schemaRevision: placeholder }, placeholder));
      } catch (error) {
        caught = error;
      }
      expect(caught, name).toBeInstanceOf(EffectivePolicyProtocolError);
      expect(caught, name).toMatchObject({ code: "invalid-json" });
    }

    // 8. device-authentication-v2.ts (preflight rejects unpaired surrogates as invalid-json)
    for (const [name, decode] of [
      ["decodeDeviceEnrollmentTransportV2", decodeDeviceEnrollmentTransportV2],
      ["decodeDeviceAuthenticationTransportV2", decodeDeviceAuthenticationTransportV2],
      ["decodeInteractiveClaimInitiationV3", decodeInteractiveClaimInitiationV3],
    ] as const) {
      let caught: unknown;
      try {
        decode(encodeWithSurrogateEscape({ messageType: placeholder }, placeholder));
      } catch (error) {
        caught = error;
      }
      expect(caught, name).toBeInstanceOf(DeviceAuthenticationV2ProtocolError);
      expect(caught, name).toMatchObject({ code: "invalid-json" });
    }
  });
});
