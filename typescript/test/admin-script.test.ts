import { readFileSync } from "node:fs";
import { expect, it } from "vitest";
import {
  adminScriptPolicyCapabilityV1,
  buildEffectivePolicySignedBytesV4,
  canonicalizeEffectivePolicyPayloadV4,
  decodeAdminScriptResultV1,
  decodeEffectivePolicyTransportV4,
  decodeReaderCapabilityCandidateV2,
  readerCapabilityCandidateSchemaIdV2,
  validateAdminScriptResultContextV1,
  verifyEffectivePolicySignatureV4,
  versionCeilingsEnforcementCapabilityV1,
} from "../src/index.js";

const load = (path: string) =>
  JSON.parse(readFileSync(new URL(`../../${path}`, import.meta.url), "utf8"));
const raw = (value: unknown) => Buffer.from(JSON.stringify(value));
const valid = load("vectors/valid/admin-script-v1.json");
const invalid = load("vectors/invalid/admin-script-v1.json");
const limits = load("schema/admin-script-limits.v1.json");

it("admits and verifies the independent signed script section only with capability", () => {
  const policy = decodeEffectivePolicyTransportV4(raw(valid.bundle), valid.capabilities);
  const signed = buildEffectivePolicySignedBytesV4(policy, valid.capabilities);
  expect(Buffer.from(signed).toString("hex")).toBe(valid.signedBytesHex);
  expect(
    verifyEffectivePolicySignatureV4(
      valid.publicKey,
      valid.bundle.signatures[0].signature,
      policy,
      valid.capabilities,
    ),
  ).toBe(true);
  expect(() =>
    decodeEffectivePolicyTransportV4(raw(valid.bundle), [versionCeilingsEnforcementCapabilityV1]),
  ).toThrow();
  expect(() =>
    decodeEffectivePolicyTransportV4(
      Buffer.from(raw(valid.bundle).toString().replace("Synthetic inert", "Modified inert")),
      valid.capabilities,
    ),
  ).toThrow();
  const candidate = decodeReaderCapabilityCandidateV2(
    raw({
      schemaId: readerCapabilityCandidateSchemaIdV2,
      deviceId: policy.deviceId,
      keyId: policy.instanceId,
      readerCapabilities: valid.capabilities,
    }),
  );
  expect(candidate.readerCapabilities?.[0]).toBe(adminScriptPolicyCapabilityV1);
  for (const { id, bundle } of invalid.policies) {
    expect(() => decodeEffectivePolicyTransportV4(raw(bundle), valid.capabilities), id).toThrow();
  }
});

it("checks device, both revisions, limits, key masking and inert attribute data", () => {
  const policy = decodeEffectivePolicyTransportV4(raw(valid.bundle), valid.capabilities);
  const result = decodeAdminScriptResultV1(raw(valid.result));
  expect(result.attribute?.value).toBe("$(literal-data)");
  expect(() => validateAdminScriptResultContextV1(result, policy)).not.toThrow();
  for (const { id, overrides, wireInvalid } of invalid.results) {
    const wire = raw({ ...valid.result, ...overrides });
    if (wireInvalid) expect(() => decodeAdminScriptResultV1(wire), id).toThrow();
    else {
      const decoded = decodeAdminScriptResultV1(wire);
      expect(() => validateAdminScriptResultContextV1(decoded, policy), id).toThrow();
    }
  }
});

it("applies the manifest byte limits, not code point or code unit counts", () => {
  const output = "x".repeat(limits.maximumOutputUtf8Bytes - 2);
  const at = { ...valid.result, stdout: output, stderr: "é" };
  expect(decodeAdminScriptResultV1(raw(at)).stderr).toBe("é");
  expect(() => decodeAdminScriptResultV1(raw({ ...at, stderr: "éx" }))).toThrow();
  const payload = structuredClone(valid.bundle.payload);
  payload.adminScripts[0].source = `${"s".repeat(limits.sourceUtf8Bytes - 2)}é`;
  expect(() => canonicalizeEffectivePolicyPayloadV4(payload)).not.toThrow();
  payload.adminScripts[0].source += "x";
  expect(() => canonicalizeEffectivePolicyPayloadV4(payload)).toThrow();
  const original = raw(valid.result);
  const padded = Buffer.concat([
    original,
    Buffer.alloc(limits.resultOuterIngressBytes - original.length, 32),
  ]);
  expect(() => decodeAdminScriptResultV1(padded)).not.toThrow();
  expect(() => decodeAdminScriptResultV1(Buffer.concat([padded, Buffer.from(" ")]))).toThrow();
});
