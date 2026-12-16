import { expect, it, vi } from "vitest";
import {
  deriveTapTrustRepairRowsV2,
  type TapTrustEntryV1,
  verifyTapTrustApplicationReportBindingV2,
} from "../src/tap-trust.js";

// Make two distinct valid taps yield the same repair key without a production digest override.
const collidedKey = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
vi.mock("node:crypto", async (importOriginal) => {
  const crypto = await importOriginal<typeof import("node:crypto")>();
  return {
    ...crypto,
    createHash() {
      type SyntheticHash = { update: () => SyntheticHash; digest: () => string };
      const hash: SyntheticHash = { update: () => hash, digest: () => collidedKey };
      return hash;
    },
  };
});

it("refuses a collision in the issued intent even when there are no observed rows", () => {
  const tapTrust: readonly TapTrustEntryV1[] = [
    {
      identity: "example/a",
      remote: "https://git.example/example/a.git",
      sources: ["allowed-policy"],
    },
    {
      identity: "example/b",
      remote: "https://git.example/example/b.git",
      sources: ["allowed-policy"],
    },
  ];
  const instanceId = "10213243-5465-7687-98a9-bacbdcedfe0f";
  const deviceId = "ffeeddcc-bbaa-9988-7766-554433221100";
  const policyIdentity = { effectiveRevision: 3, authenticatedEnvelopeDigest: collidedKey };
  expect(deriveTapTrustRepairRowsV2(policyIdentity, tapTrust.slice(1))).toEqual([
    { repairKey: collidedKey, remote: "https://git.example/example/b.git" },
  ]);
  const report = {
    schemaId: "urn:brewmdm:protocol:tap-trust-application-report:v2",
    protocolVersion: 2,
    instanceId,
    deviceId,
    policyIdentity,
    observedAt: 5,
    state: "verified",
    appliedTaps: [],
  } as const;
  const context = {
    instanceId,
    deviceId,
    issuedPolicyIdentity: policyIdentity,
    issuedAt: 4,
    receivedAt: 6,
  };
  expect(() =>
    verifyTapTrustApplicationReportBindingV2(report, { ...context, tapTrust: tapTrust.slice(1) }),
  ).not.toThrow();
  expect(() =>
    verifyTapTrustApplicationReportBindingV2(report, { ...context, tapTrust }),
  ).toThrow();
});
