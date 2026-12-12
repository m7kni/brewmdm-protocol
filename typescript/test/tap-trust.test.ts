import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  decodeTapTrustApplicationReportV1,
  decodeTapTrustV1,
  encodeTapTrustApplicationReportV1,
  type TapTrustApplicationReportV1,
  type TapTrustBindingContextV1,
  type TapTrustEntryV1,
  type TapTrustPolicyIdentityV1,
  tapTrustLimitsV1,
  verifyTapTrustApplicationReportBindingV1,
} from "../src/tap-trust.js";

interface CodecCase {
  id: string;
  rawJson: string;
  expected: "accept" | "reject";
}
interface BindingCase extends Partial<TapTrustBindingContextV1> {
  id: string;
  report: TapTrustApplicationReportV1;
  expected: "accept" | "reject";
}
const read = <T>(path: string): T =>
  JSON.parse(readFileSync(new URL(`../../${path}`, import.meta.url), "utf8")) as T;
const bytes = (value: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(value));
const fixture = read<{
  issuedPolicyIdentity: TapTrustPolicyIdentityV1;
  policy: {
    schemaId: string;
    instanceId: string;
    deviceId: string;
    payload: { tapTrust: TapTrustEntryV1[] };
  };
  report: TapTrustApplicationReportV1;
}>("vectors/valid/managed-tap-trust-v1.json");
const accepts = (action: () => unknown): boolean => {
  try {
    action();
    return true;
  } catch {
    return false;
  }
};

describe("managed tap trust v1", () => {
  it("takes the list bound only from the limits file", () => {
    const limits = read<{ $defs: { tapList: { maxItems: number } } }>(
      "schema/tap-trust-limits.v1.json",
    );
    expect(tapTrustLimitsV1.maximumTaps).toBe(limits.$defs.tapList.maxItems);
  });

  it("decodes and binds the shared fixture", () => {
    expect(fixture.policy.schemaId).toBe("urn:brewmdm:protocol:effective-policy:v8");
    const tapTrust = decodeTapTrustV1(bytes(fixture.policy.payload.tapTrust));
    expect(tapTrust.map((entry) => entry.identity)).toEqual(["example/extras", "example/tools"]);
    const report = decodeTapTrustApplicationReportV1(bytes(fixture.report));
    expect(report.appliedTaps).toHaveLength(1);
    verifyTapTrustApplicationReportBindingV1(report, {
      instanceId: fixture.policy.instanceId,
      deviceId: fixture.policy.deviceId,
      issuedPolicyIdentity: fixture.issuedPolicyIdentity,
      tapTrust,
    });
    expect(decodeTapTrustApplicationReportV1(encodeTapTrustApplicationReportV1(report))).toEqual(
      report,
    );
  });

  it("keeps an empty verified readback explicit", () => {
    const empty = { ...fixture.report, appliedTaps: [] };
    const encoded = new TextDecoder().decode(encodeTapTrustApplicationReportV1(empty));
    expect(encoded).toContain('"appliedTaps":[]');
    const { appliedTaps: _applied, ...missing } = fixture.report;
    expect(accepts(() => encodeTapTrustApplicationReportV1(missing))).toBe(false);
    const unavailable = encodeTapTrustApplicationReportV1({ ...missing, state: "unavailable" });
    expect(new TextDecoder().decode(unavailable)).not.toContain("appliedTaps");
  });

  it("agrees with the shared codec corpus", () => {
    const corpus = read<{
      context: TapTrustBindingContextV1;
      reportCases: CodecCase[];
      tapTrustCases: CodecCase[];
      bindingCases: BindingCase[];
    }>("vectors/managed-tap-trust-codec-v1.json");
    expect(corpus.reportCases.length).toBeGreaterThan(0);
    expect(corpus.tapTrustCases.length).toBeGreaterThan(0);
    expect(corpus.bindingCases.length).toBeGreaterThan(0);
    const encode = (raw: string) => new TextEncoder().encode(raw);
    for (const c of corpus.reportCases)
      expect(
        accepts(() => decodeTapTrustApplicationReportV1(encode(c.rawJson))),
        c.id,
      ).toBe(c.expected === "accept");
    for (const c of corpus.tapTrustCases)
      expect(
        accepts(() => decodeTapTrustV1(encode(c.rawJson))),
        c.id,
      ).toBe(c.expected === "accept");
    for (const c of corpus.bindingCases) {
      const context: TapTrustBindingContextV1 = {
        instanceId: c.instanceId ?? corpus.context.instanceId,
        deviceId: c.deviceId ?? corpus.context.deviceId,
        issuedPolicyIdentity: c.issuedPolicyIdentity ?? corpus.context.issuedPolicyIdentity,
        tapTrust: c.tapTrust ?? corpus.context.tapTrust,
      };
      expect(
        accepts(() => verifyTapTrustApplicationReportBindingV1(c.report, context)),
        c.id,
      ).toBe(c.expected === "accept");
    }
  });
});
