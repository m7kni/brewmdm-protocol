import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  decodeHomebrewMirrorArtefactAdmissionV1,
  decodeHomebrewMirrorArtefactOfferRequestV1,
  decodeOperationV1,
  encodeHomebrewMirrorArtefactAdmissionV1,
  encodeHomebrewMirrorArtefactOfferRequestV1,
  type HomebrewMirrorArtefactAdmissionV1,
  type HomebrewMirrorArtefactOfferRequestV1,
  homebrewMirrorArtefactAdmissionAnswersV1,
  homebrewMirrorArtefactAdmissionLimitsV1,
} from "../src/index.js";

type ValidVector = {
  readonly offerRequest: HomebrewMirrorArtefactOfferRequestV1;
  readonly offerRequestBodyUTF8: string;
  readonly admission: HomebrewMirrorArtefactAdmissionV1;
  readonly admissionBodyUTF8: string;
  readonly boundaryAdmission: HomebrewMirrorArtefactAdmissionV1;
};
type InvalidVector = {
  readonly offerRequestRequiredMembers: readonly string[];
  readonly admissionRequiredMembers: readonly string[];
  readonly cases: readonly {
    readonly id: string;
    readonly record: "offerRequest" | "admission";
    readonly mutation: Readonly<Record<string, unknown>>;
  }[];
};

const read = (path: string): Buffer => readFileSync(new URL(`../../${path}`, import.meta.url));
const valid = JSON.parse(
  read("vectors/valid/homebrew-mirror-artefact-admission-v1.json").toString("utf8"),
) as ValidVector;
const invalid = JSON.parse(
  read("vectors/invalid/homebrew-mirror-artefact-admission-v1.json").toString("utf8"),
) as InvalidVector;
const utf8 = (value: unknown): Uint8Array => new TextEncoder().encode(JSON.stringify(value));
const decode = (record: "offerRequest" | "admission", bytes: Uint8Array): unknown =>
  record === "offerRequest"
    ? decodeHomebrewMirrorArtefactOfferRequestV1(bytes)
    : decodeHomebrewMirrorArtefactAdmissionV1(bytes);

describe("homebrew mirror artefact admission v1", () => {
  it("decodes, answers and round-trips the shared valid vectors", () => {
    const request = decodeHomebrewMirrorArtefactOfferRequestV1(
      new TextEncoder().encode(valid.offerRequestBodyUTF8),
    );
    const admission = decodeHomebrewMirrorArtefactAdmissionV1(
      new TextEncoder().encode(valid.admissionBodyUTF8),
    );
    expect(request).toEqual(valid.offerRequest);
    expect(admission).toEqual(valid.admission);
    expect(homebrewMirrorArtefactAdmissionAnswersV1(request, admission)).toBe(true);
    expect(
      homebrewMirrorArtefactAdmissionAnswersV1(
        { ...request, bottleTag: "x86_64_linux" },
        admission,
      ),
    ).toBe(false);
    expect(new TextDecoder().decode(encodeHomebrewMirrorArtefactOfferRequestV1(request))).toBe(
      valid.offerRequestBodyUTF8,
    );
    expect(new TextDecoder().decode(encodeHomebrewMirrorArtefactAdmissionV1(admission))).toBe(
      valid.admissionBodyUTF8,
    );
    const boundary = encodeHomebrewMirrorArtefactAdmissionV1(valid.boundaryAdmission);
    expect(decodeHomebrewMirrorArtefactAdmissionV1(boundary)).toEqual(valid.boundaryAdmission);
  });

  it("applies the limits file's values", () => {
    const limits = JSON.parse(
      read("schema/homebrew-mirror-artefact-admission-limits.v1.json").toString("utf8"),
    );
    expect(homebrewMirrorArtefactAdmissionLimitsV1).toEqual(limits);
    const body = valid.admissionBodyUTF8;
    const atBound = body + " ".repeat(limits.ingressBytes - body.length);
    expect(decodeHomebrewMirrorArtefactAdmissionV1(new TextEncoder().encode(atBound))).toEqual(
      valid.admission,
    );
    expect(() =>
      decodeHomebrewMirrorArtefactAdmissionV1(new TextEncoder().encode(`${atBound} `)),
    ).toThrow();
  });

  it("refuses every shared invalid vector", () => {
    for (const [record, members] of [
      ["offerRequest", invalid.offerRequestRequiredMembers],
      ["admission", invalid.admissionRequiredMembers],
    ] as const) {
      for (const member of members) {
        const value: Record<string, unknown> = { ...valid[record] };
        delete value[member];
        expect(() => decode(record, utf8(value)), `missing ${record}.${member}`).toThrow();
      }
    }
    expect(invalid.cases).toHaveLength(36);
    for (const item of invalid.cases) {
      expect(
        () => decode(item.record, utf8({ ...valid[item.record], ...item.mutation })),
        item.id,
      ).toThrow();
    }
    for (const [name, record] of [
      ["homebrew-mirror-artefact-admission-duplicate-key.raw", "admission"],
      ["homebrew-mirror-artefact-admission-fractional-revision.raw", "admission"],
      ["homebrew-mirror-artefact-admission-nested-member.raw", "admission"],
      ["homebrew-mirror-artefact-offer-request-leading-zero-version.raw", "offerRequest"],
    ] as const) {
      expect(() => decode(record, read(`vectors/invalid/${name}`)), name).toThrow();
    }
  });

  it("accepts the two mirror admission journal reasons for prelaunch-failed records only", () => {
    const corpus = JSON.parse(
      read("vectors/valid/operation-canonical-v1.json").toString("utf8"),
    ) as {
      cases: { value: Record<string, unknown> }[];
    };
    const journal = (disposition: string): Record<string, unknown> => {
      const found = corpus.cases.find((item) => item.value.terminalDisposition === disposition);
      if (found === undefined) throw new Error(disposition);
      return found.value;
    };
    const decodeWith = (disposition: string, reason: string): unknown =>
      decodeOperationV1(utf8({ ...journal(disposition), failureReason: reason }));
    expect(() => decodeWith("post-start-failed", "authoritative-state-unavailable")).not.toThrow();
    for (const reason of ["mirror-admission-refused", "mirror-admission-unavailable"]) {
      expect(decodeWith("prelaunch-failed", reason)).toMatchObject({ failureReason: reason });
      expect(() => decodeWith("post-start-failed", reason)).toThrow();
    }
  });

  it("accepts the two mirror admission failure reasons at prelaunch only", () => {
    const body = (stage: string, reason: string): Uint8Array =>
      utf8({
        schemaId: "urn:brewmdm:protocol:operation-failure-request:v1",
        protocolVersion: 1,
        operationId: valid.offerRequest.operationId,
        deliveryAttemptId: valid.offerRequest.deliveryAttemptId,
        offerDigest: valid.offerRequest.offerDigest,
        journalDigest: valid.admission.materialisationJobDigest,
        stage,
        failureReason: reason,
        failedAt: 1,
      });
    for (const reason of ["mirror-admission-refused", "mirror-admission-unavailable"]) {
      expect(decodeOperationV1(body("prelaunch", reason))).toMatchObject({ failureReason: reason });
      expect(() => decodeOperationV1(body("post-start", reason))).toThrow();
    }
  });
});
