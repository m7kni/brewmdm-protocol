import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import { preflightStrictJSON } from "../src/strict-json-preflight.js";
import {
  buildEndpointUpdateManifestSignedBytesV1,
  buildRollbackDirectiveSignedBytesV1,
  decodeEndpointUpdateManifestV1,
  decodeEndpointUpdateResolveResponseV1,
  decodeEndpointUpdateRolloutV1,
  decodeEndpointUpdateRefusalRequestV1,
  decodeEndpointUpdateStageRequestV1,
  decodeEndpointUpdateTerminalOutcomeRequestV1,
  decodeRollbackDirectiveV1,
  type EndpointUpdateManifestV1,
  type EndpointUpdateRefusalRequestV1,
  type EndpointUpdateRolloutV1,
  type EndpointUpdateTerminalOutcomeRequestV1,
  endpointUpdateFailureCausesV1,
  endpointUpdateFailureStagesV1,
  endpointUpdateLimitsV1,
  endpointUpdateRolloutLimitsV1,
  endpointUpdateManifestDigestV1,
  endpointUpdateTrustRootsV1,
  type RollbackDirectiveV1,
  verifyEndpointUpdateManifestTestVectorV1,
  verifyEndpointUpdateManifestV1,
  verifyRollbackDirectiveTestVectorV1,
  verifyRollbackDirectiveV1,
} from "../src/index.js";

const valid = JSON.parse(
  readFileSync(new URL("../../vectors/valid/endpoint-update-v1.json", import.meta.url), "utf8"),
) as {
  pinnedPublicKey: string;
  manifest: EndpointUpdateManifestV1;
  manifestSignedBytesHex: string;
  manifestDigest: string;
  rollbackDirective: RollbackDirectiveV1;
  rollbackManifest: EndpointUpdateManifestV1;
  rollbackDirectiveSignedBytesHex: string;
  rollbackDirectiveProjectReleaseSignature: string;
};
const overlap = JSON.parse(
  readFileSync(
    new URL("../../vectors/valid/endpoint-update-overlap-v1.json", import.meta.url),
    "utf8",
  ),
) as typeof valid;
const invalid = JSON.parse(
  readFileSync(new URL("../../vectors/invalid/endpoint-update-v1.json", import.meta.url), "utf8"),
) as {
  cases: { id: string; kind: "manifest" | "directive"; patch: Record<string, string> }[];
  transportCases: {
    id: string;
    recipe:
      | "nested-array-at-limit"
      | "nested-array-above-limit"
      | "flat-array-at-limit"
      | "flat-array-above-limit"
      | "poll-after-seconds";
    spelling?: "canonical" | "fractional-zero" | "exponent" | "negative-zero";
    accepted: boolean;
  }[];
};
const packageSizeBoundaries = JSON.parse(
  readFileSync(
    new URL("../../vectors/endpoint-update-package-size-boundaries.v1.json", import.meta.url),
    "utf8",
  ),
) as {
  schemaId: string;
  cases: { id: string; selector: "minimum" | "maximum" | "above-maximum"; accepted: boolean }[];
};
const validityBoundaries = JSON.parse(
  readFileSync(
    new URL("../../vectors/endpoint-update-validity-boundaries.v1.json", import.meta.url),
    "utf8",
  ),
) as {
  schemaId: string;
  cases: {
    id: string;
    document: "manifest" | "rollbackDirective";
    selector: "at-bound" | "above-bound";
    accepted: boolean;
  }[];
};
const delivery = JSON.parse(
  readFileSync(
    new URL("../../vectors/valid/endpoint-update-delivery-v1.json", import.meta.url),
    "utf8",
  ),
) as {
  resolve: {
    idle: { assignment: null; rollbackAssignment: null; pollAfterSeconds: number };
  };
  stage: { manifestId: string };
  refusals: EndpointUpdateRefusalRequestV1[];
  terminalOutcomes: EndpointUpdateTerminalOutcomeRequestV1[];
};

describe("endpoint update v1", () => {
  it("accepts exactly the three rollout rings and a closed rollout document", () => {
    expect(endpointUpdateRolloutLimitsV1.promotionHistoryEntriesMaximum).toBe(100);
    for (const rolloutRing of ["canary", "early", "broad"] as const) {
      expect(() =>
        buildEndpointUpdateManifestSignedBytesV1({ ...valid.manifest, rolloutRing }),
      ).not.toThrow();
    }
    expect(() =>
      buildEndpointUpdateManifestSignedBytesV1({
        ...valid.manifest,
        rolloutRing: "general" as never,
      }),
    ).toThrow("invalid-envelope");
    const rollout = rolloutDocument();
    expect(decodeEndpointUpdateRolloutV1(Buffer.from(JSON.stringify(rollout)))).toEqual(rollout);
    expect(() =>
      decodeEndpointUpdateRolloutV1(
        Buffer.from(
          JSON.stringify({
            ...rollout,
            manifests: { ...rollout.manifests, general: rollout.manifests.canary },
          }),
        ),
      ),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateRolloutV1(
        Buffer.from(
          JSON.stringify({
            ...rollout,
            manifests: { canary: rollout.manifests.canary, early: rollout.manifests.early },
          }),
        ),
      ),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateRolloutV1(
        Buffer.from(JSON.stringify({ ...rollout, rings: { ...rollout.rings, early: "general" } })),
      ),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateRolloutV1(
        Buffer.from(JSON.stringify({ ...rollout, rings: { canary: "active", early: "pending" } })),
      ),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateRolloutV1(
        Buffer.from(
          JSON.stringify({
            ...rollout,
            promotionHistory: [{ ...rollout.promotionHistory[0], reason: "automatic" }],
          }),
        ),
      ),
    ).toThrow("invalid-transport");
    expect(
      decodeEndpointUpdateRolloutV1(
        Buffer.from(
          JSON.stringify({
            ...rollout,
            promotionHistory: [{ ...rollout.promotionHistory[0], actorUserId: null }],
          }),
        ),
      ),
    ).toEqual({
      ...rollout,
      promotionHistory: [{ ...rollout.promotionHistory[0], actorUserId: null }],
    });
    expect(() =>
      decodeEndpointUpdateRolloutV1(
        Buffer.from(
          JSON.stringify({
            ...rollout,
            promotionHistory: [{ ...rollout.promotionHistory[0], actorUserId: "not-a-uuid" }],
          }),
        ),
      ),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateRolloutV1(
        Buffer.from(
          JSON.stringify({
            ...rollout,
            promotionHistory: Array.from(
              { length: endpointUpdateRolloutLimitsV1.promotionHistoryEntriesMaximum + 1 },
              () => rollout.promotionHistory[0],
            ),
          }),
        ),
      ),
    ).toThrow("invalid-transport");
  });
  it("keeps active and overlapping staging roots immutable and production-fail-closed", () => {
    expect(Object.isFrozen(endpointUpdateTrustRootsV1)).toBe(true);
    expect(Object.isFrozen(endpointUpdateTrustRootsV1.official)).toBe(true);
    expect(Object.isFrozen(endpointUpdateTrustRootsV1.official.projectRelease)).toBe(true);
    expect(Object.isFrozen(endpointUpdateTrustRootsV1.official.projectRelease.overlap)).toBe(true);
    expect(Object.isFrozen(endpointUpdateTrustRootsV1.official.projectRelease.active)).toBe(true);
    // active carries one root per eligibility, so both the list and each entry
    // must be frozen - a mutable entry would let a caller swap a public key.
    expect(endpointUpdateTrustRootsV1.official.projectRelease.active.length).toBe(2);
    for (const root of endpointUpdateTrustRootsV1.official.projectRelease.active) {
      expect(() => {
        (root as unknown as { publicKey: string }).publicKey =
          "BXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
      }).toThrow(TypeError);
    }
    expect(verifyEndpointUpdateManifestTestVectorV1(valid.manifest)).toBe(true);
    expect(verifyEndpointUpdateManifestTestVectorV1(overlap.manifest)).toBe(true);
    expect(verifyRollbackDirectiveTestVectorV1(valid.rollbackDirective)).toBe(true);
    expect(verifyRollbackDirectiveTestVectorV1(overlap.rollbackDirective)).toBe(true);
    expect(verifyEndpointUpdateManifestV1(valid.manifest)).toBe(false);
    expect(verifyEndpointUpdateManifestV1(overlap.manifest)).toBe(false);
    expect(verifyRollbackDirectiveV1(valid.rollbackDirective)).toBe(false);
    expect(verifyRollbackDirectiveV1(overlap.rollbackDirective)).toBe(false);
    expect(
      verifyEndpointUpdateManifestTestVectorV1({
        ...valid.manifest,
        packageSha256: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      }),
    ).toBe(false);
  });

  it("never accepts the release root as rollback authority", () => {
    expect(
      verifyRollbackDirectiveTestVectorV1({
        ...valid.rollbackDirective,
        signature: valid.rollbackDirectiveProjectReleaseSignature,
      }),
    ).toBe(false);
  });

  it("matches the shared signed-byte and digest vectors", () => {
    expect(
      Buffer.from(buildEndpointUpdateManifestSignedBytesV1(valid.manifest)).toString("hex"),
    ).toBe(valid.manifestSignedBytesHex);
    expect(endpointUpdateManifestDigestV1(valid.manifest)).toBe(valid.manifestDigest);
    expect(
      Buffer.from(buildRollbackDirectiveSignedBytesV1(valid.rollbackDirective)).toString("hex"),
    ).toBe(valid.rollbackDirectiveSignedBytesHex);
    expect(verifyEndpointUpdateManifestV1(valid.manifest)).toBe(false);
    expect(verifyRollbackDirectiveV1(valid.rollbackDirective)).toBe(false);
  });

  it("fails closed for every invalid vector", () => {
    for (const candidate of invalid.cases) {
      if (candidate.id === "directive-target-equals-source") {
        expect(() =>
          verifyRollbackDirectiveV1({ ...valid.rollbackDirective, ...candidate.patch }),
        ).toThrow("invalid-envelope");
      } else if (candidate.kind === "manifest") {
        const mutated = { ...valid.manifest, ...candidate.patch };
        if (candidate.id === "manifest-package-digest") {
          expect(verifyEndpointUpdateManifestV1(mutated)).toBe(false);
        } else {
          expect(verifyEndpointUpdateManifestV1(mutated)).toBe(false);
        }
      } else {
        expect(verifyRollbackDirectiveV1({ ...valid.rollbackDirective, ...candidate.patch })).toBe(
          false,
        );
      }
    }
  });

  it("does not bless any invalid vector through the test-only verification seam", () => {
    for (const candidate of invalid.cases) {
      if (candidate.id === "directive-target-equals-source") {
        expect(() =>
          verifyRollbackDirectiveTestVectorV1({ ...valid.rollbackDirective, ...candidate.patch }),
        ).toThrow("invalid-envelope");
      } else if (candidate.kind === "manifest") {
        expect(
          verifyEndpointUpdateManifestTestVectorV1({ ...valid.manifest, ...candidate.patch }),
        ).toBe(false);
      } else {
        expect(
          verifyRollbackDirectiveTestVectorV1({ ...valid.rollbackDirective, ...candidate.patch }),
        ).toBe(false);
      }
    }
  });

  it("enforces shared package-size boundary vectors before signing", () => {
    expect(packageSizeBoundaries.schemaId).toBe(
      "urn:brewmdm:protocol:endpoint-update-package-size-boundaries:v1",
    );
    for (const boundary of packageSizeBoundaries.cases) {
      const packageSizeBytes =
        boundary.selector === "minimum"
          ? endpointUpdateLimitsV1.minimumPackageSizeBytes
          : boundary.selector === "maximum"
            ? endpointUpdateLimitsV1.maximumPackageSizeBytes
            : endpointUpdateLimitsV1.maximumPackageSizeBytes + 1;
      const build = () =>
        buildEndpointUpdateManifestSignedBytesV1({ ...valid.manifest, packageSizeBytes });
      if (boundary.accepted) expect(build).not.toThrow();
      else expect(build).toThrow("invalid-envelope");
    }
  });

  it("enforces shared validity-window boundary vectors in decoders and builders", () => {
    expect(validityBoundaries.schemaId).toBe(
      "urn:brewmdm:protocol:endpoint-update-validity-boundaries:v1",
    );
    expect(validityBoundaries.cases).toHaveLength(4);
    for (const document of [valid.manifest, valid.rollbackDirective]) {
      expect(document.expiresAt - document.issuedAt).toBeLessThanOrEqual(
        endpointUpdateLimitsV1.manifestValiditySeconds,
      );
    }
    for (const boundary of validityBoundaries.cases) {
      const window =
        endpointUpdateLimitsV1.manifestValiditySeconds +
        (boundary.selector === "above-bound" ? 1 : 0);
      const run =
        boundary.document === "manifest"
          ? (() => {
              const manifest = { ...valid.manifest, expiresAt: valid.manifest.issuedAt + window };
              return [
                () => decodeEndpointUpdateManifestV1(Buffer.from(JSON.stringify(manifest))),
                () => buildEndpointUpdateManifestSignedBytesV1(manifest),
              ];
            })()
          : (() => {
              const directive = {
                ...valid.rollbackDirective,
                expiresAt: valid.rollbackDirective.issuedAt + window,
              };
              return [
                () => decodeRollbackDirectiveV1(Buffer.from(JSON.stringify(directive))),
                () => buildRollbackDirectiveSignedBytesV1(directive),
              ];
            })();
      for (const attempt of run) {
        if (boundary.accepted) expect(attempt, boundary.id).not.toThrow();
        else expect(attempt, boundary.id).toThrow();
      }
    }
  });

  it("rejects duplicate decoded keys and unknown transport fields", () => {
    const manifest = JSON.stringify(valid.manifest);
    const duplicate = manifest.replace(
      '"schemaId":',
      '"schemaId":"urn:brewmdm:protocol:endpoint-update-manifest:v1","schemaId":',
    );
    expect(() => decodeEndpointUpdateManifestV1(Buffer.from(duplicate))).toThrow(
      "invalid-transport",
    );
    expect(() =>
      decodeRollbackDirectiveV1(
        Buffer.from(JSON.stringify({ ...valid.rollbackDirective, unexpected: true })),
      ),
    ).toThrow("invalid-transport");
  });

  it("decodes only the closed endpoint update delivery envelopes", () => {
    const assigned = {
      assignment: { manifest: valid.manifest },
      rollbackAssignment: null,
      pollAfterSeconds: endpointUpdateRolloutLimitsV1.assignmentPollIntervalFloorSeconds,
    } as const;
    const rollback = {
      assignment: null,
      rollbackAssignment: {
        directive: valid.rollbackDirective,
        destinationManifest: valid.rollbackManifest,
      },
      pollAfterSeconds: endpointUpdateRolloutLimitsV1.assignmentPollIntervalFloorSeconds,
    } as const;
    expect(
      decodeEndpointUpdateResolveResponseV1(Buffer.from(JSON.stringify(delivery.resolve.idle))),
    ).toEqual(delivery.resolve.idle);
    expect(decodeEndpointUpdateResolveResponseV1(Buffer.from(JSON.stringify(assigned)))).toEqual(
      assigned,
    );
    expect(decodeEndpointUpdateResolveResponseV1(Buffer.from(JSON.stringify(rollback)))).toEqual(
      rollback,
    );
    expect(decodeEndpointUpdateStageRequestV1(Buffer.from(JSON.stringify(delivery.stage)))).toEqual(
      delivery.stage,
    );
    for (const outcome of delivery.terminalOutcomes) {
      expect(
        decodeEndpointUpdateTerminalOutcomeRequestV1(Buffer.from(JSON.stringify(outcome))),
      ).toEqual(outcome);
    }
    expect(() =>
      decodeEndpointUpdateResolveResponseV1(
        Buffer.from(
          `{"assignment":null,"assignment":null,"rollbackAssignment":null,"pollAfterSeconds":300}`,
        ),
      ),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateResolveResponseV1(
        Buffer.from(JSON.stringify({ ...delivery.resolve.idle, unknown: true })),
      ),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateResolveResponseV1(
        Buffer.from(
          JSON.stringify({ ...assigned, rollbackAssignment: rollback.rollbackAssignment }),
        ),
      ),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateResolveResponseV1(
        Buffer.from(JSON.stringify({ ...delivery.resolve.idle, pollAfterSeconds: 1 })),
      ),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateStageRequestV1(Buffer.from('{"manifestId":"invalid"}')),
    ).toThrow("invalid-transport");
    expect(() =>
      decodeEndpointUpdateTerminalOutcomeRequestV1(
        Buffer.from(
          '{"manifestId":"00000000-0000-4000-8000-000000000001","outcome":"pending","failure":null}',
        ),
      ),
    ).toThrow("invalid-transport");
  });

  it("carries a closed refusal, and refuses to mis-pair an outcome with its failure", () => {
    for (const refusal of delivery.refusals) {
      expect(decodeEndpointUpdateRefusalRequestV1(Buffer.from(JSON.stringify(refusal)))).toEqual(
        refusal,
      );
    }
    const refusal = delivery.refusals[0] as EndpointUpdateRefusalRequestV1;
    const applied = delivery.terminalOutcomes[0] as EndpointUpdateTerminalOutcomeRequestV1;
    const failed = delivery.terminalOutcomes[1] as EndpointUpdateTerminalOutcomeRequestV1;

    // `session` and `resolve` are absent from the wire stages, and http-status
    // from the causes: a refusal the endpoint cannot report is not a wire value.
    for (const rejected of [
      { ...refusal, stage: "session" },
      { ...refusal, stage: "resolve" },
      { ...refusal, cause: "session-unavailable" },
      { ...refusal, cause: "cancelled" },
      { ...refusal, cause: "http-401" },
      { ...refusal, manifestId: "invalid" },
    ]) {
      expect(
        () => decodeEndpointUpdateRefusalRequestV1(Buffer.from(JSON.stringify(rejected))),
        JSON.stringify(rejected),
      ).toThrow("invalid-transport");
    }

    // An `applied` carrying a failure, or a `failed` carrying none, reads as
    // attributed when it is not -- worse than the boolean it replaces.
    for (const rejected of [
      { ...applied, failure: failed.failure },
      { ...failed, failure: null },
      { ...failed, failure: { stage: "apply" } },
      { ...failed, failure: { stage: "apply", cause: "installer-failed", extra: 1 } },
      { manifestId: applied.manifestId, outcome: "applied" },
    ]) {
      expect(
        () => decodeEndpointUpdateTerminalOutcomeRequestV1(Buffer.from(JSON.stringify(rejected))),
        JSON.stringify(rejected),
      ).toThrow("invalid-transport");
    }

    // The vocabularies are exactly the frozen ones, and every wire value maps
    // to a BrewMDMEndpointLogCause raw value rather than a second vocabulary.
    expect(endpointUpdateFailureStagesV1).toHaveLength(12);
    expect(endpointUpdateFailureCausesV1).toHaveLength(24);
    expect(new Set(endpointUpdateFailureCausesV1).size).toBe(24);
    expect(endpointUpdateFailureStagesV1).toContain("apply");
    expect(endpointUpdateFailureCausesV1).toContain("unclassified");
    expect(endpointUpdateFailureCausesV1.some((value) => value.startsWith("http"))).toBe(false);
  });

  it("enforces the shared poll-after-seconds lexical transport cases", () => {
    for (const candidate of invalid.transportCases.filter(
      ({ recipe }) => recipe === "poll-after-seconds",
    )) {
      const raw = Buffer.from(
        `{"assignment":null,"rollbackAssignment":null,"pollAfterSeconds":${pollAfterSpelling(candidate.spelling)}}`,
      );
      const decode = () => decodeEndpointUpdateResolveResponseV1(raw);
      if (candidate.accepted) {
        expect(decode(), candidate.id).toEqual(delivery.resolve.idle);
      } else {
        expect(decode, candidate.id).toThrow("invalid-transport");
      }
    }
  });

  it("enforces the shared endpoint update structural preflight cases", () => {
    for (const candidate of invalid.transportCases.filter(
      ({ recipe }) => recipe !== "poll-after-seconds",
    )) {
      const raw = structuralTransport(candidate.recipe);
      const preflight = () =>
        preflightStrictJSON(raw, {
          nestingDepth: endpointUpdateLimitsV1.nestingDepth,
          aggregateJsonNodes: endpointUpdateLimitsV1.aggregateJsonNodes,
          rejectUnpairedSurrogates: false,
        });
      if (candidate.accepted) expect(preflight, candidate.id).not.toThrow();
      else expect(preflight, candidate.id).toThrow();
      expect(
        () => decodeEndpointUpdateStageRequestV1(Buffer.from(raw)),
        `${candidate.id} must not bypass the closed decoder`,
      ).toThrow("invalid-transport");
    }
  });
});

function structuralTransport(
  recipe:
    | "nested-array-at-limit"
    | "nested-array-above-limit"
    | "flat-array-at-limit"
    | "flat-array-above-limit"
    | "poll-after-seconds",
): string {
  if (recipe === "nested-array-at-limit" || recipe === "nested-array-above-limit") {
    const depth =
      endpointUpdateLimitsV1.nestingDepth + (recipe === "nested-array-above-limit" ? 1 : 0);
    return `${"[".repeat(depth)}null${"]".repeat(depth)}`;
  }
  if (recipe === "flat-array-at-limit" || recipe === "flat-array-above-limit") {
    const nodes =
      endpointUpdateLimitsV1.aggregateJsonNodes + (recipe === "flat-array-above-limit" ? 1 : 0);
    return `[${Array.from({ length: nodes - 1 }, () => "null").join(",")}]`;
  }
  throw new Error("poll-after-seconds is not a structural recipe");
}

function pollAfterSpelling(
  spelling: "canonical" | "fractional-zero" | "exponent" | "negative-zero" | undefined,
): string {
  const canonical = String(endpointUpdateRolloutLimitsV1.assignmentPollIntervalFloorSeconds);
  switch (spelling) {
    case "canonical":
      return canonical;
    case "fractional-zero":
      return `${canonical}.0`;
    case "exponent": {
      const trailingZeros = canonical.match(/0+$/u)?.[0].length ?? 0;
      if (trailingZeros === 0) throw new Error("configured poll interval has no exponent spelling");
      return `${canonical.slice(0, -trailingZeros)}e${trailingZeros}`;
    }
    case "negative-zero":
      return "-0";
    default:
      throw new Error("unknown poll-after-seconds spelling");
  }
}

function rolloutDocument(): EndpointUpdateRolloutV1 {
  const manifestDigest = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
  return {
    schemaId: "urn:brewmdm:protocol:endpoint-update-rollout:v1",
    protocolVersion: 1,
    releaseId: "11111111-1111-4111-8111-111111111111",
    releaseVersion: "0.2.0",
    manifests: {
      canary: { manifestId: "00000000-0000-4000-8000-000000000001", manifestDigest },
      early: { manifestId: "00000000-0000-4000-8000-000000000002", manifestDigest },
      broad: { manifestId: "00000000-0000-4000-8000-000000000003", manifestDigest },
    },
    rings: { canary: "active", early: "pending", broad: "pending" },
    promotionHistory: [
      {
        ring: "canary",
        fromState: "pending",
        toState: "active",
        reason: "manual-promotion",
        actorUserId: "22222222-2222-4222-8222-222222222222",
        occurredAt: "2026-08-07T12:00:00Z",
      },
    ],
  };
}
