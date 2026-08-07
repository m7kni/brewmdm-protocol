import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  buildEndpointUpdateManifestSignedBytesV1,
  buildRollbackDirectiveSignedBytesV1,
  decodeEndpointUpdateManifestV1,
  decodeRollbackDirectiveV1,
  type EndpointUpdateManifestV1,
  endpointUpdateLimitsV1,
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
) as { cases: { id: string; kind: "manifest" | "directive"; patch: Record<string, string> }[] };
const packageSizeBoundaries = JSON.parse(
  readFileSync(
    new URL("../../vectors/endpoint-update-package-size-boundaries.v1.json", import.meta.url),
    "utf8",
  ),
) as {
  schemaId: string;
  cases: { id: string; selector: "minimum" | "maximum" | "above-maximum"; accepted: boolean }[];
};

describe("endpoint update v1", () => {
  it("keeps active and overlapping staging roots immutable and production-fail-closed", () => {
    expect(Object.isFrozen(endpointUpdateTrustRootsV1)).toBe(true);
    expect(Object.isFrozen(endpointUpdateTrustRootsV1.official)).toBe(true);
    expect(Object.isFrozen(endpointUpdateTrustRootsV1.official.projectRelease)).toBe(true);
    expect(Object.isFrozen(endpointUpdateTrustRootsV1.official.projectRelease.overlap)).toBe(true);
    expect(() => {
      (
        endpointUpdateTrustRootsV1.official.projectRelease.active as { publicKey: string }
      ).publicKey =
        "BXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXXX";
    }).toThrow(TypeError);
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
});
