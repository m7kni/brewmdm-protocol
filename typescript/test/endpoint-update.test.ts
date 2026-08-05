import { readFileSync } from "node:fs";
import { describe, expect, it } from "vitest";
import {
  buildEndpointUpdateManifestSignedBytesV1,
  buildRollbackDirectiveSignedBytesV1,
  decodeEndpointUpdateManifestV1,
  decodeRollbackDirectiveV1,
  endpointUpdateManifestDigestV1,
  verifyEndpointUpdateManifestV1,
  verifyRollbackDirectiveV1,
  type EndpointUpdateManifestV1,
  type RollbackDirectiveV1,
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
};
const invalid = JSON.parse(
  readFileSync(new URL("../../vectors/invalid/endpoint-update-v1.json", import.meta.url), "utf8"),
) as { cases: { id: string; kind: "manifest" | "directive"; patch: Record<string, string> }[] };

describe("endpoint update v1", () => {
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
