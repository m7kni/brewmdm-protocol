import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  buildOperationBytesV1,
  buildOperationOfferV1,
  commandLimitsV1,
  decodeOperationV1,
  hashOperationDigestV1,
  hashOperationOfferV1,
  operationOutputLimitsV1,
  verifyOperationOfferDigestV1,
  verifyOperationOutputManifestV1,
  type OperationOfferV1,
  type OperationOfferDraftV1,
  type OperationFailureRequestV1,
  type OperationOutputChunkV1,
  type OperationOutputManifestV1,
  type OperationRequestV1,
} from "../src/operation.js";

describe("operation protocol v1", () => {
  it("consumes the closed offer vector and binds its digest", async () => {
    const vector = JSON.parse(
      await readFile(
        new URL("../../vectors/valid/operation-offer-v1.json", import.meta.url),
        "utf8",
      ),
    ) as {
      offer: OperationOfferV1;
      manifest: OperationOutputManifestV1;
      outputChunk: OperationOutputChunkV1;
      caskUninstallRequest: OperationRequestV1;
    };
    expect(decodeOperationV1(Buffer.from(JSON.stringify(vector.offer)))).toEqual(vector.offer);
    expect(decodeOperationV1(Buffer.from(JSON.stringify(vector.manifest)))).toEqual(
      vector.manifest,
    );
    expect(decodeOperationV1(Buffer.from(JSON.stringify(vector.outputChunk)))).toEqual(
      vector.outputChunk,
    );
    expect(decodeOperationV1(Buffer.from(JSON.stringify(vector.caskUninstallRequest)))).toEqual(
      vector.caskUninstallRequest,
    );
    const {
      schemaId: _schemaId,
      protocolVersion: _protocolVersion,
      offerDigest: _offerDigest,
      ...draft
    } = vector.offer;
    const constructed = buildOperationOfferV1(draft as OperationOfferDraftV1);
    expect(constructed).toEqual(vector.offer);
    expect(verifyOperationOfferDigestV1(constructed)).toBe(true);
    expect(Buffer.from(hashOperationOfferV1(draft as OperationOfferDraftV1))).toHaveLength(32);
  });

  it("rejects unknown, unordered and malformed operation envelopes", async () => {
    const vector = JSON.parse(
      await readFile(
        new URL("../../vectors/valid/operation-offer-v1.json", import.meta.url),
        "utf8",
      ),
    ) as { offer: OperationOfferV1 };
    expect(() =>
      decodeOperationV1(Buffer.from(JSON.stringify({ ...vector.offer, unknown: true }))),
    ).toThrow();
    expect(() =>
      decodeOperationV1(Buffer.from(JSON.stringify({ ...vector.offer, leaseExpiresAt: 1 }))),
    ).toThrow();
    expect(() => decodeOperationV1(Buffer.from('{"schemaId":"x","schemaId":"y"}'))).toThrow();
    expect(() =>
      decodeOperationV1(
        Buffer.from(
          JSON.stringify({
            ...vector.offer,
            offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          }),
        ),
      ),
    ).toThrow();
    expect(() =>
      decodeOperationV1(
        Buffer.from(
          JSON.stringify({
            ...vector.offer,
            target: { kind: "cask", identity: "homebrew/cask/firefox" },
          }),
        ),
      ),
    ).toThrow();
  });

  it("decodes a closed operation failure request", () => {
    const request: OperationFailureRequestV1 = {
      schemaId: "urn:brewmdm:protocol:operation-failure-request:v1",
      protocolVersion: 1,
      operationId: "11111111-1111-4111-8111-111111111111",
      deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
      offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      journalDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      stage: "prelaunch",
      failureReason: "policy-changed",
      failedAt: 1,
    };
    expect(() => decodeOperationV1(Buffer.from(JSON.stringify(request)))).not.toThrow();
  });

  it("rejects every shared semantic invalid operation message", async () => {
    const corpus = JSON.parse(
      await readFile(new URL("../../vectors/invalid/operation-v1.json", import.meta.url), "utf8"),
    ) as { cases: readonly { type: string; value: unknown }[] };
    for (const item of corpus.cases) {
      expect(() => decodeOperationV1(Buffer.from(JSON.stringify(item.value))), item.type).toThrow();
    }
  });

  it("matches every independent canonical operation frame and digest", async () => {
    const corpus = JSON.parse(
      await readFile(
        new URL("../../vectors/valid/operation-canonical-v1.json", import.meta.url),
        "utf8",
      ),
    ) as {
      cases: readonly {
        type: string;
        value: unknown;
        canonicalJson: string;
        framedBytesBase64url: string;
        digest: string;
      }[];
    };
    for (const item of corpus.cases) {
      const value = decodeOperationV1(Buffer.from(JSON.stringify(item.value)));
      const framed = buildOperationBytesV1(value);
      expect(Buffer.from(framed).toString("base64url"), item.type).toBe(item.framedBytesBase64url);
      expect(
        Buffer.from(framed).subarray(-Buffer.byteLength(item.canonicalJson)).toString(),
        item.type,
      ).toBe(item.canonicalJson);
      expect(hashOperationDigestV1(value), item.type).toBe(item.digest);
    }
  });

  it("binds the aggregate output digest to ordered redacted chunk payloads", () => {
    const digestA = "ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs";
    const digestB = "PiPoFgA5WUoziU9lZOGxNIu9egCI1CxKy3PurtWcAJ0";
    const aggregate = "-44g_C5MPySMYMOb1lLzwTRymLuXe4tNWQO4UFViBgM";
    const chunks: readonly OperationOutputChunkV1[] = [
      {
        schemaId: "urn:brewmdm:protocol:operation-output-chunk:v1",
        protocolVersion: 1,
        operationId: "11111111-1111-4111-8111-111111111111",
        deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
        offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ordinal: 0,
        payloadDigest: digestA,
        payload: "YQ",
      },
      {
        schemaId: "urn:brewmdm:protocol:operation-output-chunk:v1",
        protocolVersion: 1,
        operationId: "11111111-1111-4111-8111-111111111111",
        deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
        offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ordinal: 1,
        payloadDigest: digestB,
        payload: "Yg",
      },
    ];
    const manifest: OperationOutputManifestV1 = {
      schemaId: "urn:brewmdm:protocol:operation-output-manifest:v1",
      protocolVersion: 1,
      disposition: "captured",
      chunkDigests: [digestA, digestB],
      aggregateDigest: aggregate,
      redactedBytes: 2,
      truncated: false,
    };
    expect(verifyOperationOutputManifestV1(manifest, chunks)).toBe(true);
    expect(verifyOperationOutputManifestV1(manifest, [...chunks].reverse())).toBe(false);
  });

  it("uses generated schema-specific frame widths without a hard-coded command frame", async () => {
    const vector = JSON.parse(
      await readFile(
        new URL("../../vectors/valid/operation-offer-v1.json", import.meta.url),
        "utf8",
      ),
    ) as { outputChunk: OperationOutputChunkV1; caskUninstallRequest: OperationRequestV1 };
    expect(operationOutputLimitsV1.frameLengthBytes).toBe(4);
    expect(commandLimitsV1.frameLengthBytes).toBe(4);
    const output = buildOperationBytesV1(
      decodeOperationV1(Buffer.from(JSON.stringify(vector.outputChunk))),
    );
    const command = buildOperationBytesV1(
      decodeOperationV1(Buffer.from(JSON.stringify(vector.caskUninstallRequest))),
    );
    expect(framePrefix(output, operationOutputLimitsV1.frameLengthBytes)).toBe(
      Buffer.byteLength("brewmdm.operation"),
    );
    expect(framePrefix(command, commandLimitsV1.frameLengthBytes)).toBe(
      Buffer.byteLength("brewmdm.operation"),
    );
    expect(output[operationOutputLimitsV1.frameLengthBytes]).toBe("b".charCodeAt(0));
    expect(command[commandLimitsV1.frameLengthBytes]).toBe("b".charCodeAt(0));
    const source = await readFile(new URL("../src/operation.ts", import.meta.url), "utf8");
    expect(source).toMatch(
      /operationOutputSchemaV1\(schemaId\)\s*\?\s*operationOutputLimitsV1\.frameLengthBytes\s*:\s*commandLimitsV1\.frameLengthBytes/,
    );
    expect(source).toContain("frameLengthBytes: number");
    expect(source).not.toContain("total + commandLimitsV1.frameLengthBytes + value.byteLength");
  });
});

function framePrefix(bytes: Uint8Array, width: number): number {
  let result = 0;
  for (let index = 0; index < width; index += 1) result = result * 256 + bytes[index]!;
  return result;
}
