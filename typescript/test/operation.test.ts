import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { describe, expect, it } from "vitest";
import {
  buildCommandOfferV1,
  buildOperationBytesV1,
  buildOperationOfferV1,
  commandLimitsV1,
  decodeOperationV1,
  decodeOperationOutputSummaryV1,
  hashOperationDigestV1,
  hashCommandOfferV1,
  hashOperationOfferV1,
  operationOutputLimitsV1,
  verifyOperationOfferDigestV1,
  verifyCommandOfferDigestV1,
  verifyOperationOutputManifestV1,
  type OperationOfferV1,
  type CommandOfferDraftV1,
  type OperationOfferDraftV1,
  type OperationFailureRequestV1,
  type OperationJournalRecordV1,
  type OperationOutputChunkV1,
  type OperationOutputManifestV1,
  type OperationOutputSummaryV1,
  type OperationRequestV1,
  type HomebrewCaskUpgradePolicyV1,
} from "../src/operation.js";

describe("operation protocol v1", () => {
  it("rejects containment evidence on command results and enforces the generated exit-status bound", async () => {
    const valid = JSON.parse(
      await readFile(
        new URL("../../vectors/valid/command-result-v1.json", import.meta.url),
        "utf8",
      ),
    ) as { result: Record<string, unknown>; receipt: Record<string, unknown> };
    expect(decodeOperationV1(Buffer.from(JSON.stringify(valid.result)))).toEqual(valid.result);
    expect(decodeOperationV1(Buffer.from(JSON.stringify(valid.receipt)))).toEqual(valid.receipt);
    expect(valid.result.exitStatus).toBe(commandLimitsV1.exitStatusMaximum);

    const invalid = JSON.parse(
      await readFile(
        new URL("../../vectors/invalid/command-result-v1.json", import.meta.url),
        "utf8",
      ),
    ) as { cases: Array<{ reason: string; value: Record<string, unknown> }> };
    for (const item of invalid.cases) {
      expect(
        () => decodeOperationV1(Buffer.from(JSON.stringify(item.value))),
        item.reason,
      ).toThrow();
    }
  });

  it("strictly decodes only the canonical closed output-summary payload", () => {
    const summary: OperationOutputSummaryV1 = {
      schemaId: "urn:brewmdm:protocol:operation-output-summary:v1",
      protocolVersion: 1,
      stdoutCategories: ["progress-download", "progress-install", "warning"],
      stderrCategories: ["failure-network", "unrecognised"],
      termination: "exited-nonzero",
    };
    const canonical =
      '{"protocolVersion":1,"schemaId":"urn:brewmdm:protocol:operation-output-summary:v1","stderrCategories":["failure-network","unrecognised"],"stdoutCategories":["progress-download","progress-install","warning"],"termination":"exited-nonzero"}';
    expect(decodeOperationOutputSummaryV1(Buffer.from(canonical))).toEqual(summary);
    expect(decodeOperationV1(Buffer.from(canonical))).toEqual(summary);
    expect(() => decodeOperationOutputSummaryV1(Buffer.from(JSON.stringify(summary)))).toThrow();
    expect(() =>
      decodeOperationOutputSummaryV1(
        Buffer.from(
          canonical.replace(
            'progress-download","progress-install',
            'progress-install","progress-download',
          ),
        ),
      ),
    ).toThrow();
    expect(() =>
      decodeOperationV1(
        Buffer.from(
          JSON.stringify({
            schemaId: "urn:brewmdm:protocol:operation-output-chunk:v1",
            protocolVersion: 1,
            operationId: "11111111-1111-4111-8111-111111111111",
            deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
            offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ordinal: 0,
            payloadDigest: "ypeBEsobvcr6wjGzmiPcTaeG7_gUfE5yuYB3ha_uSLs",
            payload: "YQ",
          }),
        ),
      ),
    ).toThrow();
    expect(() =>
      decodeOperationV1(
        Buffer.from(
          JSON.stringify({
            schemaId: "urn:brewmdm:protocol:operation-output-chunk-receipt:v1",
            protocolVersion: 1,
            operationId: "11111111-1111-4111-8111-111111111111",
            deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
            offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            ordinal: 1,
            payloadDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
            acceptedAt: 1,
          }),
        ),
      ),
    ).toThrow();
  });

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
      commandRequest: import("../src/operation.js").CommandRequestV1;
      commandOffer: import("../src/operation.js").CommandOfferV1;
      commandRequestWithTarget: import("../src/operation.js").CommandRequestV1;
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
    expect(decodeOperationV1(Buffer.from(JSON.stringify(vector.commandRequest)))).toEqual(
      vector.commandRequest,
    );
    expect(decodeOperationV1(Buffer.from(JSON.stringify(vector.commandOffer)))).toEqual(
      vector.commandOffer,
    );
    expect(decodeOperationV1(Buffer.from(JSON.stringify(vector.commandRequestWithTarget)))).toEqual(
      vector.commandRequestWithTarget,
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
    const {
      schemaId: _commandSchemaId,
      protocolVersion: _commandProtocolVersion,
      offerDigest: _commandOfferDigest,
      ...commandDraft
    } = vector.commandOffer;
    const constructedCommand = buildCommandOfferV1(commandDraft as CommandOfferDraftV1);
    expect(constructedCommand).toEqual(vector.commandOffer);
    expect(verifyCommandOfferDigestV1(constructedCommand)).toBe(true);
    expect(Buffer.from(hashCommandOfferV1(commandDraft as CommandOfferDraftV1))).toHaveLength(32);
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

  it("requires capture-started state and forbids it before launch", () => {
    const journal: OperationJournalRecordV1 = {
      schemaId: "urn:brewmdm:protocol:operation-journal-record:v1",
      protocolVersion: 1,
      operationId: "11111111-1111-4111-8111-111111111111",
      deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
      offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      targetBinding: {
        endpointId: "33333333-3333-4333-8333-333333333333",
        deviceKeyId: "44444444-4444-4444-8444-444444444444",
        deviceKeyFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        authorityVersion: 1,
      },
      phase: "start-accepted",
      policyIdentity: {
        effectiveRevision: 1,
        authenticatedEnvelopeDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      },
      preStateDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      startReceiptDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      containmentReportDigest: null,
      resultDigest: null,
      terminalDisposition: null,
      failureReason: null,
      nextOutputOrdinal: 0,
      outputCaptureStarted: false,
      updatedAt: 1,
    };
    expect(() => decodeOperationV1(Buffer.from(JSON.stringify(journal)))).not.toThrow();
    expect(() =>
      decodeOperationV1(
        Buffer.from(
          JSON.stringify({
            ...journal,
            phase: "terminal",
            terminalDisposition: "prelaunch-failed",
            failureReason: "policy-changed",
            preStateDigest: null,
            startReceiptDigest: null,
            outputCaptureStarted: true,
          }),
        ),
      ),
    ).toThrow();
    expect(() =>
      decodeOperationV1(Buffer.from(JSON.stringify({ ...journal, nextOutputOrdinal: 1 }))),
    ).toThrow();
    expect(() =>
      decodeOperationV1(
        Buffer.from(
          JSON.stringify({ ...journal, outputCaptureStarted: true, startReceiptDigest: null }),
        ),
      ),
    ).toThrow();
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

  it("binds the one canonical summary chunk to its exact delivery coordinates", () => {
    const canonical =
      '{"protocolVersion":1,"schemaId":"urn:brewmdm:protocol:operation-output-summary:v1","stderrCategories":[],"stdoutCategories":["progress-install"],"termination":"succeeded"}';
    const digest = createHash("sha256").update(canonical).digest("base64url");
    const chunks: readonly OperationOutputChunkV1[] = [
      {
        schemaId: "urn:brewmdm:protocol:operation-output-chunk:v1",
        protocolVersion: 1,
        operationId: "11111111-1111-4111-8111-111111111111",
        deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
        offerDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ordinal: 0,
        payloadDigest: digest,
        payload: Buffer.from(canonical).toString("base64url"),
      },
    ];
    const manifest: OperationOutputManifestV1 = {
      schemaId: "urn:brewmdm:protocol:operation-output-manifest:v1",
      protocolVersion: 1,
      disposition: "captured",
      chunkDigests: [digest],
      aggregateDigest: digest,
      redactedBytes: Buffer.byteLength(canonical),
      truncated: false,
    };
    expect(
      verifyOperationOutputManifestV1(
        manifest,
        chunks,
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      ),
    ).toBe(true);
    expect(
      verifyOperationOutputManifestV1(
        manifest,
        chunks,
        "33333333-3333-4333-8333-333333333333",
        "22222222-2222-4222-8222-222222222222",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      ),
    ).toBe(false);
    expect(
      verifyOperationOutputManifestV1(
        manifest,
        [{ ...chunks[0]!, ordinal: 1 }],
        "11111111-1111-4111-8111-111111111111",
        "22222222-2222-4222-8222-222222222222",
        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      ),
    ).toBe(false);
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

  // Both halves of the cask upgrade contract. Lifting the gate without the
  // forbidding half would let a formula operation carry a policy nobody reads;
  // without the requiring half a cask upgrade would acquire a silent default at
  // whichever consumer decided first.
  it("requires an explicit self-updating policy on a cask upgrade and forbids it elsewhere", async () => {
    const vector = JSON.parse(
      await readFile(
        new URL("../../vectors/valid/operation-offer-v1.json", import.meta.url),
        "utf8",
      ),
    );
    const request = decodeOperationV1(
      Buffer.from(JSON.stringify(vector.caskUpgradeRequest)),
    ) as OperationRequestV1;
    expect(request.caskUpgradePolicy).toBe("include-self-updating");
    for (const edit of [
      { caskUpgradePolicy: undefined },
      { caskUpgradePolicy: "greedy" },
      { operation: "install" },
      { operation: "uninstall" },
      { target: { kind: "formula", identity: "homebrew/core/curl" } },
    ]) {
      const mutated: Record<string, unknown> = { ...vector.caskUpgradeRequest, ...edit };
      if (edit.caskUpgradePolicy === undefined && "caskUpgradePolicy" in edit)
        delete mutated.caskUpgradePolicy;
      expect(() => decodeOperationV1(Buffer.from(JSON.stringify(mutated)))).toThrow();
    }
    const uninstall: Record<string, unknown> = {
      ...vector.caskUpgradeRequest,
      operation: "uninstall",
    };
    delete uninstall.caskUpgradePolicy;
    expect(() => decodeOperationV1(Buffer.from(JSON.stringify(uninstall)))).not.toThrow();

    // The policy is inside the offer digest preimage.
    const draft = (
      operation: string,
      kind: string,
      caskUpgradePolicy?: HomebrewCaskUpgradePolicyV1,
    ) =>
      ({
        operationId: "11111111-1111-4111-8111-111111111111",
        deliveryAttemptId: "22222222-2222-4222-8222-222222222222",
        requestDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        targetBinding: {
          endpointId: "33333333-3333-4333-8333-333333333333",
          deviceKeyId: "44444444-4444-4444-8444-444444444444",
          deviceKeyFingerprint: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
          authorityVersion: 1,
        },
        operation,
        target: {
          kind,
          identity: kind === "cask" ? "homebrew/cask/firefox" : "homebrew/core/curl",
        },
        ...(caskUpgradePolicy === undefined ? {} : { caskUpgradePolicy }),
        policyIdentity: {
          effectiveRevision: 1,
          authenticatedEnvelopeDigest: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        },
        offeredAt: 1,
        leaseExpiresAt: 2,
      }) as unknown as OperationOfferDraftV1;
    expect(() => buildOperationOfferV1(draft("upgrade", "cask"))).toThrow();
    expect(() => buildOperationOfferV1(draft("install", "cask"))).toThrow();
    expect(() => buildOperationOfferV1(draft("uninstall", "cask", "skip-self-updating"))).toThrow();
    expect(() =>
      buildOperationOfferV1(draft("upgrade", "formula", "skip-self-updating")),
    ).toThrow();
    const conservative = buildOperationOfferV1(draft("upgrade", "cask", "skip-self-updating"));
    const greedy = buildOperationOfferV1(draft("upgrade", "cask", "include-self-updating"));
    expect(conservative.offerDigest).not.toBe(greedy.offerDigest);
    expect(verifyOperationOfferDigestV1(greedy)).toBe(true);
  });
});

function framePrefix(bytes: Uint8Array, width: number): number {
  let result = 0;
  for (let index = 0; index < width; index += 1) result = result * 256 + bytes[index]!;
  return result;
}
