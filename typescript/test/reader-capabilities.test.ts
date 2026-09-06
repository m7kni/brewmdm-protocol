import { readFile } from "node:fs/promises";

import { describe, expect, it } from "vitest";

import {
  decodeReaderCapabilityCandidateV1,
  encodeReaderCapabilityCandidateV1,
  readerCapabilitySetDigestV1,
} from "../src/reader-capabilities.js";

interface ValidReaderCapabilityVector {
  readonly candidate: Record<string, unknown>;
  readonly capabilities: readonly string[];
  readonly digest: string;
}

interface InvalidReaderCapabilityVector {
  readonly candidate?: Record<string, unknown>;
  readonly raw?: string;
}

describe("reader capability candidates", () => {
  it("conforms to the shared valid corpus", async () => {
    const corpus = await readerCapabilityCorpus<{
      readonly readerCapabilityCandidates: readonly ValidReaderCapabilityVector[];
    }>("valid");
    for (const vector of corpus.readerCapabilityCandidates) {
      const decoded = decodeReaderCapabilityCandidateV1(
        Buffer.from(JSON.stringify(vector.candidate)),
      );
      expect(decoded.readerCapabilities ?? []).toEqual(vector.capabilities);
      expect(readerCapabilitySetDigestV1(decoded.readerCapabilities ?? [])).toBe(vector.digest);
    }
  });

  it("refuses the shared invalid corpus", async () => {
    const corpus = await readerCapabilityCorpus<{
      readonly readerCapabilityCandidates: readonly InvalidReaderCapabilityVector[];
    }>("invalid");
    for (const vector of corpus.readerCapabilityCandidates) {
      const raw = Buffer.from(vector.raw ?? JSON.stringify(vector.candidate));
      expect(() => decodeReaderCapabilityCandidateV1(raw)).toThrow();
    }
  });

  it("omits the incapable state when encoding", () => {
    const base = {
      deviceId: "00112233-4455-6677-8899-aabbccddeeff",
      keyId: "11223344-5566-7788-99aa-bbccddeeff00",
    };
    for (const readerCapabilities of [undefined, []] as const) {
      const value = { ...base, readerCapabilities } as never;
      expect(JSON.parse(Buffer.from(encodeReaderCapabilityCandidateV1(value)).toString())).toEqual(
        base,
      );
    }
  });
});

async function readerCapabilityCorpus<T>(kind: "valid" | "invalid"): Promise<T> {
  return JSON.parse(
    await readFile(
      new URL(`../../vectors/${kind}/device-authentication-v2.json`, import.meta.url),
      "utf8",
    ),
  ) as T;
}
